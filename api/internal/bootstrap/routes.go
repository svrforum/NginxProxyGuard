package bootstrap

import (
	"context"
	"crypto/tls"
	"fmt"
	"log"
	"net"
	"net/http"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"time"

	"github.com/labstack/echo/v4"
	"github.com/labstack/echo/v4/middleware"
	"golang.org/x/time/rate"

	"nginx-proxy-guard/internal/config"
	"nginx-proxy-guard/internal/handler"
	authMiddleware "nginx-proxy-guard/internal/middleware"
	"nginx-proxy-guard/internal/model"
	"nginx-proxy-guard/internal/service"
)

// RegisterMiddleware configures CORS, security headers, rate limiting,
// logger, and recovery middleware for the Echo instance.
func RegisterMiddleware(e *echo.Echo, cfg *config.Config) {
	e.HideBanner = true

	// Echo's default RealIP() trusts X-Forwarded-For unconditionally and reads
	// its LEFTMOST entry — the one a client writes. That made the recorded
	// address a caller-supplied string: sign-in attempts logged whatever the
	// header said, and because the lockout counts failures per (ip, username),
	// rotating the header defeated it entirely. Verified before this change by
	// sending two forged values and finding both stored verbatim.
	//
	// Walk from the right instead, skipping hops we run, and take the first
	// address we did not add. nginx appends the peer at each hop
	// (proxy_add_x_forwarded_for), so that is the real client, and anything a
	// client wrote sits further left and is never reached.
	//
	// This is the ONLY place the extractor is set. An earlier hardened variant
	// in cmd/server/main.go trusted just loopback + 172.16.0.0/12, and the #254
	// fix added this one without noticing it — the later assignment won, which
	// was accidentally correct: npg-proxy runs in host network mode, so panel
	// traffic proxied through NPG reaches the API from the HOST's LAN address,
	// outside any docker range. A narrow default hands every such client the
	// proxy's own IP — one shared login-lockout key for everyone (#254's bug).
	//
	// Known limit of the default: a caller already ON a private network is
	// itself trusted, so its own hop is skipped and it can still supply the
	// value. Operators who want that closed set TRUSTED_PROXY_CIDR to exactly
	// the addresses their proxies connect from (comma-separated CIDRs; for the
	// stock compose that is the docker bridge range plus the host's own
	// address). Login lockout, token IP allow-lists, rate-limit keys and audit
	// logs all follow whatever this returns.
	e.IPExtractor = buildIPExtractor()

	e.Use(middleware.Logger())
	e.Use(middleware.Recover())
	e.Use(authMiddleware.KeepWrites)

	e.Use(middleware.CORSWithConfig(middleware.CORSConfig{
		AllowOrigins: resolveCORSOrigins(),
		AllowMethods: []string{http.MethodGet, http.MethodPost, http.MethodPut, http.MethodDelete, http.MethodOptions},
		AllowHeaders: []string{echo.HeaderOrigin, echo.HeaderContentType, echo.HeaderAccept, echo.HeaderAuthorization},
	}))

	// The only third-party origins in the policy below belong to the CAPTCHA
	// challenge (Cloudflare Turnstile / Google reCAPTCHA). unpkg.com and
	// validator.swagger.io used to be there for /api/docs: swagger-ui-dist is
	// vendored into the binary now (handler/swaggerui) and the online validator
	// badge is switched off in swagger_ui.html, so the docs need no off-box origin
	// at all. Re-adding one means the docs stopped being self-hosted.
	e.Use(middleware.SecureWithConfig(middleware.SecureConfig{
		XSSProtection:         "1; mode=block",
		ContentTypeNosniff:    "nosniff",
		XFrameOptions:         "SAMEORIGIN",
		HSTSMaxAge:            config.HSTSMaxAge,
		ContentSecurityPolicy: "default-src 'self'; script-src 'self' 'unsafe-inline' https://challenges.cloudflare.com https://www.google.com https://www.gstatic.com; style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self'; frame-src https://challenges.cloudflare.com https://www.google.com",
		ReferrerPolicy:        "strict-origin-when-cross-origin",
	}))

	if os.Getenv("RATE_LIMIT_ENABLED") != "false" {
		rateLimit := 100.0
		if rl := os.Getenv("RATE_LIMIT_RPS"); rl != "" {
			if parsed, err := strconv.ParseFloat(rl, 64); err == nil && parsed > 0 {
				rateLimit = parsed
			}
		}
		e.Use(middleware.RateLimiterWithConfig(middleware.RateLimiterConfig{
			Skipper: skipGlobalRateLimit,
			Store:   middleware.NewRateLimiterMemoryStore(rate.Limit(rateLimit)),
		}))
	}
}

// challengeValidatePath is the token check behind nginx's geo-challenge gate.
const challengeValidatePath = "/api/v1/challenge/validate"

// skipGlobalRateLimit exempts the challenge gate's token check from the
// per-address limit above. nginx calls it once for every request that a
// challenged visitor with a token makes, and the call reaches the API from
// nginx's own address (or with whatever X-Forwarded-For the visitor sent),
// so this limit cannot tell visitors apart: all visitors of all
// challenge-mode hosts share one bucket. The gate refuses on any answer but
// a 2xx, so under load its 429s would turn visitors with valid tokens away.
// The per-minute API limiter skips /api/v1/challenge/* for the same reason.
func skipGlobalRateLimit(c echo.Context) bool {
	return c.Path() == challengeValidatePath
}

// buildIPExtractor returns the X-Forwarded-For right-walk extractor. With
// TRUSTED_PROXY_CIDR unset every private/loopback/link-local hop is skipped
// (the released default). When set, ONLY loopback plus the listed CIDRs are
// treated as proxy hops — anything else, private or not, is taken as the
// client. Invalid entries are logged and ignored; if nothing usable remains
// the default trust set is kept, since silently narrowing to loopback-only
// would hand the proxy's address to every client and share one lockout key.
func buildIPExtractor() echo.IPExtractor {
	raw := strings.TrimSpace(os.Getenv("TRUSTED_PROXY_CIDR"))
	if raw == "" {
		return echo.ExtractIPFromXFFHeader(
			echo.TrustLoopback(true),
			echo.TrustLinkLocal(true),
			echo.TrustPrivateNet(true),
		)
	}

	opts := []echo.TrustOption{
		echo.TrustLoopback(true),
		echo.TrustLinkLocal(false),
		echo.TrustPrivateNet(false),
	}
	usable := 0
	for _, entry := range strings.Split(raw, ",") {
		entry = strings.TrimSpace(entry)
		if entry == "" {
			continue
		}
		_, ipNet, err := net.ParseCIDR(entry)
		if err != nil {
			log.Printf("[Startup] Warning: ignoring invalid TRUSTED_PROXY_CIDR entry %q: %v", entry, err)
			continue
		}
		opts = append(opts, echo.TrustIPRange(ipNet))
		usable++
	}
	if usable == 0 {
		log.Printf("[Startup] Warning: TRUSTED_PROXY_CIDR %q has no usable entries; keeping the default trust set", raw)
		return echo.ExtractIPFromXFFHeader(
			echo.TrustLoopback(true),
			echo.TrustLinkLocal(true),
			echo.TrustPrivateNet(true),
		)
	}
	log.Printf("[Startup] Trusted proxy ranges restricted to loopback + %s", raw)
	return echo.ExtractIPFromXFFHeader(opts...)
}

// resolveCORSOrigins parses CORS_ALLOWED_ORIGINS and falls back to the
// development origins used historically.
func resolveCORSOrigins() []string {
	corsOrigins := os.Getenv("CORS_ALLOWED_ORIGINS")
	var allowedOrigins []string
	if corsOrigins != "" {
		for _, origin := range strings.Split(corsOrigins, ",") {
			origin = strings.TrimSpace(origin)
			if origin != "" && origin != "*" {
				allowedOrigins = append(allowedOrigins, origin)
			}
		}
	}
	if len(allowedOrigins) == 0 {
		allowedOrigins = []string{"http://localhost:5173", "http://localhost:81"}
	}
	return allowedOrigins
}

// RegisterRoutes wires the HTTP endpoints onto the Echo instance.
// Kept in one place to make the route surface easy to audit.
func RegisterRoutes(e *echo.Echo, c *Container) {
	registerHealth(e, c)
	registerSwagger(e, c.Handlers.Swagger)

	// Prometheus metrics — public on the internal network only. Operators
	// wanting external access should gate via upstream ACL / firewall.
	e.GET("/metrics", c.Handlers.Metrics.ServeMetrics)

	v1 := e.Group("/api/v1")
	v1.Use(authMiddleware.APIRateLimit(c.Cache, authMiddleware.DefaultAPIRateLimitConfig()))

	registerPublicRoutes(v1, c)
	registerProtectedAuthRoutes(v1, c)
	registerTokenProtectedRoutes(v1, c)
}

func registerHealth(e *echo.Echo, c *Container) {
	startTime := time.Now()
	e.GET("/health", func(ec echo.Context) error {
		isHealthy := true
		dbStatus := config.StatusOK
		if err := c.DB.Health(); err != nil {
			dbStatus = config.StatusError
			isHealthy = false
		}
		// "local" means the in-process cache is serving because REDIS_URL is
		// not set; a configured Redis that has not connected yet stays
		// "connecting" even though the in-process cache covers for it.
		cacheStatus := config.StatusDisabled
		if c.Cache != nil {
			switch {
			case c.Cache.IsReady():
				cacheStatus = config.StatusOK
			case c.Cache.RedisConfigured():
				cacheStatus = config.StatusConnecting
			case c.Cache.Local() != nil:
				cacheStatus = config.StatusLocal
			}
		}

		status := config.StatusHealthy
		httpStatus := http.StatusOK
		if !isHealthy {
			status = config.StatusUnhealthy
			httpStatus = http.StatusServiceUnavailable
		}

		return ec.JSON(httpStatus, map[string]interface{}{
			"status":    status,
			"version":   config.AppVersion,
			"database":  dbStatus,
			"cache":     cacheStatus,
			"uptime":    time.Since(startTime).String(),
			"timestamp": time.Now().UTC().Format(time.RFC3339),
		})
	})
}

func registerSwagger(e *echo.Echo, swagger *handler.SwaggerHandler) {
	e.GET("/api/docs", swagger.ServeUI)
	e.GET("/api/docs/swagger.yaml", swagger.ServeSpec)
	// swagger-ui's css/js, embedded in the binary instead of loaded from unpkg.
	// Same public footing as the page itself — a browser navigation to /api/docs
	// carries no Authorization header, so gating the assets would blank the page
	// for everyone (see PublicRoutes in middleware/permissions.go).
	e.GET(handler.SwaggerAssetsRoute, swagger.ServeAsset)
}

func registerPublicRoutes(v1 *echo.Group, c *Container) {
	auth := v1.Group("/auth")
	// Signing in gets its own rate-limit budget. Sharing one per-IP counter with
	// the rest of /api/v1 meant the panel's own polling could spend it and then
	// lock the operator out of the login screen for the rest of the minute
	// (#258). Registered before the routes below — Echo snapshots group
	// middleware at Add time.
	auth.Use(authMiddleware.APIRateLimit(c.Cache, authMiddleware.AuthAPIRateLimitConfig()))
	{
		auth.POST("/login", c.Handlers.Auth.Login)
		auth.POST("/logout", c.Handlers.Auth.Logout)
		auth.GET("/status", c.Handlers.Auth.GetStatus)
		auth.POST("/verify-2fa", c.Handlers.Auth.Verify2FA)

		// OIDC SSO (#227). These three are unauthenticated by necessity: the
		// login screen reads the provider list before anyone has signed in, and
		// the browser arrives at start/callback carrying no NPG credential —
		// proving the identity is the whole point of the exchange.
		sso := auth.Group("/sso")
		{
			sso.GET("/providers", c.Handlers.SSO.ListPublicProviders)
			sso.GET("/:slug/start", c.Handlers.SSO.Start)
			sso.GET("/:slug/callback", c.Handlers.SSO.Callback)
		}
	}

	challenge := v1.Group("/challenge")
	{
		challenge.GET("/page", c.Handlers.Challenge.GetChallengePage)
		challenge.POST("/verify", c.Handlers.Challenge.VerifyCaptcha)
		challenge.POST("/verify-redirect", c.Handlers.Challenge.VerifyAndRedirect)
		challenge.GET("/validate", c.Handlers.Challenge.ValidateToken)
		challenge.GET("/favicon.ico", handler.ServeFavicon)
	}

	v1.GET("/public/ui-settings", c.Handlers.SystemSettings.GetPublicUISettings)
}

func registerProtectedAuthRoutes(v1 *echo.Group, c *Container) {
	// SESSION ONLY. Everything here manages the credentials of a human account,
	// and an API token must never be able to reach it: a leaked read-only token
	// that could POST /auth/change-password would be full account takeover, not
	// an information leak. That is why the token middleware is attached to the
	// group below rather than to this one. (#249)
	protected := v1.Group("")
	protected.Use(authMiddleware.AuthMiddleware(c.Services.Auth))
	// Server-side initial-setup gate: while the logged-in user still has the
	// default credentials (is_initial_setup=true), only change-credentials and
	// read-only auth status are reachable (H1). No-op for set-up users.
	protected.Use(authMiddleware.InitialSetupRequired)

	protected.POST("/auth/change-credentials", c.Handlers.Auth.ChangeCredentials)
	protected.POST("/auth/change-password", c.Handlers.Auth.ChangePassword)
	protected.POST("/auth/change-username", c.Handlers.Auth.ChangeUsername)
	protected.GET("/auth/account", c.Handlers.Auth.GetAccountInfo)
	protected.POST("/auth/2fa/setup", c.Handlers.Auth.Setup2FA)
	protected.POST("/auth/2fa/enable", c.Handlers.Auth.Enable2FA)
	protected.POST("/auth/2fa/disable", c.Handlers.Auth.Disable2FA)
	// A person's interface preferences. A token has no language or font, and
	// letting one rewrite a human's settings serves nobody.
	protected.GET("/auth/language", c.Handlers.Auth.GetLanguage)
	protected.PUT("/auth/language", c.Handlers.Auth.SetLanguage)
	protected.GET("/auth/font", c.Handlers.Auth.GetFontFamily)
	protected.PUT("/auth/font", c.Handlers.Auth.SetFontFamily)
	// Stays session-only despite reading like a probe: a failing canary invokes
	// the healer, which rewrites 00-raw-logging.conf and reloads nginx, and the
	// heal budget it consumes is shared with the scheduled canary — three manual
	// calls inside the window leave a real outage unable to self-heal. It also
	// sits in PublicRoutes, so no scope would gate it. (#249)
	protected.POST("/health/canary", c.Handlers.HealthDetailed.RunCanary)

	// TOKEN OR SESSION. Read-only, and the three an automated caller actually
	// needs: "whose token is this" plus the two operational probes. They were
	// session-only by accident of grouping, while the spec advertised one bearer
	// scheme for everything — so monitoring with an API token got a 401. (#249)
	//
	// Order matters: APITokenAuth handles an ng_ token and sets user_id, which
	// makes AuthMiddleware fall through; a session token is ignored by the first
	// and validated by the second.
	probes := v1.Group("")
	probes.Use(authMiddleware.APITokenAuth(c.Repositories.APIToken, c.Repositories.AuditLog))
	probes.Use(authMiddleware.AuthMiddleware(c.Services.Auth))
	probes.Use(authMiddleware.InitialSetupRequired)

	probes.GET("/auth/me", c.Handlers.Auth.GetCurrentUser)
	probes.GET("/health/detailed", c.Handlers.HealthDetailed.GetDetailed)

	probes.GET("/status", func(ec echo.Context) error {
		dbStatus := config.StatusOK
		if err := c.DB.Health(); err != nil {
			dbStatus = config.StatusError
		}
		nginxStatus := config.StatusOK
		if err := c.Nginx.TestConfig(ec.Request().Context()); err != nil {
			nginxStatus = config.StatusError
		}
		return ec.JSON(http.StatusOK, map[string]string{
			"api":      config.StatusOK,
			"database": dbStatus,
			"nginx":    nginxStatus,
		})
	})
}

func registerTokenProtectedRoutes(v1 *echo.Group, c *Container) {
	v1.Use(authMiddleware.APITokenAuth(c.Repositories.APIToken, c.Repositories.AuditLog))
	v1.Use(authMiddleware.AuthMiddleware(c.Services.Auth))
	// Block initial-setup (default-credential) session users from every
	// resource endpoint until they change their credentials (H1). No-op for
	// API tokens (no *model.User in context) and for set-up users.
	v1.Use(authMiddleware.InitialSetupRequired)
	// Admin-created accounts must set their own password first (#222).
	v1.Use(authMiddleware.MustChangePasswordRequired)
	// What the header shows: versions and the instance name (#369). Every role
	// needs it, so it is registered before the permission check below: Echo
	// snapshots group middleware at Add time, and RequireRoutePermission lets
	// only superusers reach a route it has no mapping for (PublicRoutes says
	// "no permission needed" for the coverage test; it is not consulted here).
	v1.GET("/instance", c.Handlers.Instance.Get)
	// Role permissions (#222). Attached HERE and not earlier on purpose: Echo
	// snapshots group middleware at Add time, so this covers exactly the resource
	// routes registered below and leaves the self-service /auth/* routes
	// registered above untouched. A user must always be able to change their own
	// password, whatever their role.
	v1.Use(authMiddleware.RequireRoutePermission(c.Services.Authz))

	registerAPITokenRoutes(v1, c.Handlers.APIToken)
	registerProxyHostRoutes(v1, c.Handlers.ProxyHost)
	registerDNSProviderRoutes(v1, c.Handlers.DNSProvider)
	registerDDNSRoutes(v1, c.Handlers.DDNS)
	registerDNSEntryRoutes(v1, c.Handlers.DNSEntries)
	registerCertificateRoutes(v1, c.Handlers.Certificate)
	registerLogRoutes(v1, c.Handlers.Log)
	registerLogFilterPresetRoutes(v1, c.Handlers.LogFilterPreset)
	registerLogRulesRoutes(v1, c.Handlers.LogRules)
	registerWAFTestRoutes(v1, c.Handlers.WAFTest)
	registerWAFRoutes(v1, c.Handlers.WAF)
	v1.GET("/waf/observations", c.Handlers.WAFObservation.Counts, authMiddleware.RequireAPIPermission(model.PermissionWAFRead))
	v1.GET("/waf/hosts/:id/observation", c.Handlers.WAFObservation.Host, authMiddleware.RequireAPIPermission(model.PermissionWAFRead))
	v1.GET("/exceptions", c.Handlers.Exceptions.List, authMiddleware.RequireAPIPermission(model.PermissionWAFRead))
	registerExploitRuleRoutes(v1, c.Handlers.ExploitBlockRule)
	registerAccessListRoutes(v1, c.Handlers.AccessList)
	registerAuthProviderRoutes(v1, c.Handlers.AuthProvider)
	registerRedirectHostRoutes(v1, c.Handlers.RedirectHost)
	registerGeoRoutes(v1, c.Handlers.Geo)
	registerSecurityRoutes(v1, c.Handlers.Security)
	v1.GET("/dashboard/attention", c.Handlers.HostMonitor.Attention, authMiddleware.RequireAPIPermission(model.PermissionSettingsRead))
	v1.GET("/proxy-hosts/:proxyHostId/monitor", c.Handlers.HostMonitor.Get, authMiddleware.RequireAPIPermission(model.PermissionProxyRead))
	v1.PUT("/proxy-hosts/:proxyHostId/monitor", c.Handlers.HostMonitor.Update, authMiddleware.RequireAPIPermission(model.PermissionProxyWrite))
	v1.GET("/block-check", c.Handlers.BlockCheck.Get, authMiddleware.RequireAPIPermission(model.PermissionWAFRead))
	registerExceptionDNSRoutes(v1, c.Handlers.ExceptionDNS)
	registerSettingsRoutes(v1, c.Handlers.Settings)
	registerTrafficRoutes(v1, c.Handlers.Traffic)
	registerSystemLogRoutes(v1, c.Handlers.SystemLog)
	registerSystemSettingsRoutes(v1, c.Handlers.SystemSettings)
	registerErrorPageRoutes(v1, c.Handlers.ErrorPages)
	registerMaintenanceRoutes(v1, c.Handlers.Maintenance)
	registerRawLogReclaimRoutes(v1, c.Handlers.RawLogReclaim)
	registerAuditLogRoutes(v1, c.Handlers.AuditLog)
	registerChallengeConfigRoutes(v1, c.Handlers.Challenge)
	registerCloudProviderRoutes(v1, c.Handlers.CloudProvider)
	registerFilterSubscriptionRoutes(v1, c.Handlers.FilterSubscription)
	registerCloudflareTunnelRoutes(v1, c.Handlers.CloudflareTunnel)
	registerTestRoutes(v1, c)
	registerUserAdminRoutes(v1, c.Handlers.UserAdmin)
	registerSSORoutes(v1, c.Handlers.SSO)
	registerNotificationRoutes(v1, c.Handlers.Notification)
}

// registerUserAdminRoutes exposes role and user administration (#222).
//
// Guarded by the user/role areas rather than settings, so an operator role can
// hold settings without gaining the ability to create administrators. The
// permission strings are also recorded in middleware/permissions.go — the
// registry is what actually enforces them for sessions; these attachments cover
// API tokens.
func registerUserAdminRoutes(v1 *echo.Group, h *handler.UserAdminHandler) {
	// The area strings are used directly rather than legacy model.Permission*
	// constants, so this gate and the registry in middleware/permissions.go state
	// the same requirement. There is no legacy scope for identity administration
	// on purpose: an API token can only reach these with "*", because
	// handler.isValidPermission accepts only "*" or a member of
	// model.AllPermissions, and none of those is user:write or role:write.
	// Conservative by design — a scoped token cannot mint administrators.
	//
	// These attachments are redundant with RequireRoutePermission, which already
	// evaluates both sessions and tokens. They are here for defense in depth:
	// every other route in this file carries its permission explicitly, and
	// relying only on the group-level Use would silently open these if the
	// registration order ever changed.
	roleRead := authMiddleware.RequireAPIPermission("role:read")
	roleWrite := authMiddleware.RequireAPIPermission("role:write")
	userRead := authMiddleware.RequireAPIPermission("user:read")
	userWrite := authMiddleware.RequireAPIPermission("user:write")

	v1.GET("/permission-areas", h.GetPermissionAreas, roleRead)

	v1.GET("/roles", h.ListRoles, roleRead)
	v1.POST("/roles", h.CreateRole, roleWrite)
	v1.PUT("/roles/:id", h.UpdateRole, roleWrite)
	v1.DELETE("/roles/:id", h.DeleteRole, roleWrite)

	v1.GET("/users", h.ListUsers, userRead)
	v1.GET("/users/:id", h.GetUser, userRead)
	v1.POST("/users", h.CreateUser, userWrite)
	v1.PUT("/users/:id/role", h.AssignRole, userWrite)
	v1.PUT("/users/:id/password", h.SetPassword, userWrite)
	v1.PUT("/users/:id/email", h.SetEmail, userWrite)
	v1.DELETE("/users/:id", h.DeleteUser, userWrite)
	v1.POST("/users/:id/end-sessions", h.EndSessions, userWrite)
}

// registerSSORoutes exposes the OIDC provider registry (#227). The login flow
// itself is public and lives in registerPublicRoutes.
//
// Guarded by the USER area, not settings. A provider decides which accounts may
// exist here and what role they receive, so configuring one is account
// administration wearing a settings-shaped hat. Gating it on settings:write
// would have re-opened the door #222 deliberately closed: a role holding
// settings but not user:write could point a provider it controls at the
// administrator role, enable provisioning, and sign in as a superuser. That is
// the same power as PUT /users/:id/role, which user:write already governs, so
// this mapping makes SSO exactly as privileged as it is — no more, no less.
// registerNotificationRoutes exposes the notification channel registry (#221).
//
// Guarded by settings, unlike SSO: a channel grants access to nothing. It only
// decides where NPG talks about itself.
func registerNotificationRoutes(v1 *echo.Group, h *handler.NotificationHandler) {
	settingsRead := authMiddleware.RequireAPIPermission(model.PermissionSettingsRead)
	settingsWrite := authMiddleware.RequireAPIPermission(model.PermissionSettingsWrite)

	v1.GET("/notification-channels", h.List, settingsRead)
	v1.POST("/notification-channels", h.Create, settingsWrite)
	v1.PUT("/notification-channels/:id", h.Update, settingsWrite)
	v1.DELETE("/notification-channels/:id", h.Delete, settingsWrite)
	v1.POST("/notification-channels/:id/test", h.Test, settingsWrite)
	v1.GET("/notification-channels/:id/deliveries", h.Deliveries, settingsRead)
	v1.POST("/notification-channels/detect-telegram-chats", h.DetectTelegramChats, settingsWrite)
}

func registerSSORoutes(v1 *echo.Group, h *handler.SSOHandler) {
	userRead := authMiddleware.RequireAPIPermission("user:read")
	userWrite := authMiddleware.RequireAPIPermission("user:write")

	v1.GET("/sso-providers", h.ListProviders, userRead)
	v1.POST("/sso-providers", h.CreateProvider, userWrite)
	v1.PUT("/sso-providers/:id", h.UpdateProvider, userWrite)
	v1.DELETE("/sso-providers/:id", h.DeleteProvider, userWrite)
	v1.POST("/sso-providers/test", h.TestDiscovery, userWrite)
}

func registerCloudflareTunnelRoutes(v1 *echo.Group, h *handler.CloudflareTunnelHandler) {
	settingsRead := authMiddleware.RequireAPIPermission(model.PermissionSettingsRead)
	settingsWrite := authMiddleware.RequireAPIPermission(model.PermissionSettingsWrite)

	// Cloudflare Tunnel (Phase 1 token mode) — settings-scoped singleton.
	v1.GET("/settings/cloudflare-tunnel", h.Get, settingsRead)
	v1.PUT("/settings/cloudflare-tunnel", h.Update, settingsWrite)
	v1.GET("/settings/cloudflare-tunnel/status", h.Status, settingsRead)
}

func registerAPITokenRoutes(v1 *echo.Group, h *handler.APITokenHandler) {
	// Token management is privileged: no dedicated scope exists, so reads
	// require settings:read and mutations settings:write. This blocks a
	// non-admin token from minting/revoking tokens (only a "*" token passes).
	tokenRead := authMiddleware.RequireAPIPermission(model.PermissionSettingsRead)
	tokenWrite := authMiddleware.RequireAPIPermission(model.PermissionSettingsWrite)

	g := v1.Group("/api-tokens")
	g.GET("", h.ListTokens, tokenRead)
	g.POST("", h.CreateToken, tokenWrite)
	g.GET("/permissions", h.GetPermissions, tokenRead)
	g.GET("/:id", h.GetToken, tokenRead)
	g.PUT("/:id", h.UpdateToken, tokenWrite)
	g.POST("/:id/revoke", h.RevokeToken, tokenWrite)
	g.DELETE("/:id", h.DeleteToken, tokenWrite)
	g.GET("/:id/usage", h.GetTokenUsage, tokenRead)
}

func registerProxyHostRoutes(v1 *echo.Group, h *handler.ProxyHostHandler) {
	// RequireAPIPermission is a no-op for session requests; it only enforces
	// scopes when the caller authenticated with an API token (H2).
	proxyRead := authMiddleware.RequireAPIPermission(model.PermissionProxyRead)
	proxyWrite := authMiddleware.RequireAPIPermission(model.PermissionProxyWrite)
	proxyDelete := authMiddleware.RequireAPIPermission(model.PermissionProxyDelete)

	g := v1.Group("/proxy-hosts")
	g.GET("", h.List, proxyRead)
	g.POST("", h.Create, proxyWrite)
	g.GET("/by-domain/:domain", h.GetByDomain, proxyRead)
	// Must stay ahead of GET "/:id" or Echo matches "groups" as a host id.
	g.GET("/groups", h.Groups, proxyRead)
	g.GET("/protection", h.ProtectionOverview, proxyRead)
	g.PUT("/protection", h.ChangeProtection, proxyWrite)
	g.POST("/precheck", h.Precheck, proxyWrite)
	g.POST("/sync", h.SyncAll, proxyWrite)
	g.GET("/:id", h.GetByID, proxyRead)
	g.PUT("/:id", h.Update, proxyWrite)
	g.DELETE("/:id", h.Delete, proxyDelete)
	g.POST("/:id/regenerate", h.Regenerate, proxyWrite)
	g.POST("/:id/test", h.TestHost, proxyRead)
	g.POST("/:id/clone", h.Clone, proxyWrite)
	g.POST("/:id/https", h.EnableHTTPS, proxyWrite)
	g.PUT("/:id/favorite", h.ToggleFavorite, proxyWrite)
}

func registerDNSProviderRoutes(v1 *echo.Group, h *handler.DNSProviderHandler) {
	// DNS providers back certificate DNS-01 issuance → certificate scopes (H2).
	certRead := authMiddleware.RequireAPIPermission(model.PermissionCertRead)
	certWrite := authMiddleware.RequireAPIPermission(model.PermissionCertWrite)
	certDelete := authMiddleware.RequireAPIPermission(model.PermissionCertDelete)

	g := v1.Group("/dns-providers")
	g.GET("", h.List, certRead)
	g.POST("", h.Create, certWrite)
	g.POST("/test", h.Test, certRead)
	g.GET("/default", h.GetDefault, certRead)
	g.GET("/:id", h.Get, certRead)
	g.PUT("/:id", h.Update, certWrite)
	g.DELETE("/:id", h.Delete, certDelete)
}

func registerDDNSRoutes(v1 *echo.Group, h *handler.DDNSHandler) {
	// DDNS records are infrastructure/DNS configuration → settings scopes (H2).
	settingsRead := authMiddleware.RequireAPIPermission(model.PermissionSettingsRead)
	settingsWrite := authMiddleware.RequireAPIPermission(model.PermissionSettingsWrite)

	g := v1.Group("/ddns-records")
	g.GET("", h.List, settingsRead)
	g.POST("", h.Create, settingsWrite)
	g.POST("/sync", h.SyncAll, settingsWrite)
	g.POST("/import-from-hosts", h.ImportFromHosts, settingsWrite)
	g.GET("/:id", h.Get, settingsRead)
	g.PUT("/:id", h.Update, settingsWrite)
	g.DELETE("/:id", h.Delete, settingsWrite)
	g.POST("/:id/sync", h.SyncOne, settingsWrite)
}

// registerDNSEntryRoutes: the domain entries' overview and "apply now" of
// the settings screen (#320) → settings scopes, like the tunables.
func registerDNSEntryRoutes(v1 *echo.Group, h *handler.DNSEntryHandler) {
	settingsRead := authMiddleware.RequireAPIPermission(model.PermissionSettingsRead)
	settingsWrite := authMiddleware.RequireAPIPermission(model.PermissionSettingsWrite)

	g := v1.Group("/dns-entries")
	g.GET("", h.Overview, settingsRead)
	g.POST("/apply", h.ApplyNow, settingsWrite)
}

func registerCertificateRoutes(v1 *echo.Group, h *handler.CertificateHandler) {
	certRead := authMiddleware.RequireAPIPermission(model.PermissionCertRead)
	certWrite := authMiddleware.RequireAPIPermission(model.PermissionCertWrite)
	certDelete := authMiddleware.RequireAPIPermission(model.PermissionCertDelete)

	g := v1.Group("/certificates")
	g.GET("", h.List, certRead)
	g.POST("", h.Create, certWrite)
	g.POST("/upload", h.Upload, certWrite)
	g.GET("/expiring", h.GetExpiring, certRead)
	g.GET("/history", h.ListHistory, certRead)
	g.DELETE("/errors", h.BulkDeleteErrors, certDelete)
	g.GET("/:id", h.Get, certRead)
	g.DELETE("/:id", h.Delete, certDelete)
	g.DELETE("/:id/error", h.ClearError, certWrite)
	g.PUT("/:id/upload", h.UpdateUpload, certWrite)
	g.POST("/:id/renew", h.Renew, certWrite)
	g.GET("/:id/logs", h.GetLogs, certRead)
	g.GET("/:id/download", h.Download, certRead)
}

func registerLogRoutes(v1 *echo.Group, h *handler.LogHandler) {
	logsRead := authMiddleware.RequireAPIPermission(model.PermissionLogsRead)
	// No logs:write scope exists; mutating log endpoints (settings, cleanup,
	// manual create) are administrative, so require settings:write.
	logsWrite := authMiddleware.RequireAPIPermission(model.PermissionSettingsWrite)

	g := v1.Group("/logs")
	g.GET("", echo.WrapHandler(http.HandlerFunc(h.List)), logsRead)
	g.POST("", echo.WrapHandler(http.HandlerFunc(h.Create)), logsWrite)
	g.GET("/stats", echo.WrapHandler(http.HandlerFunc(h.GetStats)), logsRead)
	g.GET("/settings", echo.WrapHandler(http.HandlerFunc(h.GetSettings)), logsRead)
	g.PUT("/settings", echo.WrapHandler(http.HandlerFunc(h.UpdateSettings)), logsWrite)
	g.POST("/cleanup", echo.WrapHandler(http.HandlerFunc(h.Cleanup)), logsWrite)
	g.GET("/autocomplete/hosts", echo.WrapHandler(http.HandlerFunc(h.GetDistinctHosts)), logsRead)
	g.GET("/autocomplete/ips", echo.WrapHandler(http.HandlerFunc(h.GetDistinctIPs)), logsRead)
	g.GET("/autocomplete/user-agents", echo.WrapHandler(http.HandlerFunc(h.GetDistinctUserAgents)), logsRead)
	g.GET("/autocomplete/countries", echo.WrapHandler(http.HandlerFunc(h.GetDistinctCountries)), logsRead)
	g.GET("/autocomplete/uris", echo.WrapHandler(http.HandlerFunc(h.GetDistinctURIs)), logsRead)
	g.GET("/autocomplete/methods", echo.WrapHandler(http.HandlerFunc(h.GetDistinctMethods)), logsRead)
	// After the static paths above; Echo matches those first either way.
	g.GET("/:id", h.GetDetail, logsRead)
}

func registerLogFilterPresetRoutes(v1 *echo.Group, h *handler.LogFilterPresetHandler) {
	logsRead := authMiddleware.RequireAPIPermission(model.PermissionLogsRead)
	// Presets are an administrative convenience over the log viewer; mutating
	// them follows the same rule as other log mutations → settings:write.
	logsWrite := authMiddleware.RequireAPIPermission(model.PermissionSettingsWrite)

	g := v1.Group("/log-filter-presets")
	g.GET("", h.List, logsRead)
	g.POST("", h.Create, logsWrite)
	g.PUT("/:id", h.Update, logsWrite)
	g.DELETE("/:id", h.Delete, logsWrite)
}

func registerLogRulesRoutes(v1 *echo.Group, h *handler.LogRulesHandler) {
	logsRead := authMiddleware.RequireAPIPermission(model.PermissionLogsRead)
	// Leaving a host's lines out of the logs is a log mutation, like the
	// retention settings: logs:write (permissions.go). An API token holds only
	// legacy scopes or "*", and the route check matches logs:write literally,
	// so only a "*" token gets through, as for PUT /logs/settings.
	logsWrite := authMiddleware.RequireAPIPermission(model.PermissionSettingsWrite)

	g := v1.Group("/log-rules")
	g.GET("", h.List, logsRead)
	g.GET("/:proxyHostId", h.Get, logsRead)
	g.PUT("/:proxyHostId", h.Update, logsWrite)
}

func registerWAFTestRoutes(v1 *echo.Group, h *handler.WAFTestHandler) {
	// WAF self-test is read-only diagnostics over the WAF → waf:read (H2).
	wafRead := authMiddleware.RequireAPIPermission(model.PermissionWAFRead)

	g := v1.Group("/waf-test")
	g.GET("/patterns", echo.WrapHandler(http.HandlerFunc(h.ListPatterns)), wafRead)
	g.POST("/test", echo.WrapHandler(http.HandlerFunc(h.Test)), wafRead)
	g.POST("/test-all", echo.WrapHandler(http.HandlerFunc(h.TestAll)), wafRead)
}

func registerWAFRoutes(v1 *echo.Group, h *handler.WAFHandler) {
	wafRead := authMiddleware.RequireAPIPermission(model.PermissionWAFRead)
	wafWrite := authMiddleware.RequireAPIPermission(model.PermissionWAFWrite)

	g := v1.Group("/waf")
	g.GET("/rules", echo.WrapHandler(http.HandlerFunc(h.GetRules)), wafRead)
	g.GET("/hosts", echo.WrapHandler(http.HandlerFunc(h.GetHostConfigs)), wafRead)
	g.GET("/hosts/:id/config", echo.WrapHandler(http.HandlerFunc(h.GetHostConfig)), wafRead)
	g.GET("/hosts/:id/history", echo.WrapHandler(http.HandlerFunc(h.GetPolicyHistory)), wafRead)
	// Every rule behind one WAF event, not just the one the log row kept (#306).
	g.GET("/events/:logId/rules", h.GetEventRules, wafRead)
	g.POST("/hosts/:id/rules/:ruleId/disable", handler.WithUsername(h.DisableRule), wafWrite)
	g.POST("/hosts/:id/exclusions", handler.WithUsername(h.AddExclusions), wafWrite)
	g.POST("/rules/disable-by-host", handler.WithUsername(h.DisableRuleByHost), wafWrite)
	g.DELETE("/hosts/:id/rules/:ruleId/disable", handler.WithUsername(h.EnableRule), wafWrite)
	g.GET("/global/rules", echo.WrapHandler(http.HandlerFunc(h.GetGlobalRules)), wafRead)
	g.GET("/global/exclusions", echo.WrapHandler(http.HandlerFunc(h.GetGlobalExclusions)), wafRead)
	g.GET("/global/history", echo.WrapHandler(http.HandlerFunc(h.GetGlobalPolicyHistory)), wafRead)
	g.POST("/global/rules/:ruleId/disable", handler.WithUsername(h.DisableGlobalRule), wafWrite)
	g.DELETE("/global/rules/:ruleId/disable", handler.WithUsername(h.EnableGlobalRule), wafWrite)
}

func registerExploitRuleRoutes(v1 *echo.Group, h *handler.ExploitBlockRuleHandler) {
	// Exploit-block rules are WAF-adjacent security rules → waf scopes (H2).
	wafRead := authMiddleware.RequireAPIPermission(model.PermissionWAFRead)
	wafWrite := authMiddleware.RequireAPIPermission(model.PermissionWAFWrite)

	g := v1.Group("/exploit-rules")
	g.GET("", echo.WrapHandler(http.HandlerFunc(h.ListRules)), wafRead)
	g.GET("/:id", echo.WrapHandler(http.HandlerFunc(h.GetRule)), wafRead)
	g.POST("", handler.WithUsername(h.CreateRule), wafWrite)
	g.PUT("/:id", handler.WithUsername(h.UpdateRule), wafWrite)
	g.DELETE("/:id", handler.WithUsername(h.DeleteRule), wafWrite)
	g.POST("/:id/toggle", handler.WithUsername(h.ToggleRule), wafWrite)
	g.POST("/:id/global-exclude", handler.WithUsername(h.AddGlobalExclusion), wafWrite)
	g.DELETE("/:id/global-exclude", handler.WithUsername(h.RemoveGlobalExclusion), wafWrite)
	g.GET("/hosts", echo.WrapHandler(http.HandlerFunc(h.ListHostsWithExploitBlocking)), wafRead)
	g.GET("/hosts/:hostId/rules", echo.WrapHandler(http.HandlerFunc(h.GetHostRules)), wafRead)
	g.POST("/hosts/:hostId/rules/:ruleId/exclude", handler.WithUsername(h.AddHostExclusion), wafWrite)
	g.DELETE("/hosts/:hostId/rules/:ruleId/exclude", handler.WithUsername(h.RemoveHostExclusion), wafWrite)
}

func registerAccessListRoutes(v1 *echo.Group, h *handler.AccessListHandler) {
	// Access lists are applied to proxy hosts → proxy scopes (H2).
	proxyRead := authMiddleware.RequireAPIPermission(model.PermissionProxyRead)
	proxyWrite := authMiddleware.RequireAPIPermission(model.PermissionProxyWrite)
	proxyDelete := authMiddleware.RequireAPIPermission(model.PermissionProxyDelete)

	g := v1.Group("/access-lists")
	g.GET("", h.List, proxyRead)
	g.POST("", h.Create, proxyWrite)
	g.GET("/:id", h.Get, proxyRead)
	g.PUT("/:id", h.Update, proxyWrite)
	g.DELETE("/:id", h.Delete, proxyDelete)
	// Allows a domain that waits for review again (#320). The token scope is
	// the list PUT's; the handler also checks every other list using the name.
	g.POST("/:id/dns-confirm", h.ConfirmDNS, proxyWrite)
}

// registerExceptionDNSRoutes: "allow again" for a domain that waits for
// review in the exception lists (#320). Each route takes the token scope of
// its lists' PUT (proxy for a host's lists and the global URI block,
// settings for the global geo and rate limit defaults and the global trusted
// list); middleware/permissions.go gives each the RBAC of that PUT. The
// handler also checks every other list that uses the name.
func registerExceptionDNSRoutes(v1 *echo.Group, h *handler.ExceptionDNSHandler) {
	proxyWrite := authMiddleware.RequireAPIPermission(model.PermissionProxyWrite)
	settingsWrite := authMiddleware.RequireAPIPermission(model.PermissionSettingsWrite)

	v1.POST("/proxy-hosts/:id/dns-confirm", h.ConfirmHost, proxyWrite)
	v1.POST("/global-uri-block/dns-confirm", h.ConfirmGlobalURIBlock, proxyWrite)
	v1.POST("/settings/global-geo/dns-confirm", h.ConfirmGlobalGeo, settingsWrite)
	v1.POST("/settings/global-rate-limit/dns-confirm", h.ConfirmGlobalRateLimit, settingsWrite)
	v1.POST("/system-settings/trusted-dns-confirm", h.ConfirmTrusted, settingsWrite)
}

// registerAuthProviderRoutes wires the ForwardAuth provider CRUD (#179). Auth
// providers gate proxy hosts → proxy scopes.
func registerAuthProviderRoutes(v1 *echo.Group, h *handler.AuthProviderHandler) {
	proxyRead := authMiddleware.RequireAPIPermission(model.PermissionProxyRead)
	proxyWrite := authMiddleware.RequireAPIPermission(model.PermissionProxyWrite)
	proxyDelete := authMiddleware.RequireAPIPermission(model.PermissionProxyDelete)

	g := v1.Group("/auth-providers")
	g.GET("", h.List, proxyRead)
	g.POST("", h.Create, proxyWrite)
	g.GET("/:id", h.Get, proxyRead)
	g.PUT("/:id", h.Update, proxyWrite)
	g.DELETE("/:id", h.Delete, proxyDelete)
}

func registerRedirectHostRoutes(v1 *echo.Group, h *handler.RedirectHostHandler) {
	// Redirect hosts are proxy-host-like resources → proxy scopes (H2).
	proxyRead := authMiddleware.RequireAPIPermission(model.PermissionProxyRead)
	proxyWrite := authMiddleware.RequireAPIPermission(model.PermissionProxyWrite)
	proxyDelete := authMiddleware.RequireAPIPermission(model.PermissionProxyDelete)

	g := v1.Group("/redirect-hosts")
	g.GET("", h.List, proxyRead)
	g.POST("", h.Create, proxyWrite)
	g.POST("/sync", h.SyncAll, proxyWrite)
	g.GET("/:id", h.Get, proxyRead)
	g.PUT("/:id", h.Update, proxyWrite)
	g.DELETE("/:id", h.Delete, proxyDelete)
}

func registerGeoRoutes(v1 *echo.Group, h *handler.GeoHandler) {
	// GeoIP filtering is per-proxy-host configuration → proxy scopes (H2).
	proxyRead := authMiddleware.RequireAPIPermission(model.PermissionProxyRead)
	proxyWrite := authMiddleware.RequireAPIPermission(model.PermissionProxyWrite)
	settingsRead := authMiddleware.RequireAPIPermission(model.PermissionSettingsRead)
	settingsWrite := authMiddleware.RequireAPIPermission(model.PermissionSettingsWrite)

	// Global geo default (#198) — settings-scoped singleton.
	v1.GET("/settings/global-geo", h.GetGlobal, settingsRead)
	v1.PUT("/settings/global-geo", h.UpdateGlobal, settingsWrite)
	v1.GET("/proxy-hosts/:id/geo", h.GetByProxyHost, proxyRead)
	v1.POST("/proxy-hosts/:id/geo", h.SetForProxyHost, proxyWrite)
	v1.PUT("/proxy-hosts/:id/geo", h.UpdateForProxyHost, proxyWrite)
	v1.DELETE("/proxy-hosts/:id/geo", h.DeleteForProxyHost, proxyWrite)
	v1.POST("/proxy-hosts/:id/priority-addresses", h.AddPriorityAddress, proxyWrite)
	v1.DELETE("/proxy-hosts/:id/priority-addresses", h.RemovePriorityAddress, proxyWrite)
	v1.GET("/geo/countries", h.GetCountryCodes, proxyRead)
}

func registerSecurityRoutes(v1 *echo.Group, h *handler.SecurityHandler) {
	// All security features here are per-proxy-host (or global) proxy
	// configuration, so they map to the proxy scopes (H2).
	proxyRead := authMiddleware.RequireAPIPermission(model.PermissionProxyRead)
	proxyWrite := authMiddleware.RequireAPIPermission(model.PermissionProxyWrite)
	proxyDelete := authMiddleware.RequireAPIPermission(model.PermissionProxyDelete)

	// Rate limit (per proxy host)
	v1.GET("/proxy-hosts/:proxyHostId/rate-limit", h.GetRateLimit, proxyRead)
	v1.PUT("/proxy-hosts/:proxyHostId/rate-limit", h.UpsertRateLimit, proxyWrite)
	v1.DELETE("/proxy-hosts/:proxyHostId/rate-limit", h.DeleteRateLimit, proxyDelete)

	// Fail2ban (per proxy host)
	v1.GET("/proxy-hosts/:proxyHostId/fail2ban", h.GetFail2ban, proxyRead)
	v1.PUT("/proxy-hosts/:proxyHostId/fail2ban", h.UpsertFail2ban, proxyWrite)
	v1.DELETE("/proxy-hosts/:proxyHostId/fail2ban", h.DeleteFail2ban, proxyDelete)

	// Banned IPs
	bannedIPs := v1.Group("/banned-ips")
	bannedIPs.GET("", h.ListBannedIPs, proxyRead)
	bannedIPs.POST("", h.BanIP, proxyWrite)
	bannedIPs.POST("/bulk-unban", h.UnbanIPsBulk, proxyWrite)
	bannedIPs.DELETE("/:id", h.UnbanIP, proxyDelete)
	bannedIPs.PUT("/:id/duration", h.UpdateBanDuration, proxyWrite)
	bannedIPs.DELETE("", h.UnbanIPByAddress, proxyDelete)
	bannedIPs.GET("/history", h.GetIPBanHistory, proxyRead)
	bannedIPs.GET("/history/stats", h.GetIPBanHistoryStats, proxyRead)
	bannedIPs.GET("/history/ip/:ip", h.GetIPBanHistoryByIP, proxyRead)
	bannedIPs.GET("/stats/ip/:ip", h.GetBannedIPStats, proxyRead)

	// Bot filter (per proxy host)
	v1.GET("/proxy-hosts/:proxyHostId/bot-filter", h.GetBotFilter, proxyRead)
	v1.PUT("/proxy-hosts/:proxyHostId/bot-filter", h.UpsertBotFilter, proxyWrite)
	v1.DELETE("/proxy-hosts/:proxyHostId/bot-filter", h.DeleteBotFilter, proxyDelete)
	v1.GET("/bots/known", h.GetKnownBots, proxyRead)

	// Global bot filter default (#198) — settings-scoped singleton.
	settingsRead := authMiddleware.RequireAPIPermission(model.PermissionSettingsRead)
	settingsWrite := authMiddleware.RequireAPIPermission(model.PermissionSettingsWrite)
	// Global rate-limit default (#198 slice 5) — settings-scoped singleton.
	v1.GET("/settings/global-rate-limit", h.GetGlobalRateLimit, settingsRead)
	v1.PUT("/settings/global-rate-limit", h.UpdateGlobalRateLimit, settingsWrite)
	// Same shape as the sibling global-* singletons: the closure here gates API
	// tokens only, and session users are gated by the central registry in
	// middleware/permissions.go, which maps this pair to waf:read / waf:write.
	// Verified with a role holding only waf:*: both calls answer 200.
	v1.GET("/settings/global-fail2ban", h.GetGlobalFail2ban, settingsRead)
	v1.PUT("/settings/global-fail2ban", h.UpdateGlobalFail2ban, settingsWrite)
	// Global WAF default (#198 slice 6) — settings-scoped singleton.
	v1.GET("/settings/global-waf", h.GetGlobalWAF, settingsRead)
	v1.PUT("/settings/global-waf", h.UpdateGlobalWAF, settingsWrite)
	v1.GET("/settings/global-bot-filter", h.GetGlobalBotFilter, settingsRead)
	v1.PUT("/settings/global-bot-filter", h.UpdateGlobalBotFilter, settingsWrite)
	// How many hosts each global default above reaches; read by the caption
	// under each global default page, so it is gated like those pages' GETs.
	v1.GET("/settings/global-defaults/usage", h.GetGlobalDefaultsUsage, settingsRead)

	// URI block (per proxy host)
	v1.GET("/uri-blocks", h.ListAllURIBlocks, proxyRead)
	v1.POST("/uri-blocks/bulk-add-rule", h.BulkAddURIBlockRule, proxyWrite)
	v1.GET("/proxy-hosts/:proxyHostId/uri-block", h.GetURIBlock, proxyRead)
	v1.PUT("/proxy-hosts/:proxyHostId/uri-block", h.UpsertURIBlock, proxyWrite)
	v1.DELETE("/proxy-hosts/:proxyHostId/uri-block", h.DeleteURIBlock, proxyDelete)
	v1.POST("/proxy-hosts/:proxyHostId/uri-block/rules", h.AddURIBlockRule, proxyWrite)
	v1.DELETE("/proxy-hosts/:proxyHostId/uri-block/rules/:ruleId", h.RemoveURIBlockRule, proxyDelete)

	// Global URI block
	v1.GET("/global-uri-block", h.GetGlobalURIBlock, proxyRead)
	v1.PUT("/global-uri-block", h.UpdateGlobalURIBlock, proxyWrite)
	v1.POST("/global-uri-block/rules", h.AddGlobalURIBlockRule, proxyWrite)
	v1.DELETE("/global-uri-block/rules/:ruleId", h.RemoveGlobalURIBlockRule, proxyDelete)

	// Security headers (per proxy host)
	v1.GET("/proxy-hosts/:proxyHostId/security-headers", h.GetSecurityHeaders, proxyRead)
	v1.PUT("/proxy-hosts/:proxyHostId/security-headers", h.UpsertSecurityHeaders, proxyWrite)
	v1.DELETE("/proxy-hosts/:proxyHostId/security-headers", h.DeleteSecurityHeaders, proxyDelete)
	v1.GET("/security-headers/presets", h.GetSecurityHeaderPresets, proxyRead)
	v1.POST("/proxy-hosts/:proxyHostId/security-headers/preset/:preset", h.ApplySecurityHeaderPreset, proxyWrite)

	// Global security headers default (#198 slice 3) — settings-scoped singleton.
	v1.GET("/settings/global-security-headers", h.GetGlobalSecurityHeaders, settingsRead)
	v1.PUT("/settings/global-security-headers", h.UpdateGlobalSecurityHeaders, settingsWrite)

	// Upstream (per proxy host)
	v1.GET("/proxy-hosts/:proxyHostId/upstream", h.GetUpstream, proxyRead)
	v1.PUT("/proxy-hosts/:proxyHostId/upstream", h.UpsertUpstream, proxyWrite)
	v1.DELETE("/proxy-hosts/:proxyHostId/upstream", h.DeleteUpstream, proxyDelete)
	v1.GET("/upstreams/:id/health", h.GetUpstreamHealth, proxyRead)
}

func registerSettingsRoutes(v1 *echo.Group, h *handler.SettingsHandler) {
	settingsRead := authMiddleware.RequireAPIPermission(model.PermissionSettingsRead)
	settingsWrite := authMiddleware.RequireAPIPermission(model.PermissionSettingsWrite)

	settings := v1.Group("/settings")
	settings.GET("", h.GetGlobalSettings, settingsRead)
	settings.PUT("", h.UpdateGlobalSettings, settingsWrite)
	settings.POST("/reset", h.ResetGlobalSettings, settingsWrite)
	settings.GET("/presets", h.GetSettingsPresets, settingsRead)
	settings.POST("/preset/:preset", h.ApplySettingsPreset, settingsWrite)

	dashboard := v1.Group("/dashboard")
	dashboard.GET("", h.GetDashboard, settingsRead)
	dashboard.GET("/health", h.GetSystemHealth, settingsRead)
	dashboard.GET("/health/history", h.GetSystemHealthHistory, settingsRead)
	dashboard.GET("/stats/hourly", h.GetHourlyStats, settingsRead)
	dashboard.GET("/containers", h.GetDockerStats, settingsRead)
	dashboard.GET("/geoip-stats", h.GetGeoIPStats, settingsRead)

	v1.GET("/docker/containers", h.ListDockerContainers, settingsRead)

	backupRead := authMiddleware.RequireAPIPermission(model.PermissionBackupRead)
	backupCreate := authMiddleware.RequireAPIPermission(model.PermissionBackupCreate)
	backupRestore := authMiddleware.RequireAPIPermission(model.PermissionBackupRestore)

	backups := v1.Group("/backups")
	backups.GET("", h.ListBackups, backupRead)
	backups.POST("", h.CreateBackup, backupCreate)
	backups.POST("/upload-restore", h.UploadAndRestoreBackup, backupRestore)
	backups.GET("/stats", h.GetBackupStats, backupRead)
	backups.GET("/:id", h.GetBackup, backupRead)
	backups.GET("/:id/download", h.DownloadBackup, backupCreate) // the file holds every stored secret
	backups.DELETE("/:id", h.DeleteBackup, backupCreate)
	backups.POST("/:id/restore", h.RestoreBackup, backupRestore)
}

func registerTrafficRoutes(v1 *echo.Group, h *handler.TrafficHandler) {
	read := authMiddleware.RequireAPIPermission("dashboard:read")
	g := v1.Group("/traffic")
	g.GET("/summary", h.Summary, read)
	g.GET("/timeseries", h.Timeseries, read)
	g.GET("/realtime", h.Realtime, read)
	g.GET("/export", h.Export, read)
}

func registerSystemLogRoutes(v1 *echo.Group, h *handler.SystemLogHandler) {
	// System logs are administrative observability data → settings scopes (H2).
	settingsRead := authMiddleware.RequireAPIPermission(model.PermissionSettingsRead)
	settingsWrite := authMiddleware.RequireAPIPermission(model.PermissionSettingsWrite)

	g := v1.Group("/system-logs")
	g.GET("", h.List, settingsRead)
	g.GET("/stats", h.GetStats, settingsRead)
	g.POST("/cleanup", h.Cleanup, settingsWrite)
	g.GET("/sources", h.GetSources, settingsRead)
	g.GET("/levels", h.GetLevels, settingsRead)
}

func registerSystemSettingsRoutes(v1 *echo.Group, h *handler.SystemSettingsHandler) {
	settingsRead := authMiddleware.RequireAPIPermission(model.PermissionSettingsRead)
	settingsWrite := authMiddleware.RequireAPIPermission(model.PermissionSettingsWrite)

	g := v1.Group("/system-settings")
	g.GET("", h.GetSystemSettings, settingsRead)
	g.PUT("", h.UpdateSystemSettings, settingsWrite)
	g.POST("/trusted-addresses", h.AddTrustedAddress, settingsWrite)
	g.DELETE("/trusted-addresses", h.RemoveTrustedAddress, settingsWrite)
	g.GET("/geoip/status", h.GetGeoIPStatus, settingsRead)
	g.POST("/geoip/update", h.UpdateGeoIPDatabases, settingsWrite)
	g.GET("/geoip/history", h.GetGeoIPHistory, settingsRead)
	g.GET("/update/check", h.CheckUpdate, settingsRead)
	g.POST("/acme/test", h.TestACME, settingsWrite)

	g.GET("/log-files", h.ListLogFiles, settingsRead)
	g.GET("/log-files/:filename/download", h.DownloadLogFile, settingsRead)
	g.GET("/log-files/:filename/view", h.ViewLogFile, settingsRead)
	g.DELETE("/log-files/:filename", h.DeleteLogFile, settingsWrite)
	g.POST("/log-files/archive/check", h.CheckRawLogArchive, settingsWrite)
	g.POST("/log-files/archive/init", h.InitRawLogArchive, settingsWrite)
	g.POST("/log-files/archive/run", h.RunRawLogArchive, settingsWrite)
	g.POST("/log-files/rotate", h.TriggerLogRotation, settingsWrite)

	g.GET("/logs", h.GetSystemLogConfig, settingsRead)
	g.PUT("/logs", h.UpdateSystemLogConfig, settingsWrite)
}

// registerRawLogReclaimRoutes: the opt-in removal of the raw_log copies kept in
// old compressed logs, a Maintenance setting.
func registerRawLogReclaimRoutes(v1 *echo.Group, h *handler.RawLogReclaimHandler) {
	settingsRead := authMiddleware.RequireAPIPermission(model.PermissionSettingsRead)
	settingsWrite := authMiddleware.RequireAPIPermission(model.PermissionSettingsWrite)

	g := v1.Group("/system-settings/log-storage/raw-reclaim")
	g.GET("", h.GetStatus, settingsRead)
	g.POST("/start", h.Start, settingsWrite)
	g.POST("/stop", h.Stop, settingsWrite)
}

func registerAuditLogRoutes(v1 *echo.Group, h *handler.AuditLogHandler) {
	// Audit logs are administrative read-only observability data.
	auditRead := authMiddleware.RequireAPIPermission(model.PermissionSettingsRead)

	g := v1.Group("/audit-logs")
	g.GET("", h.ListAuditLogs, auditRead)
	g.GET("/actions", h.GetActions, auditRead)
	g.GET("/resource-types", h.GetResourceTypes, auditRead)
	g.GET("/api-tokens", h.ListAPITokenUsage, auditRead)
}

func registerChallengeConfigRoutes(v1 *echo.Group, h *handler.ChallengeHandler) {
	// Global challenge config is a settings-level concern; per-proxy-host
	// challenge config maps to proxy scopes (H2).
	settingsRead := authMiddleware.RequireAPIPermission(model.PermissionSettingsRead)
	settingsWrite := authMiddleware.RequireAPIPermission(model.PermissionSettingsWrite)
	proxyRead := authMiddleware.RequireAPIPermission(model.PermissionProxyRead)
	proxyWrite := authMiddleware.RequireAPIPermission(model.PermissionProxyWrite)

	challengeConfig := v1.Group("/challenge-config")
	challengeConfig.GET("", h.GetGlobalConfig, settingsRead)
	challengeConfig.PUT("", h.UpdateGlobalConfig, settingsWrite)
	challengeConfig.GET("/stats", h.GetStats, settingsRead)

	v1.GET("/proxy-hosts/:id/challenge", h.GetProxyHostConfig, proxyRead)
	v1.PUT("/proxy-hosts/:id/challenge", h.UpdateProxyHostConfig, proxyWrite)
	v1.DELETE("/proxy-hosts/:id/challenge", h.DeleteProxyHostConfig, proxyWrite)
}

func registerCloudProviderRoutes(v1 *echo.Group, h *handler.CloudProviderHandler) {
	// Provider catalog is a settings-level concern; per-proxy-host blocked
	// providers map to proxy scopes (H2).
	settingsRead := authMiddleware.RequireAPIPermission(model.PermissionSettingsRead)
	settingsWrite := authMiddleware.RequireAPIPermission(model.PermissionSettingsWrite)
	proxyRead := authMiddleware.RequireAPIPermission(model.PermissionProxyRead)
	proxyWrite := authMiddleware.RequireAPIPermission(model.PermissionProxyWrite)

	// Global cloud-provider blocking default (#198 slice 4) — settings-scoped singleton.
	v1.GET("/settings/global-cloud-providers", h.GetGlobal, settingsRead)
	v1.PUT("/settings/global-cloud-providers", h.UpdateGlobal, settingsWrite)

	g := v1.Group("/cloud-providers")
	g.GET("", h.ListProviders, settingsRead)
	g.GET("/by-region", h.ListProvidersByRegion, settingsRead)
	g.GET("/:slug", h.GetProvider, settingsRead)
	g.POST("", h.CreateProvider, settingsWrite)
	g.PUT("/:slug", h.UpdateProvider, settingsWrite)
	g.DELETE("/:slug", h.DeleteProvider, settingsWrite)

	v1.GET("/proxy-hosts/:proxyHostId/blocked-cloud-providers", h.GetBlockedProviders, proxyRead)
	v1.PUT("/proxy-hosts/:proxyHostId/blocked-cloud-providers", h.SetBlockedProviders, proxyWrite)
}

func registerFilterSubscriptionRoutes(v1 *echo.Group, h *handler.FilterSubscriptionHandler) {
	// Filter subscriptions are security block-lists applied to proxy hosts →
	// proxy scopes (H2).
	proxyRead := authMiddleware.RequireAPIPermission(model.PermissionProxyRead)
	proxyWrite := authMiddleware.RequireAPIPermission(model.PermissionProxyWrite)
	proxyDelete := authMiddleware.RequireAPIPermission(model.PermissionProxyDelete)

	g := v1.Group("/filter-subscriptions")
	// Registered before /:id so "match" is not read as a subscription id.
	g.GET("/match", h.Match, proxyRead)
	g.GET("/catalog", h.GetCatalog, proxyRead)
	g.POST("/catalog/subscribe", h.SubscribeFromCatalog, proxyWrite)
	g.GET("", h.List, proxyRead)
	g.POST("", h.Create, proxyWrite)
	g.GET("/:id", h.GetByID, proxyRead)
	g.PUT("/:id", h.Update, proxyWrite)
	g.DELETE("/:id", h.Delete, proxyDelete)
	g.POST("/:id/refresh", h.Refresh, proxyWrite)
	g.GET("/:id/exclusions", h.ListExclusions, proxyRead)
	g.POST("/:id/exclusions/:hostId", h.AddExclusion, proxyWrite)
	g.DELETE("/:id/exclusions/:hostId", h.RemoveExclusion, proxyDelete)
	g.GET("/:id/entry-exclusions", h.ListEntryExclusions, proxyRead)
	g.POST("/:id/entry-exclusions", h.AddEntryExclusion, proxyWrite)
	g.DELETE("/:id/entry-exclusions", h.RemoveEntryExclusion, proxyDelete)
}

func registerTestRoutes(v1 *echo.Group, c *Container) {
	test := v1.Group("/test")
	// Diagnostic/self-check endpoints are administrative reads → settings:read.
	// No-op for session requests (H2).
	test.Use(authMiddleware.RequireAPIPermission(model.PermissionSettingsRead))

	test.POST("/nginx-config", func(ec echo.Context) error {
		if err := c.Nginx.TestConfig(ec.Request().Context()); err != nil {
			return ec.JSON(http.StatusBadRequest, map[string]string{
				"status": "error",
				"error":  err.Error(),
			})
		}
		return ec.JSON(http.StatusOK, map[string]string{
			"status":  "ok",
			"message": "Nginx configuration is valid",
		})
	})

	test.POST("/proxy-host/:id", func(ec echo.Context) error {
		id := ec.Param("id")
		host, err := c.Services.ProxyHost.GetByID(ec.Request().Context(), id)
		if err != nil {
			if status, msg, ok := handler.ClientStatusForDBError(err); ok {
				return ec.JSON(status, map[string]string{
					"status": "error",
					"error":  msg,
				})
			}
			return ec.JSON(http.StatusInternalServerError, map[string]string{
				"status": "error",
				"error":  handler.SafeErrorMessage(err),
			})
		}
		if host == nil {
			return ec.JSON(http.StatusNotFound, map[string]string{
				"status": "error",
				"error":  "Proxy host not found",
			})
		}

		// A loopback forward host is the machine nginx runs on, but from the
		// API container it is the API's own namespace: a free port reads as
		// offline and a port the API listens on (8080) as online, whatever the
		// backend does. Only nginx can answer for it. (#408)
		loopback := forwardHostIsLoopback(host.ForwardHost)

		if host.IsStream() {
			if loopback && model.NormalizeStreamProtocol(host.StreamProtocol) == model.StreamProtocolTCP {
				forwardHost := model.NormalizeForwardHost(host.ForwardHost)
				port := strconv.Itoa(host.ForwardPort)
				resp := map[string]interface{}{
					"status":   config.StatusOK,
					"host":     host,
					"upstream": net.JoinHostPort(forwardHost, port),
				}
				if !probeStreamViaNginx(ec.Request().Context(), c.Config.NginxContainer, forwardHost, port) {
					resp["status"] = config.StatusError
					resp["error"] = "Connection failed"
				}
				return ec.JSON(http.StatusOK, resp)
			}
			result, err := service.NewProxyHostTester().TestUpstream(ec.Request().Context(), host)
			if err != nil {
				return ec.JSON(http.StatusInternalServerError, map[string]string{
					"status": "error",
					"error":  handler.SafeErrorMessage(err),
				})
			}
			if !result.Success && model.NormalizeStreamProtocol(host.StreamProtocol) == model.StreamProtocolTCP &&
				probeUpstreamFromNginx(host.ForwardHost) &&
				probeStreamViaNginx(ec.Request().Context(), c.Config.NginxContainer,
					model.NormalizeForwardHost(host.ForwardHost), strconv.Itoa(host.ForwardPort)) {
				// The same retry HTTP hosts get: a private or IPv6 backend can
				// sit on a docker network only nginx, in host network mode,
				// reaches. (#440)
				return ec.JSON(http.StatusOK, map[string]interface{}{
					"status":   config.StatusOK,
					"host":     host,
					"upstream": result.Domain,
				})
			}
			status := config.StatusOK
			if !result.Success {
				status = config.StatusError
			}
			return ec.JSON(http.StatusOK, map[string]interface{}{
				"status":           status,
				"host":             host,
				"upstream":         result.Domain,
				"response_time_ms": result.ResponseTime,
				"error":            result.Error,
			})
		}

		upstreamURL := upstreamProbeURL(host)
		domain := host.ProbeDomain()
		if !loopback {
			client := &http.Client{
				Timeout: 5 * time.Second,
				Transport: &http.Transport{
					TLSClientConfig: &tls.Config{InsecureSkipVerify: true, ServerName: domain},
				},
				CheckRedirect: func(req *http.Request, via []*http.Request) error {
					return http.ErrUseLastResponse
				},
			}

			req, err := upstreamProbeRequest(upstreamURL, domain)
			if err != nil {
				return ec.JSON(http.StatusOK, map[string]interface{}{
					"status":   config.StatusError,
					"error":    "Failed to create request",
					"host":     host,
					"upstream": upstreamURL,
				})
			}
			if resp, err := client.Do(req); err == nil {
				defer resp.Body.Close()
				return ec.JSON(http.StatusOK, map[string]interface{}{
					"status":      config.StatusOK,
					"host":        host,
					"upstream":    upstreamURL,
					"status_code": resp.StatusCode,
				})
			}
		}

		// A loopback forward host goes to the nginx container straight away. A
		// private IP (docker internal) or an IPv6 address is retried there.
		if loopback || probeUpstreamFromNginx(host.ForwardHost) {
			if code := probeUpstreamViaNginx(ec.Request().Context(), c.Config.NginxContainer, upstreamURL, domain); code > 0 {
				return ec.JSON(http.StatusOK, map[string]interface{}{
					"status":      config.StatusOK,
					"host":        host,
					"upstream":    upstreamURL,
					"status_code": code,
				})
			}
		}
		return ec.JSON(http.StatusOK, map[string]interface{}{
			"status":   config.StatusError,
			"error":    "Connection failed",
			"host":     host,
			"upstream": upstreamURL,
		})
	})

	test.GET("/system/self-check", c.Handlers.Settings.SelfCheck)
	test.GET("/backup-restore", c.Handlers.Settings.TestBackupRestore)
	test.GET("/dashboard/queries", c.Handlers.Settings.TestDashboardQueries)
}

// upstreamProbeURL is the URL the proxy host list's health check probes. An
// IPv6 forward host is bracketed exactly once, whether it is stored bare or,
// by an older version or a restored backup, already in brackets. (#314)
func upstreamProbeURL(host *model.ProxyHost) string {
	return fmt.Sprintf("%s://%s", host.ForwardScheme, net.JoinHostPort(model.NormalizeForwardHost(host.ForwardHost), strconv.Itoa(host.ForwardPort)))
}

func upstreamProbeRequest(upstreamURL, domain string) (*http.Request, error) {
	req, err := http.NewRequest(http.MethodHead, upstreamURL, nil)
	if err == nil && domain != "" {
		req.Host = domain
	}
	return req, err
}

// probeUpstreamFromNginx reports whether a failed health check is retried from
// the nginx container, which runs in host network mode and so reaches what the
// API container may not: a private address can sit on a docker network only
// the host routes to, and no IPv6 address is reachable from the API's default
// network, which has IPv6 disabled. (#314)
func probeUpstreamFromNginx(forwardHost string) bool {
	ip := net.ParseIP(model.NormalizeForwardHost(forwardHost))
	return ip != nil && (ip.IsPrivate() || ip.To4() == nil)
}

// forwardHostIsLoopback reports whether the forward host names the machine
// nginx runs on, which the API container cannot reach by that name. (#408)
func forwardHostIsLoopback(forwardHost string) bool {
	h := model.NormalizeForwardHost(forwardHost)
	if strings.EqualFold(h, "localhost") {
		return true
	}
	ip := net.ParseIP(h)
	return ip != nil && (ip.IsLoopback() || ip.IsUnspecified())
}

// backendProbe asks a backend for its start page the way nginx will reach it: a
// name is looked up by nginx, which may know fewer names than this container.
func backendProbe(nginxContainer string) handler.BackendProbe {
	return func(ctx context.Context, scheme, domain, host string, port int) int {
		url := fmt.Sprintf("%s://%s", scheme, net.JoinHostPort(host, strconv.Itoa(port)))
		if net.ParseIP(host) != nil && !forwardHostIsLoopback(host) {
			if code := requestUpstream(ctx, url, domain); code > 0 {
				return code
			}
		}
		return probeUpstreamViaNginx(ctx, nginxContainer, url, domain)
	}
}

// probeUpstreamViaNginx requests the upstream from inside the nginx container,
// which dials it the way proxy_pass does. It returns the status code, or 0
// when nothing answered.
func probeUpstreamViaNginx(ctx context.Context, container, upstreamURL, domain string) int {
	probeCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	args := append([]string{"exec", container, "curl"}, upstreamProbeCurlArgs(upstreamURL, domain)...)
	output, err := exec.CommandContext(probeCtx, "docker", args...).CombinedOutput()
	if err != nil {
		return 0
	}
	code, _ := strconv.Atoi(strings.TrimSpace(string(output)))
	return code
}

// upstreamProbeCurlArgs names the site in the request and, for HTTPS, in the TLS
// handshake too, as proxy_ssl_name does. curl takes that name from the URL, so
// the URL names the site and --connect-to says where to connect.
func upstreamProbeCurlArgs(upstreamURL, domain string) []string {
	args := []string{"-sk", "--head", "--max-time", "4", "-o", "/dev/null", "-w", "%{http_code}"}
	if domain != "" {
		args = append(args, "--header", "Host: "+domain)
		if target, ok := strings.CutPrefix(upstreamURL, "https://"); ok {
			args = append(args, "--connect-to", "::"+target)
			upstreamURL = "https://" + domain + "/"
		}
	}
	return append(args, upstreamURL)
}

// probeStreamViaNginx opens a TCP connection to a stream upstream from inside
// the nginx container. (#408)
func probeStreamViaNginx(ctx context.Context, container, forwardHost, port string) bool {
	probeCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	return exec.CommandContext(probeCtx, "docker", "exec", container,
		"nc", "-z", "-w", "3", "--", forwardHost, port).Run() == nil
}

// registerMaintenanceRoutes: maintenance mode (#419), a host's switch and own
// page, and the page shared by the hosts without one.
func registerMaintenanceRoutes(v1 *echo.Group, h *handler.MaintenanceHandler) {
	proxyRead := authMiddleware.RequireAPIPermission(model.PermissionProxyRead)
	proxyWrite := authMiddleware.RequireAPIPermission(model.PermissionProxyWrite)
	settingsRead := authMiddleware.RequireAPIPermission(model.PermissionSettingsRead)
	settingsWrite := authMiddleware.RequireAPIPermission(model.PermissionSettingsWrite)
	v1.GET("/proxy-hosts/:proxyHostId/maintenance", h.GetHost, proxyRead)
	v1.PUT("/proxy-hosts/:proxyHostId/maintenance", h.UpdateHost, proxyWrite)
	v1.GET("/settings/maintenance-page", h.GetPage, settingsRead)
	v1.PUT("/settings/maintenance-page", h.UpdatePage, settingsWrite)
	v1.DELETE("/settings/maintenance-page", h.ResetPage, settingsWrite)
}

// registerErrorPageRoutes: the operator's HTML for NPG's own error pages (#335).
func registerErrorPageRoutes(v1 *echo.Group, h *handler.ErrorPageHandler) {
	settingsRead := authMiddleware.RequireAPIPermission(model.PermissionSettingsRead)
	settingsWrite := authMiddleware.RequireAPIPermission(model.PermissionSettingsWrite)
	v1.GET("/settings/error-pages", h.List, settingsRead)
	v1.PUT("/settings/error-pages/:status", h.Update, settingsWrite)
	v1.DELETE("/settings/error-pages/:status", h.Reset, settingsWrite)
}
