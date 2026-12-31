package service

import (
	"context"
	"fmt"
	"log"
	"net"
	"slices"
	"strconv"
	"strings"
	"time"

	"golang.org/x/sync/singleflight"

	"nginx-proxy-guard/internal/config"
	"nginx-proxy-guard/internal/model"
	"nginx-proxy-guard/internal/repository"
	"nginx-proxy-guard/pkg/cache"
)

// SecurityService handles business logic for security features:
// rate limiting, banned IPs, bot filters, security headers, upstreams, URI blocks.
type SecurityService struct {
	rateLimitRepo    *repository.RateLimitRepository
	botFilterRepo    *repository.BotFilterRepository
	secHeadersRepo   *repository.SecurityHeadersRepository
	upstreamRepo     *repository.UpstreamRepository
	proxyHostRepo    *repository.ProxyHostRepository
	proxyHostService *ProxyHostService
	historyRepo      *repository.IPBanHistoryRepository
	uriBlockRepo     *repository.URIBlockRepository
	redisCache       *cache.RedisClient
	nginxReloader    *NginxReloader

	// globalBotFilterRepo backs the singleton global bot-filter default (#198).
	// Injected via SetGlobalBotFilterRepo so the constructor signature (and its
	// bootstrap call site) stays unchanged.
	globalBotFilterRepo  *repository.GlobalBotFilterRepository
	globalSecHeadersRepo *repository.GlobalSecurityHeadersRepository // global security-headers default (#198 slice 3)
	globalRateLimitRepo  *repository.GlobalRateLimitRepository       // global rate-limit default (#198 slice 5)
	globalWAFRepo        *repository.GlobalWAFRepository             // global WAF default (#198 slice 6)

	bannedIPStatsRepo *repository.BannedIPStatsRepository // per-IP summary behind a banned address (#242)
	geo               countryLooker                       // where a banned address is, for the list (#369)

	// systemSettingsRepo backs the global jail's enable-time precondition:
	// behind a CDN with no trusted proxy configured, the address the jail sees
	// is the edge, and one global ban takes every site down for everyone
	// behind that edge (#275).
	systemSettingsRepo *repository.SystemSettingsRepository

	dns dnsScopeSyncer // DNS entry service (SetDNSEntries, #320); nil: names are only stored

	backendAccepts func(ctx context.Context, host string, port int) bool // SetBackendDial
	poolChecks     singleflight.Group
}

// SetBackendDial wires the connection test of the host monitor. A few run at a
// time, for all requests together: one that fails starts a process in the proxy
// container.
func (s *SecurityService) SetBackendDial(accepts func(ctx context.Context, host string, port int) bool) {
	slots := make(chan struct{}, hostMonitorParallel)
	s.backendAccepts = func(ctx context.Context, host string, port int) bool {
		slots <- struct{}{}
		defer func() { <-slots }()
		return accepts(ctx, host, port)
	}
}

// SetSystemSettingsRepo wires the settings the global jail's precondition needs.
func (s *SecurityService) SetSystemSettingsRepo(repo *repository.SystemSettingsRepository) {
	s.systemSettingsRepo = repo
}

// GetGlobalFail2ban returns the singleton jail for unmatched-host traffic (#275).
func (s *SecurityService) GetGlobalFail2ban(ctx context.Context) (*model.GlobalFail2banConfig, error) {
	configured, err := s.trustedProxiesConfigured(ctx)
	if err != nil {
		return nil, err
	}
	g, err := s.rateLimitRepo.GetGlobalFail2ban(ctx)
	if err != nil {
		return nil, err
	}
	g.TrustedProxiesConfigured = configured
	return g, nil
}

// UpdateGlobalFail2ban applies a partial update, refusing to switch the jail ON
// while trusted proxies are unconfigured unless the operator confirms that
// nothing sits in front of NPG.
//
// That precondition is the only real protection for a CDN deployment. With no
// trusted proxy set, nginx cannot resolve the visitor's address, so every
// request carries the CDN edge address — and a global ban on an edge address
// blocks every visitor routed through it, on every host. An address-based
// guard cannot help: with the preset off, the CDN's ranges are not in the
// trusted set at all, so there is nothing to compare against. That leaves the
// operator's word: a server the internet reaches directly has no proxy to
// trust, and refusing it outright kept those installs from the jail (#400).
//
// The check runs only when the jail is being switched on, so editing an
// enabled jail does not ask for the confirmation again.
func (s *SecurityService) UpdateGlobalFail2ban(ctx context.Context, req *model.UpdateGlobalFail2banRequest) (*model.GlobalFail2banConfig, error) {
	if err := model.ValidateGlobalFail2banRequest(req); err != nil {
		return nil, err
	}

	configured, err := s.trustedProxiesConfigured(ctx)
	if err != nil {
		return nil, err
	}
	confirmed := req.ConfirmNoProxy != nil && *req.ConfirmNoProxy
	if req.Enabled != nil && *req.Enabled && !configured && !confirmed {
		current, err := s.rateLimitRepo.GetGlobalFail2ban(ctx)
		if err != nil {
			return nil, err
		}
		if !current.Enabled {
			return nil, fmt.Errorf("%w: set Settings › Proxies in front first (trusted proxies), or confirm that no CDN or reverse proxy sits in front of NPG (confirm_no_proxy). Otherwise every request appears to come from that proxy, and one ban would keep every visitor behind it out of every host", model.ErrInvalidInput)
		}
	}

	// Keep the operator's word, or the jail switches on and never counts
	// anything (#415). A save made while trusted proxies are set withdraws it,
	// so clearing them later leaves the jail inert instead of armed against a
	// CDN edge address.
	if configured {
		no := false
		req.NoProxyConfirmed = &no
	} else if confirmed {
		yes := true
		req.NoProxyConfirmed = &yes
	}

	g, err := s.rateLimitRepo.UpdateGlobalFail2ban(ctx, req)
	if err != nil {
		return nil, err
	}
	g.TrustedProxiesConfigured = configured
	return g, nil
}

// trustedProxiesConfigured reports whether nginx is told which proxies may
// name the visitor. Without the settings repository there is nothing to check,
// which counts as configured, as it always has.
func (s *SecurityService) trustedProxiesConfigured(ctx context.Context) (bool, error) {
	if s.systemSettingsRepo == nil {
		return true, nil
	}
	sys, err := s.systemSettingsRepo.Get(ctx)
	if err != nil {
		return false, err
	}
	return sys == nil || len(ResolveTrustedProxyConfig(sys).CIDRs) > 0, nil
}

// SetBannedIPStatsRepo wires the per-banned-IP statistics repository (#242).
func (s *SecurityService) SetBannedIPStatsRepo(repo *repository.BannedIPStatsRepository) {
	s.bannedIPStatsRepo = repo
}

// GetBannedIPStats summarises one banned address: where it geolocates, what it
// asked for inside the window, and how often it has been banned.
//
// The address is parsed before it reaches SQL — it is cast to inet there, so an
// unchecked value turns a bad request into a 500. The window is restricted to
// the offered choices for cost, not tidiness: see model.BannedIPStatsWindowDays.
func (s *SecurityService) GetBannedIPStats(ctx context.Context, ip string, windowDays int) (*model.BannedIPStats, error) {
	// Validate before the wiring check: whether a repository happens to be
	// injected has no bearing on whether the caller sent a usable address, and
	// the handler answers 400 or 500 based on which error comes back.
	if net.ParseIP(ip) == nil {
		return nil, fmt.Errorf("invalid IP address")
	}
	if !slices.Contains(model.BannedIPStatsWindowDays, windowDays) {
		return nil, fmt.Errorf("invalid window: days must be one of %v", model.BannedIPStatsWindowDays)
	}
	if s.bannedIPStatsRepo == nil {
		return nil, fmt.Errorf("banned IP stats repository not initialized")
	}
	return s.bannedIPStatsRepo.GetStats(ctx, ip, windowDays)
}

// SetGlobalBotFilterRepo wires the global bot-filter default repository (#198).
func (s *SecurityService) SetGlobalBotFilterRepo(repo *repository.GlobalBotFilterRepository) {
	s.globalBotFilterRepo = repo
}

// SetGlobalSecHeadersRepo wires the global security-headers default repository (#198).
func (s *SecurityService) SetGlobalSecHeadersRepo(repo *repository.GlobalSecurityHeadersRepository) {
	s.globalSecHeadersRepo = repo
}

// SetGlobalRateLimitRepo wires the global rate-limit default repository (#198).
func (s *SecurityService) SetGlobalRateLimitRepo(repo *repository.GlobalRateLimitRepository) {
	s.globalRateLimitRepo = repo
}

// SetGlobalWAFRepo wires the global WAF default repository (#198 slice 6).
func (s *SecurityService) SetGlobalWAFRepo(repo *repository.GlobalWAFRepository) {
	s.globalWAFRepo = repo
}

func NewSecurityService(
	rateLimitRepo *repository.RateLimitRepository,
	botFilterRepo *repository.BotFilterRepository,
	secHeadersRepo *repository.SecurityHeadersRepository,
	upstreamRepo *repository.UpstreamRepository,
	proxyHostRepo *repository.ProxyHostRepository,
	proxyHostService *ProxyHostService,
	historyRepo *repository.IPBanHistoryRepository,
	uriBlockRepo *repository.URIBlockRepository,
	redisCache *cache.RedisClient,
	nginxReloader *NginxReloader,
) *SecurityService {
	return &SecurityService{
		rateLimitRepo:    rateLimitRepo,
		botFilterRepo:    botFilterRepo,
		secHeadersRepo:   secHeadersRepo,
		upstreamRepo:     upstreamRepo,
		proxyHostRepo:    proxyHostRepo,
		proxyHostService: proxyHostService,
		historyRepo:      historyRepo,
		uriBlockRepo:     uriBlockRepo,
		redisCache:       redisCache,
		nginxReloader:    nginxReloader,
	}
}

// ---- Rate Limit ----

func (s *SecurityService) GetRateLimit(ctx context.Context, proxyHostID string) (*model.RateLimit, error) {
	rateLimit, err := s.rateLimitRepo.GetByProxyHostID(ctx, proxyHostID)
	if err != nil {
		return nil, fmt.Errorf("failed to get rate limit: %w", err)
	}
	if rateLimit == nil {
		rateLimit = &model.RateLimit{
			ProxyHostID:       proxyHostID,
			Enabled:           false,
			RequestsPerSecond: config.DefaultRPS,
			BurstSize:         config.DefaultBurstSize,
			ZoneSize:          config.DefaultZoneSize,
			LimitBy:           "ip",
			LimitResponse:     config.DefaultLimitResponse,

			WhitelistHostnames: []string{},
		}
	}
	return rateLimit, nil
}

func (s *SecurityService) UpsertRateLimit(ctx context.Context, proxyHostID string, req *model.CreateRateLimitRequest) (*model.RateLimit, error) {
	if err := model.ValidateNginxWord("zone_size", req.ZoneSize); err != nil {
		return nil, err
	}
	if err := checkDNSLimits(ctx, s.dns, rateLimitDNSScope(proxyHostID), req.WhitelistHostnames); err != nil {
		return nil, err
	}
	hadNames := req.WhitelistHostnames != nil && s.rateLimitHadNames(ctx, proxyHostID)
	rateLimit, err := s.rateLimitRepo.Upsert(ctx, proxyHostID, req)
	if err != nil {
		return nil, fmt.Errorf("failed to upsert rate limit: %w", err)
	}
	syncDNSScope(ctx, s.dns, rateLimitDNSScope(rateLimit.ProxyHostID), hadNames, rateLimit.WhitelistHostnames)

	// Regenerate nginx config to apply rate limit changes
	host, _ := s.proxyHostRepo.GetByID(ctx, proxyHostID)
	if host != nil && host.Enabled && s.proxyHostService != nil {
		if _, err := s.proxyHostService.Update(ctx, proxyHostID, &model.UpdateProxyHostRequest{}); err != nil {
			return nil, fmt.Errorf("failed to regenerate nginx config for rate limit: %w", err)
		}
	}

	return rateLimit, nil
}

func (s *SecurityService) DeleteRateLimit(ctx context.Context, proxyHostID string) error {
	host, _ := s.proxyHostRepo.GetByID(ctx, proxyHostID)
	hadNames := s.rateLimitHadNames(ctx, proxyHostID)

	if err := s.rateLimitRepo.Delete(ctx, proxyHostID); err != nil {
		return fmt.Errorf("failed to delete rate limit: %w", err)
	}
	syncDNSScope(ctx, s.dns, rateLimitDNSScope(proxyHostID), hadNames, nil)

	// Regenerate nginx config to remove rate limit
	if host != nil && host.Enabled && s.proxyHostService != nil {
		if _, err := s.proxyHostService.Update(ctx, proxyHostID, &model.UpdateProxyHostRequest{}); err != nil {
			return fmt.Errorf("failed to regenerate nginx config for rate limit removal: %w", err)
		}
	}

	return nil
}

// GetHostName returns the first domain name of a proxy host, or the ID if not found.
func (s *SecurityService) GetHostName(ctx context.Context, proxyHostID string) string {
	host, _ := s.proxyHostRepo.GetByID(ctx, proxyHostID)
	if host != nil && len(host.DomainNames) > 0 {
		return host.DomainNames[0]
	}
	return proxyHostID
}

// ---- Fail2ban ----

func (s *SecurityService) GetFail2ban(ctx context.Context, proxyHostID string) (*model.Fail2banConfig, error) {
	cfg, err := s.rateLimitRepo.GetFail2banByProxyHostID(ctx, proxyHostID)
	if err != nil {
		return nil, fmt.Errorf("failed to get fail2ban config: %w", err)
	}
	if cfg == nil {
		cfg = &model.Fail2banConfig{
			ProxyHostID: proxyHostID,
			Enabled:     false,
			MaxRetries:  5,
			FindTime:    600,
			BanTime:     3600,
			FailCodes:   model.Fail2banDefaultFailCodes,
			Action:      "block",
			UseGlobal:   true,
		}
	}
	return cfg, nil
}

func (s *SecurityService) UpsertFail2ban(ctx context.Context, proxyHostID string, req *model.CreateFail2banRequest) (*model.Fail2banConfig, error) {
	cfg, err := s.rateLimitRepo.UpsertFail2ban(ctx, proxyHostID, req)
	if err != nil {
		return nil, fmt.Errorf("failed to upsert fail2ban config: %w", err)
	}
	return cfg, nil
}

func (s *SecurityService) DeleteFail2ban(ctx context.Context, proxyHostID string) error {
	if err := s.rateLimitRepo.DeleteFail2ban(ctx, proxyHostID); err != nil {
		return fmt.Errorf("failed to delete fail2ban config: %w", err)
	}
	return nil
}

// ---- Upstream ----

func (s *SecurityService) GetUpstream(ctx context.Context, proxyHostID string) (*model.Upstream, error) {
	upstream, err := s.upstreamRepo.GetByProxyHostID(ctx, proxyHostID)
	if err != nil {
		return nil, fmt.Errorf("failed to get upstream: %w", err)
	}
	if upstream == nil {
		upstream = &model.Upstream{
			ProxyHostID:               proxyHostID,
			Scheme:                    "http",
			LoadBalance:               "round_robin",
			HealthCheckEnabled:        false,
			HealthCheckInterval:       30,
			HealthCheckTimeout:        5,
			HealthCheckPath:           "/",
			HealthCheckExpectedStatus: 200,
			Keepalive:                 32,
			IsHealthy:                 true,
			Servers:                   []model.UpstreamServer{},
		}
	}
	return upstream, nil
}

// checkStandbyServers refuses what nginx refuses: a standby server next to a
// method that picks by address or at random, and a group of standby servers only.
func checkStandbyServers(req *model.CreateUpstreamRequest) error {
	standby := 0
	for _, srv := range req.Servers {
		if srv.IsBackup {
			standby++
		}
	}
	if standby > 0 && (req.LoadBalance == "ip_hash" || req.LoadBalance == "random") {
		return fmt.Errorf("invalid servers: load_balance %s takes no standby server (is_backup)", req.LoadBalance)
	}
	if standby > 0 && standby == len(req.Servers) {
		return fmt.Errorf("invalid servers: at least one server must not be a standby (is_backup)")
	}
	return nil
}

// UpsertUpstream stores a host's backends and applies them. It returns them
// together with the error when they are stored and nginx did not take them.
func (s *SecurityService) UpsertUpstream(ctx context.Context, proxyHostID string, req *model.CreateUpstreamRequest) (*model.Upstream, error) {
	// Validate load balance method
	if req.LoadBalance != "" {
		valid := false
		for _, m := range model.ValidLoadBalanceMethods {
			if req.LoadBalance == m {
				valid = true
				break
			}
		}
		if !valid {
			return nil, fmt.Errorf("invalid load_balance method: %s", req.LoadBalance)
		}
	}

	// Validate scheme (http or https only)
	if req.Scheme != "" && req.Scheme != "http" && req.Scheme != "https" {
		return nil, fmt.Errorf("invalid scheme: %s (must be http or https)", req.Scheme)
	}

	// Validate server addresses
	for i := range req.Servers {
		srv := &req.Servers[i]
		if srv.Address = strings.TrimSpace(srv.Address); srv.Address == "" {
			return nil, fmt.Errorf("server %d: address is required", i+1)
		}
		if !model.IsBackendAddress(srv.Address) {
			return nil, fmt.Errorf("server %d: invalid address %.60q", i+1, srv.Address)
		}
		if srv.Port < 0 || srv.Port > 65535 {
			return nil, fmt.Errorf("server %d: invalid port %d", i+1, srv.Port)
		}
	}
	if err := checkStandbyServers(req); err != nil {
		return nil, err
	}
	if req.LoadBalance == model.LoadBalanceStickyCookie {
		host, err := s.proxyHostRepo.GetByID(ctx, proxyHostID)
		if err != nil {
			return nil, fmt.Errorf("failed to get proxy host: %w", err)
		}
		if host.IsStream() {
			return nil, fmt.Errorf("invalid load_balance method: sticky_cookie needs an HTTP host, use ip_hash")
		}
	}

	upstream, err := s.upstreamRepo.Upsert(ctx, proxyHostID, req)
	if err != nil {
		return nil, fmt.Errorf("failed to upsert upstream: %w", err)
	}

	// Regenerate nginx config to apply upstream changes
	if s.proxyHostService != nil {
		if regenErr := s.proxyHostService.RegenerateConfigForHost(ctx, proxyHostID); regenErr != nil {
			return upstream, regenErr
		}
	}

	return upstream, nil
}

func (s *SecurityService) DeleteUpstream(ctx context.Context, proxyHostID string) error {
	if err := s.upstreamRepo.Delete(ctx, proxyHostID); err != nil {
		return fmt.Errorf("failed to delete upstream: %w", err)
	}

	// Regenerate nginx config to remove upstream block
	if s.proxyHostService != nil {
		if regenErr := s.proxyHostService.RegenerateConfigForHost(ctx, proxyHostID); regenErr != nil {
			log.Printf("[Upstream] Warning: failed to regenerate config after upstream delete for host %s: %v", proxyHostID, regenErr)
		}
	}

	return nil
}

// GetUpstreamHealth connects to the servers of a pool and says which of them
// take the connection. Requests for the same pool share one check. (#452)
func (s *SecurityService) GetUpstreamHealth(ctx context.Context, id string) (*model.UpstreamHealthStatus, error) {
	status, err, _ := s.poolChecks.Do(id, func() (any, error) {
		return s.checkPool(context.WithoutCancel(ctx), id) // the others wait for it too
	})
	return status.(*model.UpstreamHealthStatus), err
}

func (s *SecurityService) checkPool(ctx context.Context, id string) (*model.UpstreamHealthStatus, error) {
	upstream, err := s.upstreamRepo.GetByID(ctx, id)
	if err != nil {
		return nil, fmt.Errorf("failed to get upstream health: %w", err)
	}
	if upstream == nil {
		return nil, nil
	}
	host, err := s.proxyHostRepo.GetByID(ctx, upstream.ProxyHostID)
	if err != nil {
		return nil, fmt.Errorf("failed to get the host of an upstream: %w", err)
	}
	accepts := s.backendAccepts
	if host != nil && host.IsStream() && model.NormalizeStreamProtocol(host.StreamProtocol) != model.StreamProtocolTCP {
		accepts = nil // UDP has no connection to open
	}
	return poolHealth(ctx, upstream, accepts, time.Now()), nil
}

// poolHealth checks the servers of a pool that get traffic. A pool is healthy
// while one of them is, as nginx passes the others over. Without a way to check
// they pass for healthy and have no check time.
func poolHealth(ctx context.Context, upstream *model.Upstream, accepts func(ctx context.Context, host string, port int) bool, now time.Time) *model.UpstreamHealthStatus {
	target := func(srv model.UpstreamServer) probe {
		return probe{target: net.JoinHostPort(model.NormalizeForwardHost(srv.Address), strconv.Itoa(srv.Port))}
	}
	checked := func(srv model.UpstreamServer) bool {
		return accepts != nil && !strings.HasPrefix(srv.Address, "unix:") // a socket is no address to connect to
	}
	var checks []probe
	for _, srv := range upstream.Servers {
		if checked(srv) && !srv.IsDown {
			checks = append(checks, target(srv))
		}
	}
	answers := runProbes(checks, func(p probe) bool {
		host, port := splitTarget(p.target)
		return accepts(ctx, host, port)
	})

	status := &model.UpstreamHealthStatus{UpstreamID: upstream.ID, Name: upstream.Name, Servers: make([]model.ServerHealthStatus, len(upstream.Servers))}
	if len(checks) > 0 {
		status.LastCheckAt = &now
	}
	for i, srv := range upstream.Servers {
		server := model.ServerHealthStatus{Address: srv.Address, Port: srv.Port, IsBackup: srv.IsBackup, IsDown: srv.IsDown}
		switch {
		case srv.IsDown:
		case !checked(srv):
			server.IsHealthy = true
		default:
			server.IsHealthy, server.LastCheckAt = answers[target(srv)], &now
			if !server.IsHealthy {
				server.LastError = "no connection"
			}
		}
		if server.IsHealthy {
			status.HealthyCount++
		} else {
			status.UnhealthyCount++
		}
		status.Servers[i] = server
	}
	status.IsHealthy = status.HealthyCount > 0
	return status
}

// ---- IP Ban History ----

func (s *SecurityService) GetIPBanHistory(ctx context.Context, filter *model.IPBanHistoryFilter) (*model.IPBanHistoryListResponse, error) {
	if s.historyRepo == nil {
		return nil, fmt.Errorf("history repository not initialized")
	}
	result, err := s.historyRepo.List(ctx, filter)
	if err != nil {
		return nil, fmt.Errorf("failed to list IP ban history: %w", err)
	}
	return result, nil
}

func (s *SecurityService) GetIPBanHistoryByIP(ctx context.Context, ip string, page, perPage int) (*model.IPBanHistoryListResponse, error) {
	if s.historyRepo == nil {
		return nil, fmt.Errorf("history repository not initialized")
	}
	result, err := s.historyRepo.GetByIP(ctx, ip, page, perPage)
	if err != nil {
		return nil, fmt.Errorf("failed to get IP ban history: %w", err)
	}
	return result, nil
}

func (s *SecurityService) GetIPBanHistoryStats(ctx context.Context) (*model.IPBanHistoryStats, error) {
	if s.historyRepo == nil {
		return nil, fmt.Errorf("history repository not initialized")
	}
	stats, err := s.historyRepo.GetStats(ctx)
	if err != nil {
		return nil, fmt.Errorf("failed to get IP ban history stats: %w", err)
	}
	return stats, nil
}

// ---- Banned IPs ----

// search matches the banned address as text and narrows every filter below;
// the handler has validated it (model.ValidateBannedIPSearch).
func (s *SecurityService) ListBannedIPs(ctx context.Context, proxyHostID string, filterType string, banType, search string, page, perPage int) (*model.BannedIPListResponse, error) {
	var result *model.BannedIPListResponse
	var err error

	switch filterType {
	case "global":
		result, err = s.rateLimitRepo.ListGlobalBannedIPs(ctx, banType, search, page, perPage)
	case "host":
		if proxyHostID != "" {
			result, err = s.rateLimitRepo.ListBannedIPs(ctx, &proxyHostID, banType, search, page, perPage)
		} else {
			result, err = s.rateLimitRepo.ListHostBannedIPs(ctx, banType, search, page, perPage)
		}
	default:
		var proxyHostIDPtr *string
		if proxyHostID != "" {
			proxyHostIDPtr = &proxyHostID
		}
		result, err = s.rateLimitRepo.ListBannedIPs(ctx, proxyHostIDPtr, banType, search, page, perPage)
	}

	if err != nil {
		return nil, fmt.Errorf("failed to list banned IPs: %w", err)
	}
	s.setBannedCountries(ctx, result.Data)
	return result, nil
}

// BanIPRequest holds the parameters for banning an IP.
type BanIPRequest struct {
	ProxyHostID *string
	IPAddress   string
	Reason      string
	BanTime     int
	UserID      *string
	UserEmail   string
}

func (s *SecurityService) BanIP(ctx context.Context, req *BanIPRequest) (*model.BannedIP, error) {
	bannedIP, err := s.rateLimitRepo.BanIP(ctx, req.ProxyHostID, req.IPAddress, req.Reason, req.BanTime)
	if err != nil {
		return nil, fmt.Errorf("failed to ban IP: %w", err)
	}

	// Record ban history
	if s.historyRepo != nil {
		domainName := ""
		if req.ProxyHostID != nil {
			host, _ := s.proxyHostRepo.GetByID(ctx, *req.ProxyHostID)
			if host != nil && len(host.DomainNames) > 0 {
				domainName = host.DomainNames[0]
			}
		}

		historyEvent := &model.IPBanHistory{
			EventType:   model.BanEventTypeBan,
			IPAddress:   req.IPAddress,
			ProxyHostID: req.ProxyHostID,
			DomainName:  domainName,
			Reason:      req.Reason,
			Source:      model.BanSourceManual,
			BanDuration: &req.BanTime,
			ExpiresAt:   bannedIP.ExpiresAt,
			IsPermanent: bannedIP.IsPermanent,
			IsAuto:      false,
			UserID:      req.UserID,
			UserEmail:   req.UserEmail,
		}
		if err := s.historyRepo.RecordBanEvent(ctx, historyEvent); err != nil {
			log.Printf("[SecurityService] Failed to record ban history: %v", err)
		}
	}

	s.refreshForBan(req.ProxyHostID)

	return bannedIP, nil
}

// refreshForBan renders the hosts a changed ban covers again, in the
// background: one host, or all of them for a global ban.
func (s *SecurityService) refreshForBan(proxyHostID *string) {
	if s.proxyHostService != nil {
		s.proxyHostService.RequestHostRefresh(derefString(proxyHostID))
	}
}

// UpdateBanDuration re-dates an existing ban. seconds counts from now, and 0
// makes it permanent — matching the values the ban form offers. (#252)
//
// The nginx configs are NOT regenerated: the ban list they render is the set of
// addresses, and this changes only when one leaves it. The cache is refreshed
// by the repository, and expiry is evaluated from the row.
func (s *SecurityService) UpdateBanDuration(ctx context.Context, id string, seconds int, userID *string, userEmail string) (*model.BannedIP, error) {
	if seconds < 0 {
		return nil, fmt.Errorf("invalid duration: must be 0 (permanent) or a positive number of seconds")
	}
	updated, err := s.rateLimitRepo.UpdateBanDuration(ctx, id, seconds)
	if err != nil {
		return nil, err
	}

	// Recorded as a ban event so the history shows the change rather than the
	// address silently gaining a new expiry.
	if s.historyRepo != nil && updated != nil {
		reason := fmt.Sprintf("Ban duration changed to %d seconds", seconds)
		if seconds == 0 {
			reason = "Ban changed to permanent"
		}
		event := &model.IPBanHistory{
			EventType:   model.BanEventTypeBan,
			IPAddress:   updated.IPAddress,
			ProxyHostID: updated.ProxyHostID,
			Reason:      reason,
			Source:      model.BanSourceManual,
			IsPermanent: updated.IsPermanent,
			ExpiresAt:   updated.ExpiresAt,
			IsAuto:      false,
			UserID:      userID,
			UserEmail:   userEmail,
		}
		if err := s.historyRepo.RecordBanEvent(ctx, event); err != nil {
			log.Printf("[SecurityService] Failed to record ban duration change: %v", err)
		}
	}
	return updated, nil
}

func (s *SecurityService) UnbanIP(ctx context.Context, id string, userID *string, userEmail string) error {
	// Get banned IP info before deleting (for the history and the refresh)
	bannedIP, _ := s.rateLimitRepo.GetBannedIPByID(ctx, id)

	if err := s.rateLimitRepo.UnbanIP(ctx, id); err != nil {
		return fmt.Errorf("failed to unban IP: %w", err)
	}

	// Record unban history
	if s.historyRepo != nil && bannedIP != nil {
		historyEvent := &model.IPBanHistory{
			EventType:   model.BanEventTypeUnban,
			IPAddress:   bannedIP.IPAddress,
			ProxyHostID: bannedIP.ProxyHostID,
			Reason:      "Manual unban",
			Source:      model.BanSourceManual,
			IsAuto:      false,
			UserID:      userID,
			UserEmail:   userEmail,
		}
		if err := s.historyRepo.RecordBanEvent(ctx, historyEvent); err != nil {
			log.Printf("[SecurityService] Failed to record unban history: %v", err)
		}
	}

	if bannedIP != nil {
		s.refreshForBan(bannedIP.ProxyHostID)
	} else {
		s.refreshForBan(nil)
	}

	return nil
}

// UnbanIPs unbans a batch of IPs by ID in a single transaction. Returns the
// number of rows actually deleted (IDs no longer present are silently skipped).
// Records one history event per IP, then regenerates nginx configs ONCE — avoiding N regenerations that the
// per-IP loop would cause.
func (s *SecurityService) UnbanIPs(ctx context.Context, ids []string, userID *string, userEmail string) (int64, error) {
	if len(ids) == 0 {
		return 0, nil
	}

	// Pre-fetch IP/host info for the refresh and the history records.
	// Done BEFORE delete so we have the data we need.
	records, err := s.rateLimitRepo.GetBannedIPsByIDs(ctx, ids)
	if err != nil {
		return 0, fmt.Errorf("failed to fetch banned IPs: %w", err)
	}

	deleted, err := s.rateLimitRepo.UnbanIPsByIDs(ctx, ids)
	if err != nil {
		return 0, fmt.Errorf("failed to unban IPs: %w", err)
	}

	for _, b := range records {
		if s.historyRepo != nil {
			historyEvent := &model.IPBanHistory{
				EventType:   model.BanEventTypeUnban,
				IPAddress:   b.IPAddress,
				ProxyHostID: b.ProxyHostID,
				Reason:      "Bulk unban",
				Source:      model.BanSourceManual,
				IsAuto:      false,
				UserID:      userID,
				UserEmail:   userEmail,
			}
			if err := s.historyRepo.RecordBanEvent(ctx, historyEvent); err != nil {
				log.Printf("[SecurityService] Failed to record bulk unban history: %v", err)
			}
		}
	}

	for _, b := range records {
		s.refreshForBan(b.ProxyHostID)
	}

	return deleted, nil
}

func (s *SecurityService) UnbanIPByAddress(ctx context.Context, ip string, userID *string, userEmail string) error {
	// Record unban history before deleting
	if s.historyRepo != nil {
		historyEvent := &model.IPBanHistory{
			EventType: model.BanEventTypeUnban,
			IPAddress: ip,
			Reason:    "Manual unban by IP address",
			Source:    model.BanSourceManual,
			IsAuto:    false,
			UserID:    userID,
			UserEmail: userEmail,
		}
		if err := s.historyRepo.RecordBanEvent(ctx, historyEvent); err != nil {
			log.Printf("[SecurityService] Failed to record unban history by address: %v", err)
		}
	}

	if err := s.rateLimitRepo.UnbanIPByAddress(ctx, ip); err != nil {
		return fmt.Errorf("failed to unban IP by address: %w", err)
	}

	// The address may have been banned on any host.
	s.refreshForBan(nil)

	return nil
}

// ---- Bot Filter ----

func (s *SecurityService) GetBotFilter(ctx context.Context, proxyHostID string) (*model.BotFilter, error) {
	filter, err := s.botFilterRepo.GetByProxyHostID(ctx, proxyHostID)
	if err != nil {
		return nil, fmt.Errorf("failed to get bot filter: %w", err)
	}
	if filter == nil {
		filter = &model.BotFilter{
			ProxyHostID:        proxyHostID,
			Enabled:            false,
			BlockBadBots:       true,
			BlockAIBots:        false,
			AllowSearchEngines: true,
		}
	}
	return filter, nil
}

func (s *SecurityService) UpsertBotFilter(ctx context.Context, proxyHostID string, req *model.CreateBotFilterRequest, skipReload bool) (*model.BotFilter, error) {
	filter, err := s.botFilterRepo.Upsert(ctx, proxyHostID, req)
	if err != nil {
		return nil, fmt.Errorf("failed to upsert bot filter: %w", err)
	}

	// Regenerate nginx config to apply bot filter changes (skip if requested)
	if !skipReload {
		host, _ := s.proxyHostRepo.GetByID(ctx, proxyHostID)
		if host != nil && host.Enabled && s.proxyHostService != nil {
			if _, err := s.proxyHostService.Update(ctx, proxyHostID, &model.UpdateProxyHostRequest{}); err != nil {
				return nil, fmt.Errorf("failed to regenerate nginx config for bot filter: %w", err)
			}
		}
	}

	return filter, nil
}

// DeleteBotFilter deletes a host's own bot filter and applies that. deleted is
// true when it is gone, also when nginx did not take the change (err).
func (s *SecurityService) DeleteBotFilter(ctx context.Context, proxyHostID string) (deleted bool, err error) {
	if err := s.botFilterRepo.Delete(ctx, proxyHostID); err != nil {
		return false, fmt.Errorf("failed to delete bot filter: %w", err)
	}
	// The host follows the global bot filter again: nginx has to know.
	host, err := s.proxyHostRepo.GetByID(ctx, proxyHostID)
	if err != nil {
		return true, fmt.Errorf("failed to read the host after deleting its bot filter: %w", err)
	}
	if host != nil && host.Enabled && s.proxyHostService != nil {
		if _, err := s.proxyHostService.Update(ctx, proxyHostID, &model.UpdateProxyHostRequest{}); err != nil {
			return true, fmt.Errorf("failed to regenerate nginx config after deleting the bot filter: %w", err)
		}
	}
	return true, nil
}

// GetGlobalBotFilter returns the singleton global bot-filter default (#198).
func (s *SecurityService) GetGlobalBotFilter(ctx context.Context) (*model.GlobalBotFilter, error) {
	if s.globalBotFilterRepo == nil {
		return &model.GlobalBotFilter{Enabled: false, BlockBadBots: true, AllowSearchEngines: true}, nil
	}
	return s.globalBotFilterRepo.GetGlobal(ctx)
}

// UpdateGlobalBotFilter updates the global bot-filter default and regenerates
// every inheriting host so the new default takes effect (#198).
func (s *SecurityService) UpdateGlobalBotFilter(ctx context.Context, req *model.UpdateGlobalBotFilterRequest) (*model.GlobalBotFilter, error) {
	if s.globalBotFilterRepo == nil {
		return nil, fmt.Errorf("global bot filter is not available")
	}
	g, err := s.globalBotFilterRepo.Upsert(ctx, req)
	if err != nil {
		return nil, fmt.Errorf("failed to update global bot filter: %w", err)
	}
	if s.proxyHostService != nil {
		if err := s.proxyHostService.SyncAllConfigs(ctx); err != nil {
			return nil, fmt.Errorf("failed to regenerate configs: %w", err)
		}
	}
	return g, nil
}

// ---- Security Headers ----

func (s *SecurityService) GetSecurityHeaders(ctx context.Context, proxyHostID string) (*model.SecurityHeaders, error) {
	headers, err := s.secHeadersRepo.GetByProxyHostID(ctx, proxyHostID)
	if err != nil {
		return nil, fmt.Errorf("failed to get security headers: %w", err)
	}
	if headers == nil {
		headers = &model.SecurityHeaders{
			ProxyHostID:           proxyHostID,
			Enabled:               false,
			HSTSEnabled:           true,
			HSTSMaxAge:            31536000,
			HSTSIncludeSubdomains: true,
			HSTSPreload:           false,
			XFrameOptions:         "SAMEORIGIN",
			XContentTypeOptions:   true,
			XXSSProtection:        true,
			ReferrerPolicy:        "strict-origin-when-cross-origin",
		}
	}
	return headers, nil
}

func (s *SecurityService) UpsertSecurityHeaders(ctx context.Context, proxyHostID string, req *model.CreateSecurityHeadersRequest) (*model.SecurityHeaders, error) {
	// The values go into add_header directives of the host's config.
	if err := model.ValidateCreateSecurityHeadersRequest(req); err != nil {
		return nil, err
	}
	headers, err := s.secHeadersRepo.Upsert(ctx, proxyHostID, req)
	if err != nil {
		return nil, fmt.Errorf("failed to upsert security headers: %w", err)
	}
	if err := s.regenerateForSecurityHeaders(ctx, proxyHostID); err != nil {
		return nil, err
	}
	return headers, nil
}

func (s *SecurityService) DeleteSecurityHeaders(ctx context.Context, proxyHostID string) error {
	if err := s.secHeadersRepo.Delete(ctx, proxyHostID); err != nil {
		return fmt.Errorf("failed to delete security headers: %w", err)
	}
	return s.regenerateForSecurityHeaders(ctx, proxyHostID)
}

// regenerateForSecurityHeaders writes the host's config again. The headers are
// add_header lines in it, so without this a change was stored and reported as
// applied but not served until something else rewrote the host (#416).
func (s *SecurityService) regenerateForSecurityHeaders(ctx context.Context, proxyHostID string) error {
	if s.proxyHostService == nil {
		return nil
	}
	host, _ := s.proxyHostRepo.GetByID(ctx, proxyHostID)
	if host == nil || !host.Enabled {
		return nil
	}
	if err := s.proxyHostService.RegenerateConfigForHost(ctx, proxyHostID); err != nil {
		return fmt.Errorf("failed to regenerate nginx config for security headers: %w", err)
	}
	return nil
}

// GetGlobalSecurityHeaders returns the singleton global security-headers default (#198).
func (s *SecurityService) GetGlobalSecurityHeaders(ctx context.Context) (*model.GlobalSecurityHeaders, error) {
	if s.globalSecHeadersRepo == nil {
		return &model.GlobalSecurityHeaders{
			Enabled: false, HSTSEnabled: true, HSTSMaxAge: 31536000, HSTSIncludeSubdomains: true,
			XFrameOptions: "SAMEORIGIN", XContentTypeOptions: true, XXSSProtection: true,
			ReferrerPolicy: "strict-origin-when-cross-origin",
		}, nil
	}
	return s.globalSecHeadersRepo.GetGlobal(ctx)
}

// UpdateGlobalSecurityHeaders updates the global security-headers default and
// regenerates every inheriting host so the new default takes effect (#198).
func (s *SecurityService) UpdateGlobalSecurityHeaders(ctx context.Context, req *model.UpdateGlobalSecurityHeadersRequest) (*model.GlobalSecurityHeaders, error) {
	if err := model.ValidateUpdateGlobalSecurityHeadersRequest(req); err != nil {
		return nil, err
	}
	if s.globalSecHeadersRepo == nil {
		return nil, fmt.Errorf("global security headers is not available")
	}
	g, err := s.globalSecHeadersRepo.Upsert(ctx, req)
	if err != nil {
		return nil, fmt.Errorf("failed to update global security headers: %w", err)
	}
	if s.proxyHostService != nil {
		if err := s.proxyHostService.SyncAllConfigs(ctx); err != nil {
			return nil, fmt.Errorf("failed to regenerate configs: %w", err)
		}
	}
	return g, nil
}

// GetGlobalRateLimit returns the singleton global rate-limit default (#198 slice 5).
func (s *SecurityService) GetGlobalRateLimit(ctx context.Context) (*model.GlobalRateLimit, error) {
	if s.globalRateLimitRepo == nil {
		return &model.GlobalRateLimit{
			Enabled: false, RequestsPerSecond: 50, BurstSize: 100,
			ZoneSize: "10m", LimitBy: "ip", LimitResponse: 429,
			WhitelistHostnames: []string{},
		}, nil
	}
	return s.globalRateLimitRepo.GetGlobal(ctx)
}

// UpdateGlobalRateLimit updates the global rate-limit default and regenerates
// every inheriting host so the new default takes effect (#198 slice 5).
func (s *SecurityService) UpdateGlobalRateLimit(ctx context.Context, req *model.UpdateGlobalRateLimitRequest) (*model.GlobalRateLimit, error) {
	if s.globalRateLimitRepo == nil {
		return nil, fmt.Errorf("global rate limit is not available")
	}
	if err := model.ValidateNginxWord("zone_size", req.ZoneSize); err != nil {
		return nil, err
	}
	if err := checkDNSLimits(ctx, s.dns, globalRateLimitDNSScope, req.WhitelistHostnames); err != nil {
		return nil, err
	}
	hadNames := req.WhitelistHostnames != nil && s.globalRateLimitHadNames(ctx)
	g, err := s.globalRateLimitRepo.Upsert(ctx, req)
	if err != nil {
		return nil, fmt.Errorf("failed to update global rate limit: %w", err)
	}
	syncDNSScope(ctx, s.dns, globalRateLimitDNSScope, hadNames, g.WhitelistHostnames)
	if s.proxyHostService != nil {
		if err := s.proxyHostService.SyncAllConfigs(ctx); err != nil {
			return nil, fmt.Errorf("failed to regenerate configs: %w", err)
		}
	}
	return g, nil
}

// GetGlobalWAF returns the singleton global WAF default (#198 slice 6).
func (s *SecurityService) GetGlobalWAF(ctx context.Context) (*model.GlobalWAF, error) {
	if s.globalWAFRepo == nil {
		return &model.GlobalWAF{Enabled: false, Mode: "detection", ParanoiaLevel: 1, AnomalyThreshold: 5}, nil
	}
	return s.globalWAFRepo.GetGlobal(ctx)
}

// UpdateGlobalWAF changes the WAF default for all hosts, for the hosts that
// follow it too (#198 slice 6).
func (s *SecurityService) UpdateGlobalWAF(ctx context.Context, req *model.UpdateGlobalWAFRequest) (*model.GlobalWAF, error) {
	if s.globalWAFRepo == nil {
		return nil, fmt.Errorf("global WAF is not available")
	}
	if s.proxyHostService == nil {
		return s.globalWAFRepo.Upsert(ctx, req)
	}
	return s.proxyHostService.ChangeDefaultWAF(ctx, req)
}

func (s *SecurityService) ApplySecurityHeaderPreset(ctx context.Context, proxyHostID string, preset string) (*model.SecurityHeaders, error) {
	presetConfig, ok := model.SecurityHeaderPresets[preset]
	if !ok {
		return nil, fmt.Errorf("invalid preset: %s", preset)
	}

	req := &model.CreateSecurityHeadersRequest{
		Enabled:               &presetConfig.Enabled,
		HSTSEnabled:           &presetConfig.HSTSEnabled,
		HSTSMaxAge:            presetConfig.HSTSMaxAge,
		HSTSIncludeSubdomains: &presetConfig.HSTSIncludeSubdomains,
		HSTSPreload:           &presetConfig.HSTSPreload,
		XFrameOptions:         presetConfig.XFrameOptions,
		XContentTypeOptions:   &presetConfig.XContentTypeOptions,
		XXSSProtection:        &presetConfig.XXSSProtection,
		ReferrerPolicy:        presetConfig.ReferrerPolicy,
		ContentSecurityPolicy: presetConfig.ContentSecurityPolicy,
	}

	// Through the service method, so a preset is validated and served like a
	// PUT is.
	return s.UpsertSecurityHeaders(ctx, proxyHostID, req)
}
