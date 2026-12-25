package handler

import (
	"context"
	"errors"
	"log"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/labstack/echo/v4"

	"nginx-proxy-guard/internal/config"
	"nginx-proxy-guard/internal/model"
	"nginx-proxy-guard/internal/nginx"
	"nginx-proxy-guard/internal/repository"
	"nginx-proxy-guard/internal/service"
)

const (
	nginxLogsPath    = "/etc/nginx/logs"
	rawLogConfigFile = "/etc/nginx/conf.d/.raw_log_config"
)

type SystemSettingsHandler struct {
	// What a save starts in the background.
	trustedApply, hostListsApply latestOnly
	// trustedMu makes changes of the trusted addresses follow one another.
	trustedMu sync.Mutex

	repo                 *repository.SystemSettingsRepository
	globalSettingsRepo   *repository.GlobalSettingsRepository
	historyRepo          *repository.GeoIPHistoryRepository
	nginxManager         *nginx.Manager
	audit                *service.AuditService
	dockerLogCollector   *service.DockerLogCollector
	geoipScheduler       *service.GeoIPScheduler
	cloudProviderService *service.CloudProviderService
	proxyHostService     *service.ProxyHostService
	updateChecker        *service.UpdateChecker
	archiver             *service.RawLogArchiver // raw log archive mover; set by SetRawLogArchiver
	rawLogOverride       *rawLogPaths            // nil: defaultRawLogPaths (tests point it elsewhere)
	dnsEntries           dnsSettingsChanger      // DNS entry service (SetDNSEntries, #320); nil: tunables are only stored
	dnsStatus            dnsStatusReader         // the same service for GET: the global trusted domains' state; nil: none shown
}

func NewSystemSettingsHandler(
	repo *repository.SystemSettingsRepository,
	globalSettingsRepo *repository.GlobalSettingsRepository,
	historyRepo *repository.GeoIPHistoryRepository,
	nginxManager *nginx.Manager,
	audit *service.AuditService,
	dockerLogCollector *service.DockerLogCollector,
	geoipScheduler *service.GeoIPScheduler,
	cloudProviderService *service.CloudProviderService,
	proxyHostService *service.ProxyHostService,
) *SystemSettingsHandler {
	h := &SystemSettingsHandler{
		repo:                 repo,
		globalSettingsRepo:   globalSettingsRepo,
		historyRepo:          historyRepo,
		nginxManager:         nginxManager,
		audit:                audit,
		dockerLogCollector:   dockerLogCollector,
		geoipScheduler:       geoipScheduler,
		cloudProviderService: cloudProviderService,
		proxyHostService:     proxyHostService,
		updateChecker:        service.NewUpdateChecker(),
	}

	// Initialize raw log settings on startup
	go h.initRawLogSettings()

	return h
}

// GetSystemSettings returns the current system settings
func (h *SystemSettingsHandler) GetSystemSettings(c echo.Context) error {
	settings, err := h.repo.Get(c.Request().Context())
	if err != nil {
		return directInternalError(c, err)
	}
	h.directIPActionFromGlobal(c.Request().Context(), settings)
	return c.JSON(http.StatusOK, h.settingsView(c, settings))
}

// directIPActionFromGlobal puts the direct IP access action nginx enforces into
// a system settings response. global_settings holds it: the default server is
// rendered from there at startup, on PUT /settings and on restore. The copy in
// system_settings drifted from it and is no longer read (#413).
func (h *SystemSettingsHandler) directIPActionFromGlobal(ctx context.Context, s *model.SystemSettings) {
	if h.globalSettingsRepo == nil || s == nil {
		return
	}
	if gs, err := h.globalSettingsRepo.Get(ctx); err == nil && gs != nil {
		s.DirectIPAccessAction = gs.DirectIPAccessAction
	}
}

// GetPublicUISettings returns public UI settings (font, language, etc.) without authentication
// This is used by welcome page, 403 page, and other public pages
func (h *SystemSettingsHandler) GetPublicUISettings(c echo.Context) error {
	settings, err := h.repo.Get(c.Request().Context())
	if err != nil {
		// Return default on error
		return c.JSON(http.StatusOK, map[string]string{
			"font_family":         "system",
			"error_page_language": "auto",
		})
	}

	fontFamily := settings.UIFontFamily
	if fontFamily == "" {
		fontFamily = "system"
	}

	errorPageLanguage := settings.UIErrorPageLanguage
	if errorPageLanguage == "" {
		errorPageLanguage = "auto"
	}

	return c.JSON(http.StatusOK, map[string]string{
		"font_family":         fontFamily,
		"error_page_language": errorPageLanguage,
	})
}

// UpdateSystemSettings updates system settings
// trimInvalidInputPrefix strips the sentinel wrapper so the client sees the
// actionable sentence, not "invalid input: ...".
func trimInvalidInputPrefix(err error) string {
	return strings.TrimPrefix(err.Error(), model.ErrInvalidInput.Error()+": ")
}

// trustedProxiesRefused answers a refused list of proxies in front of NPG with
// its code and the values in the sentence (model.TrustedProxyListError).
func trustedProxiesRefused(c echo.Context, err error) error {
	body := ErrorResponse{Error: trimInvalidInputPrefix(err)}
	var refused *model.TrustedProxyListError
	if errors.As(err, &refused) {
		body.Code, body.Params = refused.Code, refused.Params
	}
	return c.JSON(http.StatusBadRequest, body)
}

func (h *SystemSettingsHandler) UpdateSystemSettings(c echo.Context) error {
	var req model.UpdateSystemSettingsRequest
	if err := c.Bind(&req); err != nil {
		return badRequestError(c, err.Error())
	}
	if req.GlobalTrustedIPs != nil || req.GlobalTrustedHostnames != nil {
		h.trustedMu.Lock()
		defer h.trustedMu.Unlock()
	}
	return h.save(c, &req)
}

// save checks, stores and applies req, and answers with the stored settings.
func (h *SystemSettingsHandler) save(c echo.Context, req *model.UpdateSystemSettingsRequest) error {
	if req.InstanceName != nil {
		name, err := model.NormalizeInstanceName(*req.InstanceName)
		if err != nil {
			return badRequestError(c, err.Error())
		}
		req.InstanceName = &name
	}
	// A schedule the backup scheduler cannot parse used to be saved, and
	// automatic backups then stopped without a word in the UI.
	if req.AutoBackupSchedule != nil {
		schedule := strings.TrimSpace(*req.AutoBackupSchedule)
		if err := model.ValidateBackupSchedule(schedule); err != nil {
			return c.JSON(http.StatusBadRequest, map[string]string{"error": trimInvalidInputPrefix(err), "field": "auto_backup_schedule"})
		}
		req.AutoBackupSchedule = &schedule
	}

	// Raw log storage is mandatory since v2.17.1 — LogCollector depends on it
	// for access log ingestion (issue #145 silent failure). Operators can still
	// tune retention/rotation/compression sub-options, but the master toggle
	// itself is force-enabled. We silently override rather than 400 so older
	// clients sending {raw_log_enabled:false} don't break.
	if req.RawLogEnabled != nil && !*req.RawLogEnabled {
		log.Printf("[SystemSettings] Ignoring raw_log_enabled=false; raw log storage is mandatory since v2.17.1.")
		t := true
		req.RawLogEnabled = &t
	}

	// One read of the stored row serves every field compared with it: the
	// raw log files, the domain entry tunables (merged over the stored
	// object, #320), the WAF-bypass switch (audited as before → after) and
	// the global trusted list (its stored lines pass as they are, and its
	// names are compared, #320) and the WAF auto-ban duration (audited as
	// before → after, #425).
	rawLogFields := req.RawLogRetentionDays != nil || req.RawLogMaxSizeMB != nil || req.RawLogRotateCount != nil ||
		req.RawLogArchiveRetentionDays != nil || req.RawLogArchiveEnabled != nil
	var cur *model.SystemSettings
	if rawLogFields || req.DNSEntrySettings != nil || req.GlobalTrustedIPsBypassWAF != nil ||
		req.GlobalTrustedIPs != nil || req.GlobalTrustedHostnames != nil || req.WAFAutoBanDuration != nil {
		stored, err := h.repo.Get(c.Request().Context())
		if err != nil {
			return directInternalError(c, err)
		}
		cur = stored
	}

	// Raw log files: refuse a value only when this request changes it to
	// something out of range. Stored legacy values echoed back (1825 days /
	// 9999 files on long-running installs) must never block another save.
	archiveSwitched := false
	if rawLogFields {
		if err := model.ValidateRawLogSettings(req, cur); err != nil {
			return c.JSON(http.StatusBadRequest, map[string]string{"error": trimInvalidInputPrefix(err)})
		}
		// Switching the archive on needs a directory this install has
		// initialised and can write to; nothing is moved anywhere else.
		if req.RawLogArchiveEnabled != nil && *req.RawLogArchiveEnabled != cur.RawLogArchiveEnabled {
			archiveSwitched = true
			if *req.RawLogArchiveEnabled {
				if h.archiver == nil {
					return c.JSON(http.StatusBadRequest, map[string]string{"error": "the raw log archive is not available"})
				}
				if st := h.archiver.Check(c.Request().Context()); st.Status != service.ArchiveStatusReady {
					return c.JSON(http.StatusBadRequest, map[string]interface{}{
						"error":   "archive directory " + st.Dir + " is not ready (" + st.Status + "): " + st.Detail,
						"archive": st,
					})
				}
			}
		}
	}

	// Trusted proxies decide whose forwarded-address header nginx believes, so
	// a bad value is a security problem, not a cosmetic one — reject it here
	// rather than letting the render silently drop it (#278).
	if req.TrustedProxyCIDRs != nil {
		if err := model.ValidateTrustedProxyCIDRs(*req.TrustedProxyCIDRs); err != nil {
			return trustedProxiesRefused(c, err)
		}
	}
	if req.TrustedProxyPreset != nil {
		normalized, err := model.NormalizeTrustedProxyPreset(*req.TrustedProxyPreset)
		if err != nil {
			return c.JSON(http.StatusBadRequest, map[string]string{"error": trimInvalidInputPrefix(err)})
		}
		req.TrustedProxyPreset = &normalized
	}
	if req.RealIPHeader != nil {
		normalized, err := model.NormalizeRealIPHeader(*req.RealIPHeader)
		if err != nil {
			return c.JSON(http.StatusBadRequest, map[string]string{"error": trimInvalidInputPrefix(err)})
		}
		req.RealIPHeader = &normalized
	}

	// The global trusted list (#320): the IP lines a save changes, the
	// domain names and their limits.
	trustedNames, err := h.checkTrustedLists(c.Request().Context(), req, cur)
	if err != nil {
		return trustedListsRefused(c, err)
	}

	// Domain entry tunables (#320): merged over the stored object and saved
	// whole; a refused key is named.
	dnsSave, err := prepareDNSEntrySettings(req, cur)
	if err != nil {
		return c.JSON(http.StatusBadRequest, map[string]string{"error": trimInvalidInputPrefix(err)})
	}

	// direct_ip_access_action is written to global_settings, which is what
	// nginx is rendered from, not to the drifting system_settings copy (#413).
	// It goes first, so a failure there leaves nothing half saved.
	directIPAction := req.DirectIPAccessAction
	if directIPAction != nil && h.globalSettingsRepo != nil {
		if err := h.globalSettingsRepo.SetDirectIPAccessAction(c.Request().Context(), *directIPAction); err != nil {
			return directInternalError(c, err)
		}
	}
	req.DirectIPAccessAction = nil
	settings, err := h.repo.Update(c.Request().Context(), req)
	req.DirectIPAccessAction = directIPAction
	if err != nil {
		return directInternalError(c, err)
	}
	if directIPAction != nil {
		settings.DirectIPAccessAction = *directIPAction
	} else {
		h.directIPActionFromGlobal(c.Request().Context(), settings)
	}
	// Audit a change of the tunables, then let the DNS entry service act on
	// it at once: switching the feature off empties every name's files now.
	h.afterDNSEntrySettingsSave(c, dnsSave)
	// The global trusted names go to the DNS entry service before the
	// worker below re-renders nginx.conf and the hosts.
	h.finishTrustedSave(c, trustedNames, settings)

	// Apply the raw log settings if they changed
	if req.RawLogEnabled != nil || req.RawLogRetentionDays != nil ||
		req.RawLogMaxSizeMB != nil || req.RawLogRotateCount != nil ||
		req.RawLogCompressRotated != nil {
		if err := h.applyRawLogSettings(settings); err != nil {
			log.Printf("[SystemSettings] Warning: failed to apply raw log settings: %v", err)
		}
	}
	// The archive settings only concern the API's mover: no nginx reload,
	// just a pass with the new values.
	if req.RawLogArchiveEnabled != nil || req.RawLogArchiveRetentionDays != nil || req.RawLogCompressRotated != nil {
		h.archiver.Wake()
	}
	if archiveSwitched {
		action := "archive_disable"
		if settings.RawLogArchiveEnabled {
			action = "archive_enable"
		}
		auditCtx := service.ContextWithAudit(c.Request().Context(), c)
		h.audit.LogSettingsUpdate(auditCtx, "로그 파일", map[string]interface{}{
			"action":         action,
			"retention_days": settings.RawLogArchiveRetentionDays,
		})
	}

	// Regenerate all nginx configs when global trusted IPs change.
	// Two paths:
	//   1. Per-host configs (geo $trusted_ip_<id>) — handled by SyncAllConfigs.
	//   2. nginx.conf http-level limit_conn / limit_req zones — must be
	//      regenerated explicitly (issue #130: trusted IPs were only honored
	//      per-host, so global rate limits ignored the whitelist).
	// Also regenerate when only the WAF-bypass flag (#166) toggles — the
	// http-level ctl:ruleEngine=Off rule lives in nginx.conf, so a flag change
	// with unchanged trusted-IP list must still re-render the main config.
	// And when only the trusted domain names change (#320): nginx.conf and
	// the hosts include their files only while a name is set.
	trustedChanged := req.GlobalTrustedIPs != nil || req.GlobalTrustedIPsBypassWAF != nil || req.GlobalTrustedHostnames != nil ||
		req.TrustedProxyCIDRs != nil || req.TrustedProxyPreset != nil || req.RealIPHeader != nil
	// The bot lists and the exploit exceptions of all hosts are rendered into
	// every host config, so a saved list did nothing until some unrelated sync
	// rewrote them. A trusted-IP change in the same request already syncs
	// every host.
	hostListsChanged := req.BotListBadBots != nil || req.BotListAIBots != nil ||
		req.BotListSearchEngines != nil || req.BotListSuspiciousClients != nil ||
		req.GlobalBlockExploitsExceptions != nil
	if trustedChanged {
		h.trustedApply.run(h.applyTrusted)
	} else if hostListsChanged && h.proxyHostService != nil {
		h.hostListsApply.run(h.applyHostLists)
	}

	// Generate default server config if direct IP access action changed
	if req.DirectIPAccessAction != nil {
		if err := h.nginxManager.GenerateDefaultServerConfig(c.Request().Context(), settings.DirectIPAccessAction); err != nil {
			log.Printf("[SystemSettings] Warning: failed to generate default server config: %v", err)
		} else {
			// Reload nginx to apply new default server config
			if err := h.nginxManager.ReloadNginx(c.Request().Context()); err != nil {
				log.Printf("[SystemSettings] Warning: failed to reload nginx after default server config change: %v", err)
			}
		}
	}

	// Audit log
	auditCtx := service.ContextWithAudit(c.Request().Context(), c)
	h.audit.LogSettingsUpdate(auditCtx, "시스템 설정", systemSettingsAuditDetails(req, cur))

	return c.JSON(http.StatusOK, settings.ToResponse())
}

// applyTrusted brings the trusted addresses and the proxies in front of NPG as
// they are stored now into nginx: nginx.conf first, then every host, then one
// reload. Trusted proxies live in the same http-level block (#278).
func (h *SystemSettingsHandler) applyTrusted() {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	failed := func(what string, err error) {
		log.Printf("[SystemSettings] ERROR: trusted IPs change NOT fully applied — %s: %v (press \"Apply everything again\" to retry)", what, err)
	}

	if h.globalSettingsRepo != nil && h.nginxManager != nil {
		settings, err := h.repo.Get(ctx)
		if err != nil {
			failed("failed to load the system settings", err)
			return
		}
		gs, err := h.globalSettingsRepo.Get(ctx)
		if err != nil {
			failed("failed to load global settings for nginx.conf regen", err)
			return
		}
		if err := h.nginxManager.GenerateMainNginxConfig(ctx, gs, service.ResolveTrustedIPConfig(settings), service.ResolveTrustedProxyConfig(settings)); err != nil {
			failed("nginx.conf regeneration failed", err)
			return
		}
	}
	if h.proxyHostService != nil {
		// SyncAllConfigs regenerates every host config and performs the
		// test+reload, picking up the new nginx.conf at the same time.
		if err := h.proxyHostService.SyncAllConfigs(ctx); err != nil {
			failed("host config sync failed", err)
			return
		}
	} else if h.nginxManager != nil {
		if err := h.nginxManager.ReloadNginx(ctx); err != nil {
			failed("nginx reload failed", err)
			return
		}
	}
	log.Printf("[SystemSettings] Global trusted IPs change applied to nginx.conf and all host configs")
}

// applyHostLists renders every host again with the bot lists and exploit
// exceptions as they are stored now.
func (h *SystemSettingsHandler) applyHostLists() {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	if err := h.proxyHostService.SyncAllConfigs(ctx); err != nil {
		log.Printf("[SystemSettings] ERROR: bot list change NOT applied — host config sync failed: %v (press \"Apply everything again\" to retry)", err)
		return
	}
	log.Printf("[SystemSettings] Bot list change applied to all host configs")
}

// TestACME tests the ACME configuration
func (h *SystemSettingsHandler) TestACME(c echo.Context) error {
	settings, err := h.repo.Get(c.Request().Context())
	if err != nil {
		return directInternalError(c, err)
	}

	result := map[string]interface{}{
		"acme_enabled": settings.ACMEEnabled,
		"acme_email":   settings.ACMEEmail,
		"acme_staging": settings.ACMEStaging,
		"status":       config.StatusOK,
		"message":      "ACME configuration is valid",
	}

	if settings.ACMEEmail == "" {
		result["status"] = config.StatusPending
		result["message"] = "ACME email is not configured. Some certificate authorities require an email."
	}

	return c.JSON(http.StatusOK, result)
}
