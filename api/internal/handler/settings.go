package handler

import (
	"errors"
	"fmt"
	"net/http"

	"github.com/labstack/echo/v4"

	"nginx-proxy-guard/internal/model"
	"nginx-proxy-guard/internal/nginx"
	"nginx-proxy-guard/internal/repository"
	"nginx-proxy-guard/internal/service"
	"nginx-proxy-guard/pkg/cache"
)

type SettingsHandler struct {
	settingsService *service.SettingsService
	audit           *service.AuditService
	// These fields are still needed for backup/restore operations
	// which involve complex file I/O that belongs in the handler layer
	backupRepo       *repository.BackupRepository
	proxyHostRepo    *repository.ProxyHostRepository
	redirectHostRepo *repository.RedirectHostRepository
	certificateRepo  *repository.CertificateRepository
	wafRepo          *repository.WAFRepository
	nginxManager     *nginx.Manager
	proxyHostService *service.ProxyHostService
	backupPath       string
	redisCache       *cache.RedisClient
	tunnelService    *service.CloudflareTunnelService
	// dnsEntries is the DNS entry service (SetDNSEntries, #320). nil skips
	// the restore's domain entry steps.
	dnsEntries restoreDNSEntries
	// maintenanceRepo writes the restored maintenance pages (#419); nil skips.
	maintenanceRepo *repository.MaintenanceRepository
}

// SetMaintenanceRepo lets a restore write the maintenance pages it restored
// (#419).
func (h *SettingsHandler) SetMaintenanceRepo(repo *repository.MaintenanceRepository) {
	h.maintenanceRepo = repo
}

func NewSettingsHandler(
	settingsService *service.SettingsService,
	audit *service.AuditService,
	tunnelService *service.CloudflareTunnelService,
) *SettingsHandler {
	return &SettingsHandler{
		settingsService:  settingsService,
		audit:            audit,
		backupRepo:       settingsService.GetBackupRepo(),
		proxyHostRepo:    settingsService.GetProxyHostRepo(),
		redirectHostRepo: settingsService.GetRedirectHostRepo(),
		certificateRepo:  settingsService.GetCertificateRepo(),
		wafRepo:          settingsService.GetWAFRepo(),
		nginxManager:     settingsService.GetNginxManager(),
		proxyHostService: settingsService.GetProxyHostService(),
		backupPath:       settingsService.GetBackupPath(),
		redisCache:       settingsService.GetRedisCache(),
		tunnelService:    tunnelService,
	}
}

// SetDNSEntries wires the DNS entry service into backup restore (#320): the
// import runs under the service's lock, the restored names' include files
// are written before nginx -t, and the names are resolved right after.
func (h *SettingsHandler) SetDNSEntries(svc *service.DNSEntryService) {
	if svc != nil {
		h.dnsEntries = svc
	}
}

// Global Settings Handlers

func (h *SettingsHandler) GetGlobalSettings(c echo.Context) error {
	settings, err := h.settingsService.GetGlobalSettings(c.Request().Context())
	if err != nil {
		return directInternalError(c, err)
	}
	return c.JSON(http.StatusOK, settings)
}

// settingsSaveError answers a failed save of the nginx settings. One that is
// stored but did not reach nginx carries its code and what nginx said
// (SettingsNotAppliedError).
func settingsSaveError(c echo.Context, err error) error {
	var notApplied *service.SettingsNotAppliedError
	if errors.As(err, &notApplied) {
		return c.JSON(http.StatusInternalServerError, ErrorResponse{
			Error:   SafeErrorMessage(err),
			Details: SafeErrorDetail(notApplied.Cause),
			Code:    notApplied.Code,
		})
	}
	return directInternalError(c, err)
}

// settingsStored reports whether a failed save is stored all the same, and so
// belongs in the audit log.
func settingsStored(err error) bool {
	var notApplied *service.SettingsNotAppliedError
	return reloadRefused(err) || errors.As(err, &notApplied)
}

func (h *SettingsHandler) UpdateGlobalSettings(c echo.Context) error {
	var req model.UpdateGlobalSettingsRequest
	if err := c.Bind(&req); err != nil {
		return badRequestError(c, err.Error())
	}
	if v := req.WorkerShutdownTimeout; v != nil && (*v < 0 || *v > model.MaxWorkerShutdownTimeout) {
		return badRequestError(c, fmt.Sprintf("invalid worker_shutdown_timeout: 0 to %d seconds, 0 waits for every connection", model.MaxWorkerShutdownTimeout))
	}

	if err := model.ValidateGlobalSettingsWords(&req, nil); err != nil {
		// A value from before this check may come back as it is stored.
		stored, getErr := h.settingsService.GetGlobalSettings(c.Request().Context())
		if getErr != nil || model.ValidateGlobalSettingsWords(&req, stored) != nil {
			return badRequestError(c, err.Error())
		}
	}

	settings, err := h.settingsService.UpdateGlobalSettings(c.Request().Context(), &req)
	if err != nil {
		if settingsStored(err) {
			h.audit.LogSettingsUpdate(service.ContextWithAudit(c.Request().Context(), c), "전역 설정", map[string]interface{}{
				"action": "update",
			})
		}
		return settingsSaveError(c, err)
	}

	// Audit log
	auditCtx := service.ContextWithAudit(c.Request().Context(), c)
	h.audit.LogSettingsUpdate(auditCtx, "전역 설정", map[string]interface{}{
		"action": "update",
	})

	return c.JSON(http.StatusOK, settings)
}

func (h *SettingsHandler) ResetGlobalSettings(c echo.Context) error {
	settings, err := h.settingsService.ResetGlobalSettings(c.Request().Context())
	if err != nil {
		if settingsStored(err) {
			h.audit.LogSettingsUpdate(service.ContextWithAudit(c.Request().Context(), c), "전역 설정", map[string]interface{}{
				"action": "reset",
			})
		}
		return directInternalError(c, err)
	}

	// Audit log
	auditCtx := service.ContextWithAudit(c.Request().Context(), c)
	h.audit.LogSettingsUpdate(auditCtx, "전역 설정", map[string]interface{}{
		"action": "reset",
	})

	return c.JSON(http.StatusOK, settings)
}

func (h *SettingsHandler) GetSettingsPresets(c echo.Context) error {
	return c.JSON(http.StatusOK, model.GlobalSettingsPresets)
}

func (h *SettingsHandler) ApplySettingsPreset(c echo.Context) error {
	preset := c.Param("preset")

	settings, err := h.settingsService.ApplySettingsPreset(c.Request().Context(), preset)
	if err != nil {
		if err.Error() == "invalid preset: "+preset {
			return c.JSON(http.StatusBadRequest, map[string]string{"error": "invalid preset"})
		}
		if settingsStored(err) {
			h.audit.LogSettingsUpdate(service.ContextWithAudit(c.Request().Context(), c), "전역 설정", map[string]interface{}{
				"action": "apply_preset",
				"preset": preset,
			})
		}
		return settingsSaveError(c, err)
	}

	// Audit log
	auditCtx := service.ContextWithAudit(c.Request().Context(), c)
	h.audit.LogSettingsUpdate(auditCtx, "전역 설정", map[string]interface{}{
		"action": "apply_preset",
		"preset": preset,
	})

	return c.JSON(http.StatusOK, settings)
}
