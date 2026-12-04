package handler

import (
	"context"
	"net/http"
	"strings"

	"github.com/labstack/echo/v4"

	"nginx-proxy-guard/internal/model"
	"nginx-proxy-guard/internal/nginx"
	"nginx-proxy-guard/internal/repository"
	"nginx-proxy-guard/internal/service"
)

// MaintenanceHandler serves maintenance mode (#419): a host's switch and own
// page, and the page shared by the hosts without one.
type MaintenanceHandler struct {
	repo             *repository.MaintenanceRepository
	proxyHostService *service.ProxyHostService
	nginx            *nginx.Manager
	audit            *service.AuditService
}

func NewMaintenanceHandler(repo *repository.MaintenanceRepository, proxyHostService *service.ProxyHostService, nginxManager *nginx.Manager, audit *service.AuditService) *MaintenanceHandler {
	return &MaintenanceHandler{repo: repo, proxyHostService: proxyHostService, nginx: nginxManager, audit: audit}
}

func (h *MaintenanceHandler) host(c echo.Context) (*model.ProxyHost, error) {
	return h.proxyHostService.GetByID(c.Request().Context(), c.Param("proxyHostId"))
}

// GetHost handles GET /proxy-hosts/:proxyHostId/maintenance.
func (h *MaintenanceHandler) GetHost(c echo.Context) error {
	host, err := h.host(c)
	if err != nil {
		return internalError(c, "get proxy host", err)
	}
	if host == nil {
		return notFoundError(c, "Proxy host")
	}
	m, err := h.repo.GetHost(c.Request().Context(), host.ID)
	if err != nil {
		return databaseError(c, "get maintenance mode", err)
	}
	return c.JSON(http.StatusOK, m)
}

// UpdateHost handles PUT /proxy-hosts/:proxyHostId/maintenance. The host's
// config is written again at once, so the switch takes effect on the reply.
func (h *MaintenanceHandler) UpdateHost(c echo.Context) error {
	var req model.UpdateHostMaintenanceRequest
	if err := c.Bind(&req); err != nil {
		return badRequestError(c, "Invalid request body")
	}
	if req.HTML != nil {
		if err := model.ValidateHostMaintenanceHTML(*req.HTML); err != nil {
			return badRequestError(c, trimInvalidInputPrefix(err))
		}
	}
	host, err := h.host(c)
	if err != nil {
		return internalError(c, "get proxy host", err)
	}
	if host == nil {
		return notFoundError(c, "Proxy host")
	}
	if host.IsStream() {
		return badRequestError(c, "maintenance mode is for HTTP hosts; a TCP/UDP stream host has no page to show")
	}
	ctx := c.Request().Context()
	m, err := h.repo.SetHost(ctx, host.ID, &req)
	if err != nil {
		return databaseError(c, "save maintenance mode", err)
	}
	if host.Enabled {
		if err := h.proxyHostService.RegenerateConfigForHost(ctx, host.ID); err != nil {
			return internalError(c, "apply maintenance mode", err)
		}
	}
	h.audit.LogSecurityFeatureUpdate(service.ContextWithAudit(ctx, c), "maintenance", strings.Join(host.DomainNames, ", "), m.Enabled,
		map[string]interface{}{"own_page": m.HTML != ""})
	return c.JSON(http.StatusOK, m)
}

type maintenancePageResponse struct {
	// Page is the operator's shared page; null when the built-in one is used.
	Page *model.MaintenancePage `json:"page"`
	// Builtin is the built-in page, offered as a starting point.
	Builtin string `json:"builtin"`
}

// GetPage handles GET /settings/maintenance-page.
func (h *MaintenanceHandler) GetPage(c echo.Context) error {
	p, err := h.repo.GetPage(c.Request().Context())
	if err != nil {
		return databaseError(c, "get maintenance page", err)
	}
	return c.JSON(http.StatusOK, maintenancePageResponse{Page: p, Builtin: nginx.MaintenanceBuiltinHTML()})
}

// UpdatePage handles PUT /settings/maintenance-page. nginx reads the page per
// request, so writing the file is enough.
func (h *MaintenanceHandler) UpdatePage(c echo.Context) error {
	var req struct {
		HTML string `json:"html"`
	}
	if err := c.Bind(&req); err != nil {
		return badRequestError(c, "Invalid request body")
	}
	if err := model.ValidateCustomErrorPageHTML(req.HTML); err != nil {
		return badRequestError(c, trimInvalidInputPrefix(err))
	}
	ctx := c.Request().Context()
	if _, err := h.repo.SetPage(ctx, req.HTML); err != nil {
		return databaseError(c, "save maintenance page", err)
	}
	if err := h.nginx.SetSharedMaintenancePage(req.HTML); err != nil {
		return internalError(c, "write maintenance page", err)
	}
	h.audit.LogSettingsUpdate(service.ContextWithAudit(ctx, c), "maintenance_page", map[string]interface{}{"action": "custom", "bytes": len(req.HTML)})
	return h.GetPage(c)
}

// ResetPage handles DELETE /settings/maintenance-page: back to the built-in page.
func (h *MaintenanceHandler) ResetPage(c echo.Context) error {
	ctx := c.Request().Context()
	if err := h.repo.DeletePage(ctx); err != nil {
		return databaseError(c, "reset maintenance page", err)
	}
	if err := h.nginx.SetSharedMaintenancePage(""); err != nil {
		return internalError(c, "remove maintenance page", err)
	}
	h.audit.LogSettingsUpdate(service.ContextWithAudit(ctx, c), "maintenance_page", map[string]interface{}{"action": "reset"})
	return h.GetPage(c)
}

// SyncMaintenancePages writes every maintenance page from the database: at
// startup and after a restore.
func SyncMaintenancePages(ctx context.Context, repo *repository.MaintenanceRepository, m *nginx.Manager) error {
	shared := ""
	p, err := repo.GetPage(ctx)
	if err != nil {
		return err
	}
	if p != nil {
		shared = p.HTML
	}
	pages, err := repo.HostPages(ctx)
	if err != nil {
		return err
	}
	return m.SyncMaintenancePages(shared, pages)
}
