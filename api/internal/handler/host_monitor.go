package handler

import (
	"net/http"
	"strings"

	"github.com/labstack/echo/v4"

	authMiddleware "nginx-proxy-guard/internal/middleware"
	"nginx-proxy-guard/internal/model"
	"nginx-proxy-guard/internal/repository"
	"nginx-proxy-guard/internal/service"
)

// A last hour stands out when it has at least this many blocked requests and
// this many times the usual ones; scanners alone keep a public server busy.
const (
	blockSurgeMin    = 100
	blockSurgeFactor = 5
)

// HostMonitorHandler serves the host monitor and what the dashboard shows first.
type HostMonitorHandler struct {
	repo    *repository.HostMonitorRepository
	monitor *service.HostMonitor
	hosts   *service.ProxyHostService
	audit   *service.AuditService
}

func NewHostMonitorHandler(repo *repository.HostMonitorRepository, monitor *service.HostMonitor, hosts *service.ProxyHostService, audit *service.AuditService) *HostMonitorHandler {
	return &HostMonitorHandler{repo: repo, monitor: monitor, hosts: hosts, audit: audit}
}

func (h *HostMonitorHandler) reply(c echo.Context, hostID string) error {
	muted, err := h.repo.MutedHostIDs(c.Request().Context())
	if err != nil {
		return databaseError(c, "get host monitor", err)
	}
	status := h.monitor.Status(hostID)
	status.Alerts = !muted[hostID]
	return c.JSON(http.StatusOK, status)
}

// Get handles GET /proxy-hosts/:proxyHostId/monitor.
func (h *HostMonitorHandler) Get(c echo.Context) error {
	host, err := h.hosts.GetByID(c.Request().Context(), c.Param("proxyHostId"))
	if err != nil {
		return internalError(c, "get proxy host", err)
	}
	if host == nil {
		return notFoundError(c, "Proxy host")
	}
	return h.reply(c, host.ID)
}

// Update handles PUT /proxy-hosts/:proxyHostId/monitor.
func (h *HostMonitorHandler) Update(c echo.Context) error {
	var req model.UpdateHostMonitorRequest
	if err := c.Bind(&req); err != nil || req.Alerts == nil {
		return badRequestError(c, "alerts (true or false) is required")
	}
	ctx := c.Request().Context()
	host, err := h.hosts.GetByID(ctx, c.Param("proxyHostId"))
	if err != nil {
		return internalError(c, "get proxy host", err)
	}
	if host == nil {
		return notFoundError(c, "Proxy host")
	}
	if err := h.repo.SetAlerts(ctx, host.ID, *req.Alerts); err != nil {
		return databaseError(c, "save host monitor", err)
	}
	h.audit.LogSecurityFeatureUpdate(service.ContextWithAudit(ctx, c), "host_monitor", strings.Join(host.DomainNames, ", "), *req.Alerts, nil)
	return h.reply(c, host.ID)
}

// Attention handles GET /dashboard/attention. The route asks for
// dashboard:read; a backend's address, certificates and backups need the
// permission of their own pages as well.
func (h *HostMonitorHandler) Attention(c echo.Context) error {
	ctx := c.Request().Context()
	may := func(permission string) bool { return authMiddleware.HasPermissionFromContext(c, permission) }
	out := model.Attention{Certificates: []model.AttentionCert{}}
	out.DownHosts, out.Monitoring = h.monitor.Down()
	if !may(model.PermissionProxyRead) {
		for i := range out.DownHosts {
			out.DownHosts[i].Backend = ""
		}
	}
	var err error
	if may(model.PermissionCertRead) {
		if out.Certificates, err = h.repo.AttentionCertificates(ctx); err != nil {
			return databaseError(c, "list certificates that need attention", err)
		}
	}
	if may(model.PermissionBackupRead) {
		if out.BackupFailed, err = h.repo.FailedBackup(ctx); err != nil {
			return databaseError(c, "check the last automatic backup", err)
		}
	}
	last, usual, err := h.repo.BlockCounts(ctx)
	if err != nil {
		return databaseError(c, "count blocked requests", err)
	}
	if last >= blockSurgeMin && last >= blockSurgeFactor*usual {
		out.Blocks = &model.BlockSurge{LastHour: last, Usual: usual}
	}
	return c.JSON(http.StatusOK, out)
}
