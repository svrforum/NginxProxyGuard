package handler

import (
	"log"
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

func (h *HostMonitorHandler) reply(c echo.Context, host *model.ProxyHost) error {
	switches, err := h.repo.Alerts(c.Request().Context())
	if err != nil {
		return databaseError(c, "get host monitor", err)
	}
	alerts := !host.IsStream()
	for _, s := range switches {
		if s.ProxyHostID == host.ID {
			alerts = s.Alerts
		}
	}
	// Switched off, the last round's result is no longer the host's state.
	status := model.HostMonitor{ProxyHostID: host.ID}
	if alerts {
		status = h.monitor.Status(host.ID)
	}
	status.Alerts = alerts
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
	return h.reply(c, host)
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
	return h.reply(c, host)
}

// Attention handles GET /dashboard/attention. The route asks for
// dashboard:read; a backend's address, certificates and backups need the
// permission of their own pages as well.
func (h *HostMonitorHandler) Attention(c echo.Context) error {
	ctx := c.Request().Context()
	may := func(permission string) bool { return authMiddleware.HasPermissionFromContext(c, permission) }
	out := model.Attention{DownHosts: []model.DownHost{}, Certificates: []model.AttentionCert{}}
	down, monitoring, proxyDown := h.monitor.Down()
	out.Monitoring, out.ProxyDown = monitoring, proxyDown
	if len(down) > 0 {
		// A host switched off, put into maintenance or deleted since the last
		// round is no longer down.
		watched, err := h.repo.WatchedHostIDs(ctx)
		if err != nil {
			return databaseError(c, "list the hosts to check", err)
		}
		for _, d := range down {
			if !watched[d.ProxyHostID] {
				continue
			}
			if !may(model.PermissionProxyRead) {
				d.Backend = ""
			}
			out.DownHosts = append(out.DownHosts, d)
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
	if may(model.PermissionWAFRead) && may(model.PermissionProxyRead) {
		if ready, err := h.hosts.ReadyToReview(ctx); err != nil {
			log.Printf("[Dashboard] Could not tell which hosts have logged for a week: %v", err)
		} else if len(ready) > 0 {
			if host, err := h.hosts.GetByID(ctx, ready[0]); err == nil && host != nil && len(host.DomainNames) > 0 {
				out.Recorded = &model.RecordedHosts{Count: len(ready), ProxyHostID: host.ID, Domain: host.DomainNames[0]}
			}
		}
	}
	// A trouble with the logs must not hide a site that is down.
	if last, usual, known, err := h.repo.BlockCounts(ctx); err != nil {
		log.Printf("[Dashboard] Could not count the blocked requests of the last hour: %v", err)
	} else if known && last >= blockSurgeMin && last >= blockSurgeFactor*usual {
		out.Blocks = &model.BlockSurge{LastHour: last, Usual: usual}
	}
	return c.JSON(http.StatusOK, out)
}
