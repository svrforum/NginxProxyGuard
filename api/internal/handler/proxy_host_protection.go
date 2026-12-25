package handler

import (
	"context"
	"errors"
	"net/http"
	"time"

	"github.com/labstack/echo/v4"

	authMiddleware "nginx-proxy-guard/internal/middleware"
	"nginx-proxy-guard/internal/model"
	"nginx-proxy-guard/internal/service"
)

// ProtectionOverview handles GET /proxy-hosts/protection: what every host is
// protected with, on one page.
func (h *ProxyHostHandler) ProtectionOverview(c echo.Context) error {
	overview, err := h.service.ProtectionOverview(c.Request().Context())
	if err != nil {
		return databaseError(c, "read the protection of the hosts", err)
	}
	if !authMiddleware.HasPermissionFromContext(c, model.PermissionWAFRead) {
		overview.WithoutDefaults()
	}
	return c.JSON(http.StatusOK, overview)
}

// protectionApplyTimeout bounds one change, waiting for nginx included. It goes
// on when the browser that asked is gone: half of the hosts changed would be
// worse than all of them.
const protectionApplyTimeout = 5 * time.Minute

// ChangeProtection handles PUT /proxy-hosts/protection: the protection of one or
// many hosts, all or none of them.
func (h *ProxyHostHandler) ChangeProtection(c echo.Context) error {
	var req model.ChangeProtectionRequest
	if err := c.Bind(&req); err != nil {
		return badRequestError(c, "Invalid request body")
	}
	ctx, cancel := context.WithTimeout(context.WithoutCancel(c.Request().Context()), protectionApplyTimeout)
	defer cancel()
	result, err := h.service.ChangeProtection(ctx, &req)
	if result != nil && !req.DryRun && len(result.Changes) > 0 {
		h.auditProtection(ctx, c, &req, result)
	}
	switch {
	case err == nil:
		if !authMiddleware.HasPermissionFromContext(c, model.PermissionWAFRead) {
			for i := range result.Changes {
				change := &result.Changes[i]
				change.Before, change.After = change.Before.WithoutDefault(), change.After.WithoutDefault()
			}
		}
		return c.JSON(http.StatusOK, result)
	case errors.Is(err, model.ErrInvalidInput):
		return badRequestError(c, trimInvalidInputPrefix(err))
	}
	if refused, ok := protectionRefused(err); ok {
		return c.JSON(http.StatusUnprocessableEntity, refused)
	}
	return internalError(c, "change the protection of hosts", err)
}

// protectionRefused is the answer to a change nginx did not take: nothing
// changed, every host has what it had.
func protectionRefused(err error) (map[string]string, bool) {
	var refused *service.ProtectionRefusedError
	if !errors.As(err, &refused) {
		return nil, false
	}
	return map[string]string{
		"error": "nginx refused the change, so no host was changed", "code": "nginx_refused", "host": refused.Host, "details": SafeErrorDetail(refused.Err),
	}, true
}

// auditProtection records one entry for the whole change, with what each host
// had and has.
func (h *ProxyHostHandler) auditProtection(ctx context.Context, c echo.Context, req *model.ChangeProtectionRequest, result *model.ChangeProtectionResponse) {
	names := make([]string, len(result.Changes))
	hosts := make([]map[string]string, len(result.Changes))
	for i, change := range result.Changes {
		names[i] = change.Name
		hosts[i] = map[string]string{"host": change.Name, "before": protectionText(change.Before), "after": protectionText(change.After)}
	}
	h.audit.LogProtectionChange(service.ContextWithAudit(ctx, c), names, map[string]interface{}{"hosts": hosts, "undo": len(req.Values) > 0})
}

func protectionText(p *model.HostProtection) string {
	text := p.Level
	if p.WAF != model.WAFStateOff {
		text += ", " + p.WAF
	}
	if p.Source == model.ProtectionFromDefault {
		text += ", default"
	}
	return text
}
