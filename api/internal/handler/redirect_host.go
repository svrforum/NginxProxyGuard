package handler

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"

	"github.com/labstack/echo/v4"

	"nginx-proxy-guard/internal/model"
	"nginx-proxy-guard/internal/nginx"
	"nginx-proxy-guard/internal/repository"
	"nginx-proxy-guard/internal/service"
)

type RedirectHostHandler struct {
	repo         *repository.RedirectHostRepository
	nginxManager *nginx.Manager
	audit        *service.AuditService
}

func NewRedirectHostHandler(repo *repository.RedirectHostRepository, nginxManager *nginx.Manager, audit *service.AuditService) *RedirectHostHandler {
	return &RedirectHostHandler{
		repo:         repo,
		nginxManager: nginxManager,
		audit:        audit,
	}
}

func (h *RedirectHostHandler) List(c echo.Context) error {
	page, perPage := ParsePaginationParams(c)
	// Part of a source domain or of the target; text the database could not
	// take is refused here rather than failing there as a 500.
	search := strings.TrimSpace(c.QueryParam("search"))
	if err := model.ValidateRedirectHostSearch(search); err != nil {
		return badRequestError(c, trimInvalidInputPrefix(err))
	}

	hosts, total, err := h.repo.Search(c.Request().Context(), page, perPage, search)
	if err != nil {
		return databaseError(c, "list redirect hosts", err)
	}

	return c.JSON(http.StatusOK, model.RedirectHostListResponse{
		Data:       hosts,
		Total:      total,
		Page:       page,
		PerPage:    perPage,
		TotalPages: CalculateTotalPages(total, perPage),
	})
}

// takenDomains returns the names a web host or another redirect host answers
// to, except those the redirect host had before (held).
func (h *RedirectHostHandler) takenDomains(ctx context.Context, names, held []string) ([]string, error) {
	owners, err := h.repo.DomainOwners(ctx, names)
	return model.TakenDomains(names, held, owners), err
}

func (h *RedirectHostHandler) Create(c echo.Context) error {
	var req model.CreateRedirectHostRequest
	if err := json.NewDecoder(c.Request().Body).Decode(&req); err != nil {
		return c.JSON(http.StatusBadRequest, map[string]string{"error": "Invalid request body"})
	}

	if err := req.Validate(); err != nil {
		return badRequestError(c, err.Error())
	}

	if taken, err := h.takenDomains(c.Request().Context(), req.DomainNames, nil); err != nil {
		return databaseError(c, "check a redirect host's domains", err)
	} else if len(taken) > 0 {
		return conflictError(c, fmt.Sprintf("domain(s) already exist: %v", taken))
	}

	host, err := h.repo.Create(c.Request().Context(), &req)
	if err != nil {
		return databaseError(c, "create redirect host", err)
	}

	// Generate nginx config (atomic: snapshot + test + reload, rollback on failure)
	if host.Enabled {
		if err := h.nginxManager.GenerateRedirectConfigAndReload(c.Request().Context(), host, ""); err != nil {
			return internalError(c, "apply redirect nginx config", err)
		}
	}

	// Audit log
	auditCtx := service.ContextWithAudit(c.Request().Context(), c)
	h.audit.LogRedirectHostCreated(auditCtx, host.DomainNames, host.ForwardDomainName)

	return c.JSON(http.StatusCreated, host)
}

func (h *RedirectHostHandler) Get(c echo.Context) error {
	id := c.Param("id")
	host, err := h.repo.GetByID(c.Request().Context(), id)
	if err != nil {
		return databaseError(c, "get redirect host", err)
	}
	if host == nil {
		return notFoundError(c, "Redirect host")
	}
	return c.JSON(http.StatusOK, host)
}

func (h *RedirectHostHandler) Update(c echo.Context) error {
	id := c.Param("id")
	var req model.UpdateRedirectHostRequest
	if err := json.NewDecoder(c.Request().Body).Decode(&req); err != nil {
		return c.JSON(http.StatusBadRequest, map[string]string{"error": "Invalid request body"})
	}

	// A disable request may echo stored legacy values that fail today's field
	// validation — the UI's edit form sends the whole object back. Rejecting it
	// here made the repository's disable-only carve-out (#262) unreachable from
	// the panel, so the merged validation below decides instead; it still
	// rejects every actual edit, now as a 400 that names the field.
	if err := req.Validate(); err != nil && !req.DisablesHost() {
		return badRequestError(c, err.Error())
	}

	before, err := h.repo.GetByID(c.Request().Context(), id)
	if err != nil {
		return databaseError(c, "get redirect host for update", err)
	}
	if before == nil {
		return notFoundError(c, "Redirect host")
	}
	oldFilename := nginx.GetRedirectConfigFilename(before)

	if taken, err := h.takenDomains(c.Request().Context(), req.DomainNames, before.DomainNames); err != nil {
		return databaseError(c, "check a redirect host's domains", err)
	} else if len(taken) > 0 {
		return conflictError(c, fmt.Sprintf("domain(s) already exist: %v", taken))
	}

	host, err := h.repo.Update(c.Request().Context(), id, &req)
	if err != nil {
		if errors.Is(err, model.ErrRedirectHostInvalid) {
			return badRequestError(c, err.Error())
		}
		return databaseError(c, "update redirect host", err)
	}
	if host == nil {
		return notFoundError(c, "Redirect host")
	}

	// Regenerate nginx config (atomic: snapshot + test + reload, rollback on
	// failure — a failed -t must not leave the invalid file on disk; handles
	// the disabled case by removing the config)
	if err := h.nginxManager.GenerateRedirectConfigAndReload(c.Request().Context(), host, oldFilename); err != nil {
		return internalError(c, "apply redirect nginx config", err)
	}

	// Audit log
	auditCtx := service.ContextWithAudit(c.Request().Context(), c)
	h.audit.LogRedirectHostUpdated(auditCtx, host.DomainNames, nil)

	return c.JSON(http.StatusOK, host)
}

func (h *RedirectHostHandler) SyncAll(c echo.Context) error {
	hosts, _, err := h.repo.List(c.Request().Context(), 1, 10000)
	if err != nil {
		return databaseError(c, "list redirect hosts for sync", err)
	}

	if err := h.nginxManager.GenerateAllRedirectConfigs(c.Request().Context(), hosts); err != nil {
		return internalError(c, "sync all redirect configs", err)
	}

	if err := h.nginxManager.TestConfig(c.Request().Context()); err != nil {
		return internalError(c, "test nginx config", err)
	}
	if err := h.nginxManager.ReloadNginx(c.Request().Context()); err != nil {
		return internalError(c, "reload nginx", err)
	}

	return c.JSON(http.StatusOK, map[string]string{
		"message": "All redirect configs synced successfully",
	})
}

func (h *RedirectHostHandler) Delete(c echo.Context) error {
	id := c.Param("id")

	// Get host first to remove config
	host, err := h.repo.GetByID(c.Request().Context(), id)
	if err != nil {
		return databaseError(c, "get redirect host for delete", err)
	}
	if host == nil {
		return notFoundError(c, "Redirect host")
	}

	// Remove its config and reload, under the nginx lock: a file that went away
	// while another save ran nginx -t failed that save. A refused reload keeps
	// the file gone, so the row goes too.
	off := *host
	off.Enabled = false
	applyErr := h.nginxManager.GenerateRedirectConfigAndReload(c.Request().Context(), &off, "")
	if applyErr != nil && !errors.Is(applyErr, nginx.ErrReloadRejected) {
		return internalError(c, "remove redirect nginx config", applyErr)
	}

	// Delete from database
	if err := h.repo.Delete(c.Request().Context(), id); err != nil {
		return databaseError(c, "delete redirect host", err)
	}
	if applyErr != nil {
		return internalError(c, "reload nginx", applyErr)
	}

	// Audit log
	auditCtx := service.ContextWithAudit(c.Request().Context(), c)
	h.audit.LogRedirectHostDeleted(auditCtx, host.DomainNames)

	return c.NoContent(http.StatusNoContent)
}
