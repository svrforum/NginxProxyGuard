package handler

import (
	"errors"
	"fmt"
	"log"
	"net"
	"net/http"
	"slices"
	"strconv"
	"strings"

	authMiddleware "nginx-proxy-guard/internal/middleware"
	"nginx-proxy-guard/internal/model"
	"nginx-proxy-guard/internal/repository"
	"nginx-proxy-guard/internal/service"

	"github.com/labstack/echo/v4"
)

type ProxyHostHandler struct {
	service *service.ProxyHostService
	audit   *service.AuditService
	tester  *service.ProxyHostTester
	// accessLists names a newly linked access list's domains in the
	// update audit (SetAccessLists, proxy_host_audit.go); nil names none.
	accessLists accessListReader
	// autoHTTPS creates hosts that get HTTPS by themselves and says how the
	// HTTPS of the others stands (SetAutoHTTPS).
	autoHTTPS *service.AutoHTTPS
	probe     BackendProbe
}

// SetAutoHTTPS wires automatic HTTPS, and the check of a backend address
// before a host is created.
func (h *ProxyHostHandler) SetAutoHTTPS(a *service.AutoHTTPS, probe BackendProbe) {
	h.autoHTTPS, h.probe = a, probe
}

func NewProxyHostHandler(svc *service.ProxyHostService, audit *service.AuditService, dnsProvider *service.DNSProviderService, ddnsRepo *repository.DDNSRepository) *ProxyHostHandler {
	tester := service.NewProxyHostTester()
	tester.SetDDNSDeps(dnsProvider, ddnsRepo)
	return &ProxyHostHandler{
		service: svc,
		audit:   audit,
		tester:  tester,
	}
}

func (h *ProxyHostHandler) Create(c echo.Context) error {
	var req model.CreateProxyHostRequest
	if err := c.Bind(&req); err != nil {
		return c.JSON(http.StatusBadRequest, map[string]string{
			"error": "Invalid request body",
		})
	}

	// Basic validation
	if len(req.DomainNames) == 0 {
		return c.JSON(http.StatusBadRequest, map[string]string{
			"error": "domain_names is required",
		})
	}
	proxyType := model.NormalizeProxyType(req.ProxyType)
	// Validate each domain/name format
	for _, domain := range req.DomainNames {
		validName := ValidateDomainName(domain)
		if proxyType == model.ProxyTypeStream {
			validName = ValidateStreamName(domain)
		}
		if !validName {
			return c.JSON(http.StatusBadRequest, map[string]string{
				"error": "invalid proxy name format: " + domain,
			})
		}
	}
	// "[2001:db8::1]" is URL syntax for the address 2001:db8::1; validate and
	// store the bare literal (#314).
	req.ForwardHost = model.NormalizeForwardHost(req.ForwardHost)
	// Container-name targets resolve forward_host server-side (#150); the
	// container name lives in its own field and forward_host may be empty or a
	// placeholder pre-resolution, so skip the hostname/IP validation for them.
	isContainerTarget := req.ForwardContainerName != nil && *req.ForwardContainerName != ""
	if !isContainerTarget {
		if req.ForwardHost == "" {
			return c.JSON(http.StatusBadRequest, map[string]string{
				"error": "forward_host is required",
			})
		}
		// Validate forward host (either domain or IP)
		if !ValidateHostnameOrIP(req.ForwardHost) {
			return c.JSON(http.StatusBadRequest, map[string]string{
				"error": "invalid forward_host format",
			})
		}
	}
	if (proxyType == model.ProxyTypeStream || req.ForwardPort != 0) && !ValidatePort(req.ForwardPort) {
		return c.JSON(http.StatusBadRequest, map[string]string{
			"error": "forward_port must be between 1 and 65535",
		})
	}
	if proxyType == model.ProxyTypeStream {
		if !ValidatePort(req.StreamListenPort) {
			return c.JSON(http.StatusBadRequest, map[string]string{
				"error": "stream_listen_port must be between 1 and 65535",
			})
		}
	}

	var host *model.ProxyHost
	var err error
	if req.AutoHTTPS {
		host, err = h.autoHTTPS.CreateHost(service.ContextWithAudit(c.Request().Context(), c), &req, authMiddleware.HasPermissionFromContext(c, model.PermissionCertWrite))
	} else {
		host, err = h.service.Create(c.Request().Context(), &req)
	}
	if err != nil {
		if reloadRefused(err) && host != nil {
			// The host is saved and its file is on disk (the service keeps
			// both): record it as created, and name it in the 409.
			h.auditCreate(c, &req)
			return reloadRejectedWithID(c, "create proxy host", err, host.ID)
		}
		errMsg := err.Error()
		// Handle specific error cases with appropriate HTTP status codes
		if strings.Contains(errMsg, "already exist") || strings.Contains(errMsg, "listener conflict") || strings.Contains(errMsg, "conflict:") {
			return conflictError(c, errMsg)
		}
		if strings.Contains(errMsg, "invalid") || strings.Contains(errMsg, "required") {
			return badRequestError(c, errMsg)
		}
		return internalError(c, "create proxy host", err)
	}

	h.auditCreate(c, &req)
	if req.AutoHTTPS {
		// The renderer may have worked on this object: read what was saved.
		if saved, err := h.service.GetByID(c.Request().Context(), host.ID); err == nil && saved != nil {
			host = saved
		}
	}
	h.describe(c, host)

	return c.JSON(http.StatusCreated, host)
}

// auditCreate records the creation of the host req describes.
func (h *ProxyHostHandler) auditCreate(c echo.Context, req *model.CreateProxyHostRequest) {
	destination := fmt.Sprintf("%s://%s", req.ForwardScheme, net.JoinHostPort(req.ForwardHost, strconv.Itoa(req.ForwardPort)))
	auditCtx := service.ContextWithAudit(c.Request().Context(), c)
	h.audit.LogProxyHostCreate(auditCtx, req.DomainNames, destination)
}

func (h *ProxyHostHandler) GetByID(c echo.Context) error {
	id := c.Param("id")
	if id == "" {
		return c.JSON(http.StatusBadRequest, map[string]string{
			"error": "id is required",
		})
	}

	host, err := h.service.GetByID(c.Request().Context(), id)
	if err != nil {
		return databaseError(c, "get proxy host", err)
	}

	if host == nil {
		return notFoundError(c, "Proxy host")
	}
	h.describe(c, host)

	return c.JSON(http.StatusOK, host)
}

func (h *ProxyHostHandler) GetByDomain(c echo.Context) error {
	domain := c.Param("domain")
	if domain == "" {
		return c.JSON(http.StatusBadRequest, map[string]string{
			"error": "domain is required",
		})
	}

	host, err := h.service.GetByDomain(c.Request().Context(), domain)
	if err != nil {
		return databaseError(c, "get proxy host by domain", err)
	}

	if host == nil {
		return notFoundError(c, "Proxy host")
	}

	return c.JSON(http.StatusOK, host)
}

// parseProxyHostListFilter reads the optional tag/domain/upstream/enabled
// query params. Tags go through the model rule so a malformed filter answers
// 400 instead of silently matching nothing.
func parseProxyHostListFilter(c echo.Context) (model.ProxyHostListFilter, error) {
	var f model.ProxyHostListFilter
	if raw := c.QueryParams()["tag"]; len(raw) > 0 {
		tags, err := model.NormalizeTags(raw)
		if err != nil {
			return f, err
		}
		f.Tags = tags
	}
	for _, p := range []struct {
		name string
		dst  *string
	}{{"domain", &f.Domain}, {"upstream", &f.Upstream}} {
		v := strings.TrimSpace(c.QueryParam(p.name))
		if len(v) > 253 || strings.ContainsAny(v, " \t\r\n") {
			return f, fmt.Errorf("%w: %s filter must be a single host name", model.ErrInvalidInput, p.name)
		}
		*p.dst = v
	}
	if v := c.QueryParam("enabled"); v != "" {
		b, err := strconv.ParseBool(v)
		if err != nil {
			return f, fmt.Errorf("%w: enabled must be true or false", model.ErrInvalidInput)
		}
		f.Enabled = &b
	}
	if v := c.QueryParam("protection"); v != "" {
		if !slices.Contains(model.ProtectionFilters, v) {
			return f, fmt.Errorf("%w: protection must be one of %s", model.ErrInvalidInput, strings.Join(model.ProtectionFilters, ", "))
		}
		f.Protection, f.DefaultHidden = v, !authMiddleware.HasPermissionFromContext(c, model.PermissionWAFRead)
	}
	return f, nil
}

// Groups answers GET /proxy-hosts/groups — the buckets the filter panel offers.
func (h *ProxyHostHandler) Groups(c echo.Context) error {
	groups, err := h.service.Groups(c.Request().Context())
	if err != nil {
		return databaseError(c, "group proxy hosts", err)
	}
	return c.JSON(http.StatusOK, groups)
}

func (h *ProxyHostHandler) List(c echo.Context) error {
	page, perPage := ParsePaginationParams(c)
	search := c.QueryParam("search")
	sortBy := c.QueryParam("sort_by")
	sortOrder := c.QueryParam("sort_order")
	filter, err := parseProxyHostListFilter(c)
	if err != nil {
		return badRequestError(c, err.Error())
	}

	response, err := h.service.List(c.Request().Context(), page, perPage, search, sortBy, sortOrder, filter)
	if err != nil {
		return databaseError(c, "list proxy hosts", err)
	}
	hosts := make([]*model.ProxyHost, len(response.Data))
	for i := range response.Data {
		hosts[i] = &response.Data[i]
	}
	h.describe(c, hosts...)

	return c.JSON(http.StatusOK, response)
}

// ddnsRemoveProviderRequested reports whether the caller asked for the host's
// managed DDNS records to be deleted at the DNS provider too (?ddns_remove_provider=true).
//
// It defaults to false: deleting live public DNS is irreversible, so existing API
// automation that toggles DDNS off or deletes a host must keep its current
// DB-only behavior unless it opts in. The UI always sends an explicit value.
//
// Provider-side DNS deletion is settings-scoped elsewhere (DELETE /ddns-records/:id
// requires settings:write), so a caller reaching it through a proxy:write /
// proxy:delete route must hold settings:write as well — otherwise the flag is
// ignored rather than widening what the caller can destroy. (#219)
//
// The check goes through the shared authorizer so it covers session users too;
// it used to consult the API token only, which meant a role could not restrict
// it once roles existed. (#222)
func ddnsRemoveProviderRequested(c echo.Context) bool {
	if c.QueryParam("ddns_remove_provider") != "true" {
		return false
	}
	return authMiddleware.HasPermissionFromContext(c, model.PermissionSettingsWrite)
}

func (h *ProxyHostHandler) Update(c echo.Context) error {
	id := c.Param("id")
	if id == "" {
		return c.JSON(http.StatusBadRequest, map[string]string{
			"error": "id is required",
		})
	}

	// Get existing host for comparison
	existingHost, _ := h.service.GetByID(c.Request().Context(), id)

	var req model.UpdateProxyHostRequest
	if err := c.Bind(&req); err != nil {
		return c.JSON(http.StatusBadRequest, map[string]string{
			"error": "Invalid request body",
		})
	}

	skipNginx := c.QueryParam("skip_nginx") == "true"
	ddnsRemoveProvider := ddnsRemoveProviderRequested(c)

	var host *model.ProxyHost
	var err error
	if skipNginx {
		host, err = h.service.UpdateDBOnly(c.Request().Context(), id, &req, true, ddnsRemoveProvider)
	} else {
		host, err = h.service.Update(c.Request().Context(), id, &req, ddnsRemoveProvider)
	}
	if err != nil {
		if reloadRefused(err) && host != nil {
			// The update is saved and its file is on disk (the service
			// keeps both): record it, then answer 409.
			h.auditUpdate(c, id, existingHost, host, &req)
			return internalError(c, "update proxy host", err)
		}
		errMsg := err.Error()
		// Handle specific error cases with appropriate HTTP status codes
		if strings.Contains(errMsg, "already exist") || strings.Contains(errMsg, "listener conflict") || strings.Contains(errMsg, "conflict:") {
			return conflictError(c, errMsg)
		}
		if strings.Contains(errMsg, "invalid") || strings.Contains(errMsg, "required") {
			return badRequestError(c, errMsg)
		}
		return internalError(c, "update proxy host", err)
	}

	if host == nil {
		return notFoundError(c, "Proxy host")
	}

	h.auditUpdate(c, id, existingHost, host, &req)

	return c.JSON(http.StatusOK, host)
}

func (h *ProxyHostHandler) Delete(c echo.Context) error {
	id := c.Param("id")
	if id == "" {
		return c.JSON(http.StatusBadRequest, map[string]string{
			"error": "id is required",
		})
	}

	// Get host info before deletion for audit
	host, _ := h.service.GetByID(c.Request().Context(), id)

	if err := h.service.Delete(c.Request().Context(), id, ddnsRemoveProviderRequested(c)); err != nil {
		if errors.Is(err, model.ErrNotFound) {
			return notFoundError(c, "Proxy host")
		}
		if reloadRefused(err) {
			// The row is gone and so is the host's file: record the
			// deletion, then answer 409.
			h.auditDelete(c, host)
		}
		return internalError(c, "delete proxy host", err)
	}

	h.auditDelete(c, host)

	return c.NoContent(http.StatusNoContent)
}

// auditDelete records the deletion of host.
func (h *ProxyHostHandler) auditDelete(c echo.Context, host *model.ProxyHost) {
	if host != nil {
		auditCtx := service.ContextWithAudit(c.Request().Context(), c)
		h.audit.LogProxyHostDelete(auditCtx, host.DomainNames)
	}
}

func (h *ProxyHostHandler) ToggleFavorite(c echo.Context) error {
	id := c.Param("id")
	if id == "" {
		return c.JSON(http.StatusBadRequest, map[string]string{
			"error": "id is required",
		})
	}

	host, err := h.service.ToggleFavorite(c.Request().Context(), id)
	if err != nil {
		return internalError(c, "toggle favorite", err)
	}

	if host == nil {
		return notFoundError(c, "Proxy host")
	}

	return c.JSON(http.StatusOK, host)
}

func (h *ProxyHostHandler) SyncAll(c echo.Context) error {
	result, err := h.service.SyncAllConfigsWithDetails(c.Request().Context())
	if err != nil {
		return internalError(c, "sync all proxy configs", err)
	}

	return c.JSON(http.StatusOK, result)
}

func (h *ProxyHostHandler) Regenerate(c echo.Context) error {
	id := c.Param("id")
	if id == "" {
		return c.JSON(http.StatusBadRequest, map[string]string{
			"error": "id is required",
		})
	}

	if err := h.service.RegenerateConfigForHost(c.Request().Context(), id); err != nil {
		errMsg := err.Error()
		if strings.Contains(errMsg, "not found") {
			return notFoundError(c, "Proxy host")
		}
		return internalError(c, "regenerate proxy host config", err)
	}

	return c.JSON(http.StatusOK, map[string]string{
		"message": "Config regenerated successfully",
	})
}

// TestHost tests a proxy host configuration by making HTTP requests
func (h *ProxyHostHandler) TestHost(c echo.Context) error {
	id := c.Param("id")
	if id == "" {
		return c.JSON(http.StatusBadRequest, map[string]string{
			"error": "id is required",
		})
	}

	host, err := h.service.GetByID(c.Request().Context(), id)
	if err != nil {
		return databaseError(c, "get proxy host for test", err)
	}

	if host == nil {
		return notFoundError(c, "Proxy host")
	}

	// Get optional target URL from query param
	targetURL := c.QueryParam("url")

	result, err := h.tester.TestHost(c.Request().Context(), host, targetURL)
	if err != nil {
		return internalError(c, "test proxy host", err)
	}

	return c.JSON(http.StatusOK, result)
}

// Clone creates a copy of an existing proxy host with new domain names
func (h *ProxyHostHandler) Clone(c echo.Context) error {
	id := c.Param("id")
	if id == "" {
		return c.JSON(http.StatusBadRequest, map[string]string{
			"error": "id is required",
		})
	}

	var req model.CloneProxyHostRequest
	if err := c.Bind(&req); err != nil {
		return c.JSON(http.StatusBadRequest, map[string]string{
			"error": "Invalid request body",
		})
	}

	// Basic validation
	if len(req.DomainNames) == 0 {
		return c.JSON(http.StatusBadRequest, map[string]string{
			"error": "domain_names is required",
		})
	}

	// Validate each domain/name format. Stream clones may use service labels
	// when SNI routing is disabled, so accept either domain or stream label.
	for _, domain := range req.DomainNames {
		if !ValidateDomainName(domain) && !ValidateStreamName(domain) {
			return c.JSON(http.StatusBadRequest, map[string]string{
				"error": "invalid proxy name format: " + domain,
			})
		}
	}

	// Get source host info for audit
	sourceHost, _ := h.service.GetByID(c.Request().Context(), id)

	var host *model.ProxyHost
	var err error
	if req.AutoHTTPS {
		host, err = h.autoHTTPS.CloneHost(service.ContextWithAudit(c.Request().Context(), c), id, &req, authMiddleware.HasPermissionFromContext(c, model.PermissionCertWrite))
	} else {
		host, err = h.service.Clone(c.Request().Context(), id, &req)
	}
	if err != nil {
		if reloadRefused(err) && host != nil {
			// The clone is saved and its file is on disk (the service keeps
			// both): record it, and name it in the 409.
			h.auditClone(c, sourceHost, host, &req)
			return reloadRejectedWithID(c, "clone proxy host", err, host.ID)
		}
		// nginx's message may say "not found" or "invalid": still a 500.
		if errors.Is(err, service.ErrCloneNotApplied) {
			return internalError(c, "clone proxy host", err)
		}
		errMsg := err.Error()
		if strings.Contains(errMsg, "already exist") || strings.Contains(errMsg, "listener conflict") || strings.Contains(errMsg, "conflict:") {
			return conflictError(c, errMsg)
		}
		if strings.Contains(errMsg, "not found") {
			return notFoundError(c, "Source proxy host")
		}
		if strings.Contains(errMsg, "invalid") || strings.Contains(errMsg, "required") {
			return badRequestError(c, errMsg)
		}
		return internalError(c, "clone proxy host", err)
	}

	h.auditClone(c, sourceHost, host, &req)
	h.describe(c, host)

	return c.JSON(http.StatusCreated, host)
}

// auditClone records a clone of sourceHost under req's domain names, with
// the domain names (#320) the clone's lists got.
func (h *ProxyHostHandler) auditClone(c echo.Context, sourceHost, clone *model.ProxyHost, req *model.CloneProxyHostRequest) {
	if sourceHost != nil {
		auditCtx := service.ContextWithAudit(c.Request().Context(), c)
		var dnsNames map[string][]string
		if clone != nil {
			names, err := h.service.HostDNSNames(c.Request().Context(), clone.ID)
			if err != nil {
				log.Printf("[ProxyHost] WARN: the audit of clone %s does not name its domains: %v", clone.ID, err)
			}
			dnsNames = names
		}
		h.audit.LogProxyHostClone(auditCtx, sourceHost.DomainNames, req.DomainNames, dnsNames)
	}
}
