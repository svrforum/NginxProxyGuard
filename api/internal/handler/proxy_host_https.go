package handler

import (
	"context"
	"errors"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/labstack/echo/v4"

	authMiddleware "nginx-proxy-guard/internal/middleware"
	"nginx-proxy-guard/internal/model"
	"nginx-proxy-guard/internal/service"
)

// BackendProbe asks a backend for its start page the way nginx would reach it.
// It returns the status code, 0 when nothing answered.
type BackendProbe func(ctx context.Context, scheme, domain, host string, port int) int

const (
	precheckMaxNames = 20
	precheckAnswer   = 8 * time.Second // for the backend
)

type precheckRequest struct {
	DomainNames []string `json:"domain_names"`
	// Backend is what the operator typed: [scheme://]host[:port].
	Backend string `json:"backend"`
}

type precheckName struct {
	Name  string `json:"name"`
	Valid bool   `json:"valid"`
	// TakenBy is the host that already answers to the name.
	TakenBy *model.DomainOwner `json:"taken_by,omitempty"`
	// Resolves is false when public DNS has no address for the name yet; absent
	// when that could not be found out.
	Resolves *bool `json:"resolves,omitempty"`
}

type precheckBackend struct {
	Scheme string `json:"scheme"`
	Host   string `json:"host"`
	Port   int    `json:"port"`
	Valid  bool   `json:"valid"`
	// Answers: something speaks HTTP there, with Scheme.
	Answers bool `json:"answers"`
}

type precheckResponse struct {
	Names   []precheckName   `json:"names"`
	HTTPS   *model.HTTPSPlan `json:"https,omitempty"`
	Backend *precheckBackend `json:"backend,omitempty"`
}

// Precheck handles POST /proxy-hosts/precheck: what creating a web host with
// these names and this backend would meet. It changes nothing and, but for the
// names' DNS and the backend itself, asks nobody.
func (h *ProxyHostHandler) Precheck(c echo.Context) error {
	var req precheckRequest
	if err := c.Bind(&req); err != nil {
		return badRequestError(c, "Invalid request body")
	}
	if len(req.DomainNames) > precheckMaxNames {
		return badRequestError(c, "at most "+strconv.Itoa(precheckMaxNames)+" names at once")
	}
	ctx := c.Request().Context()
	out := precheckResponse{Names: []precheckName{}}
	var valid []string
	for _, name := range req.DomainNames {
		if name = strings.TrimSpace(name); name == "" {
			continue
		}
		n := precheckName{Name: name, Valid: ValidateDomainName(name)}
		if n.Valid {
			valid = append(valid, name)
		}
		out.Names = append(out.Names, n)
	}
	owners, err := h.service.DomainOwners(ctx, valid)
	if err != nil {
		return databaseError(c, "look up who uses a domain", err)
	}
	if len(valid) > 0 && len(valid) == len(out.Names) {
		plan, err := h.autoHTTPS.Plan(ctx, valid, authMiddleware.HasPermissionFromContext(c, model.PermissionCertWrite))
		if err != nil {
			return databaseError(c, "plan HTTPS", err)
		}
		if plan.Certificate != nil && !authMiddleware.HasPermissionFromContext(c, model.PermissionCertRead) {
			plan.Certificate = &model.HTTPSPlanCertificate{}
		}
		out.HTTPS = plan
	}

	var checks sync.WaitGroup
	for i := range out.Names {
		n := &out.Names[i]
		if owner, ok := owners[strings.ToLower(n.Name)]; ok {
			n.TakenBy = &owner
		}
		if n.Valid && !strings.HasPrefix(n.Name, "*.") && model.IsPublicName(n.Name) {
			checks.Go(func() {
				if addrs, known := h.autoHTTPS.Published(ctx, n.Name); known {
					found := len(addrs) > 0
					n.Resolves = &found
				}
			})
		}
	}
	if strings.TrimSpace(req.Backend) != "" {
		checks.Go(func() { out.Backend = h.checkBackend(ctx, req.Backend, (&model.ProxyHost{DomainNames: valid}).ProbeDomain()) })
	}
	checks.Wait()
	return c.JSON(http.StatusOK, out)
}

// checkBackend reads an address as typed and tries it. Without a scheme both
// are tried: a server that only speaks HTTPS refuses or answers 400 to HTTP.
func (h *ProxyHostHandler) checkBackend(ctx context.Context, typed, domain string) *precheckBackend {
	b, given := parseBackend(typed)
	if !b.Valid || h.probe == nil {
		return b
	}
	ctx, cancel := context.WithTimeout(ctx, precheckAnswer)
	defer cancel()
	code := h.probe(ctx, b.Scheme, domain, b.Host, b.Port)
	b.Answers = code > 0
	if !given && (code == 0 || code == http.StatusBadRequest) && h.probe(ctx, "https", domain, b.Host, b.Port) > 0 {
		b.Scheme, b.Answers = "https", true
	}
	return b
}

// parseBackend splits [scheme://]host[:port]. given: the scheme was typed.
func parseBackend(typed string) (b *precheckBackend, given bool) {
	typed = strings.TrimSpace(typed)
	b = &precheckBackend{Scheme: "http"}
	if scheme, rest, ok := strings.Cut(typed, "://"); ok {
		b.Scheme, typed, given = strings.ToLower(scheme), rest, true
	}
	typed = strings.TrimSuffix(typed, "/")
	u, err := url.Parse("//" + typed)
	if err != nil || (b.Scheme != "http" && b.Scheme != "https") || u.Path != "" || u.RawQuery != "" || u.User != nil {
		return b, given
	}
	b.Host = u.Hostname()
	b.Port = map[string]int{"http": 80, "https": 443}[b.Scheme]
	if p := u.Port(); p != "" {
		b.Port, _ = strconv.Atoi(p)
	}
	b.Valid = ValidateHostnameOrIP(b.Host) && ValidatePort(b.Port)
	return b, given
}

// EnableHTTPS handles POST /proxy-hosts/:id/https: get HTTPS for a web host that
// has none, or try again after a certificate could not be obtained.
func (h *ProxyHostHandler) EnableHTTPS(c echo.Context) error {
	var req struct {
		// DNSProviderID has the names checked through this DNS provider instead
		// of over port 80.
		DNSProviderID string `json:"dns_provider_id"`
	}
	if err := c.Bind(&req); err != nil {
		return badRequestError(c, "Invalid request body")
	}
	ctx := service.ContextWithAudit(c.Request().Context(), c)
	host, err := h.autoHTTPS.Enable(ctx, c.Param("id"), req.DNSProviderID, authMiddleware.HasPermissionFromContext(c, model.PermissionCertWrite))
	var none *service.NoHTTPSError
	switch {
	case errors.As(err, &none):
		status := http.StatusBadRequest
		if none.Reason == "needs_permission" {
			status = http.StatusForbidden
		}
		return c.JSON(status, map[string]string{"error": none.Error(), "code": none.Reason})
	case errors.Is(err, model.ErrNotFound):
		return notFoundError(c, "Proxy host")
	case errors.Is(err, model.ErrInvalidInput):
		return badRequestError(c, trimInvalidInputPrefix(err))
	case err != nil && reloadRefused(err): // stored all the same
		if host != nil {
			h.audit.LogProxyHostUpdate(ctx, host.DomainNames, map[string]interface{}{"id": host.ID, "https": "enabled"})
		}
		return reloadRejectedWithID(c, "turn HTTPS on", err, c.Param("id"))
	case err != nil:
		return internalError(c, "turn HTTPS on", err)
	}
	h.audit.LogProxyHostUpdate(ctx, host.DomainNames, map[string]interface{}{"id": host.ID, "https": "enabled"})
	if saved, err := h.service.GetByID(ctx, host.ID); err == nil && saved != nil {
		host = saved
	}
	h.describe(c, host)
	return c.JSON(http.StatusOK, host)
}

// describe fills in how the HTTPS and the protection of hosts stand. What only the certificate
// itself says, its days and the authority's words, needs certificate:read, as
// it does on the certificates page.
func (h *ProxyHostHandler) describe(c echo.Context, hosts ...*model.ProxyHost) {
	h.autoHTTPS.Describe(c.Request().Context(), hosts...)
	h.service.DescribeProtection(c.Request().Context(), hosts...)
	if !authMiddleware.HasPermissionFromContext(c, model.PermissionWAFRead) {
		for _, host := range hosts {
			if host != nil {
				host.Protection = host.Protection.WithoutDefault()
			}
		}
	}
	if authMiddleware.HasPermissionFromContext(c, model.PermissionCertRead) {
		return
	}
	for _, host := range hosts {
		if host != nil && host.HTTPS != nil {
			host.HTTPS = &model.HostHTTPS{State: host.HTTPS.State, Code: host.HTTPS.Code, RedirectPending: host.HTTPS.RedirectPending}
		}
	}
}
