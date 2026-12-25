package handler

import (
	"errors"
	"net/http"
	"slices"
	"strings"

	"github.com/labstack/echo/v4"

	authMiddleware "nginx-proxy-guard/internal/middleware"
	"nginx-proxy-guard/internal/model"
	"nginx-proxy-guard/internal/service"
)

// ExceptionHandler shows the exceptions of every feature as one list.
type ExceptionHandler struct {
	service *service.ExceptionService
}

func NewExceptionHandler(svc *service.ExceptionService) *ExceptionHandler {
	return &ExceptionHandler{service: svc}
}

// List answers GET /exceptions. A row whose own page the caller may not read is
// only counted.
func (h *ExceptionHandler) List(c echo.Context) error {
	list, err := h.service.List(c.Request().Context(), func(permission string) bool {
		return authMiddleware.HasPermissionFromContext(c, permission)
	})
	if err != nil {
		return directInternalError(c, err)
	}
	return c.JSON(http.StatusOK, list)
}

// The two lists of addresses that are let in, on every host and on one, can be
// changed one entry at a time. A save of the whole list, which their pages
// send, takes out what somebody else has added meanwhile; here the list is read
// and written on the server, one change after the other.

// allowedAddress reads {"address": "..."}: an IP address or range, or a domain
// name, as it is stored.
func allowedAddress(c echo.Context) (address string, isName bool, err error) {
	var body struct {
		Address string `json:"address" query:"address"`
	}
	if err := c.Bind(&body); err != nil {
		return "", false, err
	}
	entry := strings.TrimSpace(body.Address)
	if ip, ok := model.NormalizeIPOrCIDR(entry); ok {
		return ip, false, nil
	}
	name := model.NormalizeDNSName(entry)
	return name, true, model.ValidateDNSName(name)
}

func addressRefused(c echo.Context, err error) error {
	return c.JSON(http.StatusBadRequest, ErrorResponse{Error: trimInvalidInputPrefix(err), Code: "address_invalid"})
}

func sameAddress(a, b string) bool {
	na, okA := model.NormalizeIPOrCIDR(strings.TrimSpace(a))
	nb, okB := model.NormalizeIPOrCIDR(strings.TrimSpace(b))
	if okA && okB {
		return na == nb
	}
	return model.NormalizeDNSName(a) == model.NormalizeDNSName(b)
}

// withAddress returns list with address in it, or without. changed is false
// when it was so already.
func withAddress(list []string, address string, add bool) (out []string, changed bool) {
	has := slices.ContainsFunc(list, func(e string) bool { return sameAddress(e, address) })
	if has == add {
		return list, false
	}
	out = []string{}
	for _, e := range list {
		if !sameAddress(e, address) {
			out = append(out, e)
		}
	}
	if add {
		out = append(out, address)
	}
	return out, true
}

// AddTrustedAddress lets one address in on every host.
func (h *SystemSettingsHandler) AddTrustedAddress(c echo.Context) error {
	return h.changeTrustedAddress(c, true)
}

// RemoveTrustedAddress takes one address off that list.
func (h *SystemSettingsHandler) RemoveTrustedAddress(c echo.Context) error {
	return h.changeTrustedAddress(c, false)
}

func (h *SystemSettingsHandler) changeTrustedAddress(c echo.Context, add bool) error {
	address, isName, err := allowedAddress(c)
	if err != nil {
		return addressRefused(c, err)
	}
	h.trustedMu.Lock()
	defer h.trustedMu.Unlock()
	cur, err := h.repo.Get(c.Request().Context())
	if err != nil {
		return directInternalError(c, err)
	}
	var req model.UpdateSystemSettingsRequest
	var changed bool
	if isName {
		var names []string
		names, changed = withAddress(cur.GlobalTrustedHostnames, address, add)
		req.GlobalTrustedHostnames = &names
	} else {
		// The text keeps its comments and blank lines.
		var lines []string
		if text := strings.TrimRight(cur.GlobalTrustedIPs, "\r\n"); text != "" {
			lines = strings.Split(text, "\n")
		}
		lines, changed = withAddress(lines, address, add)
		text := strings.Join(lines, "\n")
		req.GlobalTrustedIPs = &text
	}
	if !changed {
		return c.NoContent(http.StatusNoContent)
	}
	return h.save(c, &req)
}

// AddPriorityAddress lets one address in on one host.
func (h *GeoHandler) AddPriorityAddress(c echo.Context) error {
	return h.changePriorityAddress(c, true)
}

// RemovePriorityAddress takes one address off that list.
func (h *GeoHandler) RemovePriorityAddress(c echo.Context) error {
	return h.changePriorityAddress(c, false)
}

// changePriorityAddress leaves the rest of the row as it is: it also holds the
// country rule and the blocked clouds of the host.
func (h *GeoHandler) changePriorityAddress(c echo.Context, add bool) error {
	address, isName, err := allowedAddress(c)
	if err != nil && (add || address == "") {
		return addressRefused(c, err)
	}
	ctx := c.Request().Context()
	host, err := h.proxyHostRepo.GetByID(ctx, c.Param("id"))
	if err != nil {
		return directInternalError(c, err)
	}
	if host == nil {
		return notFoundError(c, "Proxy host")
	}
	if host.IsStream() {
		return c.JSON(http.StatusBadRequest, ErrorResponse{Error: "a TCP/UDP host has no list of allowed addresses", Code: "stream_host"})
	}
	h.priorityMu.Lock()
	defer h.priorityMu.Unlock()
	geo, err := h.geoRepo.GetByProxyHostID(ctx, host.ID)
	if err != nil {
		return directInternalError(c, err)
	}
	before := geoBefore{}
	if geo != nil {
		before = geoBefore{allowedIPs: geo.AllowedIPs, names: geo.AllowedHostnames}
	}
	ips, ipsChanged := before.allowedIPs, false
	names, namesChanged := before.names, false
	if isName {
		if names, namesChanged = withAddress(names, address, add); !add {
			// A name an old version took into the list of addresses, where it does nothing.
			ips, ipsChanged = withAddress(ips, address, false)
		}
	} else {
		ips, ipsChanged = withAddress(ips, address, add)
	}
	if !ipsChanged && !namesChanged {
		return c.NoContent(http.StatusNoContent)
	}
	scope := exceptionHostScope(model.DNSScopeKindPriority, host.ID)
	var sentNames *[]string
	if namesChanged {
		sentNames = &names
		if err := checkScopeLimits(ctx, h.dns, scope, sentNames); err != nil {
			return geoRefused(c, err)
		}
	}
	created := geo == nil
	if created {
		// The row has to be created. Off, or the country rule would start.
		off := false
		geo, err = h.geoRepo.Upsert(ctx, host.ID, &model.CreateGeoRestrictionRequest{
			Mode: "blacklist", Countries: []string{}, AllowedIPs: ips, AllowedHostnames: sentNames, Enabled: &off,
		})
	} else {
		geo, err = h.geoRepo.Update(ctx, host.ID, &model.UpdateGeoRestrictionRequest{AllowedIPs: ips, AllowedHostnames: sentNames})
	}
	if err != nil {
		return directInternalError(c, err)
	}
	h.syncGeoNames(ctx, scope, before, geo.AllowedHostnames)
	audit := func() {
		what := "allowed_address_removed"
		if add {
			what = "allowed_address_added"
		}
		h.auditHostGeo(c, hostDomain(host), scope, map[string]interface{}{what: address}, namesChanged, before, geo.AllowedHostnames)
	}
	if err := h.regenerateHostConfig(c, host.ID); err != nil {
		if status, body, ok := reloadRejectedResponse(err); ok {
			audit()
			return c.JSON(status, body)
		}
		// nginx has its old files: put the list back too. Left as it is, the page
		// would show a change nobody runs, and asking again would do nothing.
		if created {
			err = errors.Join(err, h.geoRepo.Delete(ctx, host.ID))
		} else {
			old := append([]string{}, before.names...)
			_, undo := h.geoRepo.Update(ctx, host.ID, &model.UpdateGeoRestrictionRequest{AllowedIPs: append([]string{}, before.allowedIPs...), AllowedHostnames: &old})
			err = errors.Join(err, undo)
		}
		h.syncGeoNames(ctx, scope, geoBefore{names: geo.AllowedHostnames}, before.names)
		return c.JSON(http.StatusUnprocessableEntity, ErrorResponse{Error: "nginx refused the change, so the list is as it was", Code: "nginx_refused", Details: SafeErrorDetail(err)})
	}
	audit()
	return c.NoContent(http.StatusNoContent)
}
