package handler

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"

	"github.com/google/uuid"
	"github.com/labstack/echo/v4"

	authMiddleware "nginx-proxy-guard/internal/middleware"
	"nginx-proxy-guard/internal/model"
	"nginx-proxy-guard/internal/nginx"
	"nginx-proxy-guard/internal/service"
)

// WAFObservationHandler serves what hosts whose WAF only logs would have blocked.
type WAFObservationHandler struct {
	service *service.WAFObservationService
}

func NewWAFObservationHandler(s *service.WAFObservationService) *WAFObservationHandler {
	return &WAFObservationHandler{service: s}
}

// Counts handles GET /waf/observations: seven days, by host id.
func (h *WAFObservationHandler) Counts(c echo.Context) error {
	counts, err := h.service.Counts(c.Request().Context())
	if err != nil {
		return databaseError(c, "count recorded requests", err)
	}
	return c.JSON(http.StatusOK, map[string]interface{}{"hosts": counts})
}

// Host handles GET /waf/hosts/:id/observation. The groups name paths and the
// examples lead to addresses, so they need logs:read as well.
func (h *WAFObservationHandler) Host(c echo.Context) error {
	observation, err := h.service.Host(c.Request().Context(), c.Param("id"),
		authMiddleware.HasPermissionFromContext(c, model.PermissionLogsRead), authMiddleware.HasPermissionFromContext(c, model.PermissionSettingsRead))
	if errors.Is(err, model.ErrNotFound) {
		return notFoundError(c, "Proxy host")
	}
	if err != nil {
		return databaseError(c, "read recorded requests", err)
	}
	return c.JSON(http.StatusOK, observation)
}

// maxExceptionRules bounds one request: an event trips a handful.
const maxExceptionRules = 50

// AddExclusions handles POST /waf/hosts/:id/exclusions: one exception for all the
// rules a request tripped, with one reload. Rules that have it already are left
// alone.
func (h *WAFHandler) AddExclusions(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	// /api/v1/waf/hosts/{id}/exclusions
	hostID, _, _ := strings.Cut(strings.TrimPrefix(r.URL.Path, "/api/v1/waf/hosts/"), "/")
	if _, err := uuid.Parse(hostID); err != nil {
		httpJSONError(w, "Invalid host ID", http.StatusBadRequest)
		return
	}
	var req struct {
		RuleIDs    []int  `json:"rule_ids"`
		ScopeType  string `json:"scope_type"`
		ScopeValue string `json:"scope_value"`
		Reason     string `json:"reason"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&req); err != nil {
		httpJSONError(w, "Invalid request body", http.StatusBadRequest)
		return
	}
	if len(req.RuleIDs) == 0 || len(req.RuleIDs) > maxExceptionRules {
		httpJSONError(w, fmt.Sprintf("rule_ids must name 1 to %d rules", maxExceptionRules), http.StatusBadRequest)
		return
	}
	scope := model.WAFRuleExclusion{ScopeType: req.ScopeType, ScopeValue: req.ScopeValue}
	if err := scope.ValidateScope(); err != nil {
		httpJSONError(w, err.Error(), http.StatusBadRequest)
		return
	}
	if err := model.ValidateExclusionText("", "", req.Reason); err != nil {
		httpJSONError(w, trimInvalidInputPrefix(err), http.StatusBadRequest)
		return
	}
	for _, id := range req.RuleIDs {
		one := model.CreateWAFRuleExclusionRequest{RuleID: id, ScopeType: scope.ScopeType, ScopeValue: scope.ScopeValue}
		if err := one.ValidateScope(); err != nil {
			httpJSONError(w, err.Error(), http.StatusBadRequest)
			return
		}
	}
	added, err := h.wafRepo.AddExclusions(ctx, hostID, req.RuleIDs, scope, req.Reason, requestUsername(ctx))
	if err != nil {
		httpDatabaseError(w, "create WAF exclusions", err)
		return
	}
	if len(added) > 0 {
		refused := h.configs.RegenerateConfigsForWAF(ctx, hostID)
		if refused != nil && !errors.Is(refused, nginx.ErrReloadRejected) {
			// nginx has its old files: take the exceptions out again, or the page
			// would show requests as allowed that are not.
			if err := h.wafRepo.RemoveExclusions(ctx, hostID, added, scope); err != nil {
				refused = errors.Join(refused, err)
			}
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusUnprocessableEntity)
			json.NewEncoder(w).Encode(ErrorResponse{Error: "nginx refused the change, so nothing was allowed", Code: "nginx_refused", Details: SafeErrorDetail(refused)})
			return
		}
		for _, id := range added {
			h.wafRepo.CreatePolicyHistory(ctx, &model.WAFPolicyHistory{ProxyHostID: hostID, RuleID: id, Action: "disabled", Reason: req.Reason, ChangedBy: requestUsername(ctx)})
		}
		h.auditRules(ctx, hostID, map[string]interface{}{"rule_ids": added, "action": "disabled", "scope_type": scope.ScopeType, "scope_value": scope.ScopeValue})
		if refused != nil {
			configFailed(w, "Exception saved", refused)
			return
		}
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusCreated)
	json.NewEncoder(w).Encode(map[string]interface{}{"added": added})
}
