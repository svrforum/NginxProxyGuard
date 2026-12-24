package handler

import (
	"context"
	"encoding/json"
	"net/http"
	"strconv"
	"strings"

	"nginx-proxy-guard/internal/model"
)

// getUsernameFromContext returns the caller WithUsername put on the request.
// The route must be wrapped with it: echo.WrapHandler alone carries nothing,
// and every global exclusion was recorded as "admin".
func getUsernameFromContext(ctx context.Context) string {
	if username := requestUsername(ctx); username != "" {
		return username
	}
	return "admin" // Fallback for system actions
}

// GetGlobalRules returns all WAF rules with global exclusion status
func (h *WAFHandler) GetGlobalRules(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()

	// Get global exclusions
	globalExclusions, err := h.wafRepo.GetGlobalExclusions(ctx)
	if err != nil {
		httpDatabaseError(w, "get global WAF exclusions", err)
		return
	}

	// Create maps for exclusion lookup
	globalExcludedRules := make(map[int]bool)
	globalExclusionMap := make(map[int]*model.GlobalWAFRuleExclusion)
	for i := range globalExclusions {
		ex := &globalExclusions[i]
		globalExcludedRules[ex.RuleID] = true
		globalExclusionMap[ex.RuleID] = ex
	}

	// Parse CRS rules with global exclusion info
	categories, err := h.parseAllRules(RuleParseOptions{
		GlobalExcludedRules: globalExcludedRules,
		GlobalExclusionMap:  globalExclusionMap,
	})
	if err != nil {
		httpInternalError(w, "parse WAF rules", err)
		return
	}

	totalRules := 0
	for _, cat := range categories {
		totalRules += cat.RuleCount
	}

	response := model.GlobalWAFRulesResponse{
		Categories:       categories,
		TotalRules:       totalRules,
		GlobalExclusions: globalExclusions,
	}

	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(response)
}

// DisableGlobalRule disables a WAF rule globally (applies to all hosts)
func (h *WAFHandler) DisableGlobalRule(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()

	// Parse path: /api/v1/waf/global/rules/{ruleId}/disable
	path := r.URL.Path
	path = strings.TrimPrefix(path, "/api/v1/waf/global/rules/")
	path = strings.TrimPrefix(path, "/api/waf/global/rules/")
	ruleIDStr := strings.TrimSuffix(path, "/disable")

	ruleID, err := strconv.Atoi(ruleIDStr)
	if err != nil {
		httpJSONError(w, "Invalid rule ID", http.StatusBadRequest)
		return
	}

	// Parse request body for additional info
	var req model.CreateGlobalWAFRuleExclusionRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		req = model.CreateGlobalWAFRuleExclusionRequest{}
	}
	req.RuleID = ruleID
	// The rule's description and category and the reason end up in comments
	// of every WAF host's ModSecurity file, one line each.
	if err := model.ValidateExclusionText(req.RuleCategory, req.RuleDescription, req.Reason); err != nil {
		httpJSONError(w, trimInvalidInputPrefix(err), http.StatusBadRequest)
		return
	}

	// Check if already globally excluded
	existing, err := h.wafRepo.GetGlobalExclusionByRuleID(ctx, ruleID)
	if err != nil {
		httpDatabaseError(w, "check global WAF exclusion", err)
		return
	}
	if existing != nil {
		httpJSONError(w, "Rule already disabled globally", http.StatusConflict)
		return
	}

	// Get username from context
	username := getUsernameFromContext(ctx)

	// Create the global exclusion
	exclusion, err := h.wafRepo.CreateGlobalExclusion(ctx, &req, username)
	if err != nil {
		httpDatabaseError(w, "create global WAF exclusion", err)
		return
	}

	// Record global policy history
	history := &model.GlobalWAFPolicyHistory{
		RuleID:          ruleID,
		RuleCategory:    req.RuleCategory,
		RuleDescription: req.RuleDescription,
		Action:          "disabled",
		Reason:          req.Reason,
		ChangedBy:       username,
	}
	h.wafRepo.CreateGlobalPolicyHistory(ctx, history)
	h.auditRules(ctx, "", map[string]interface{}{"rule_id": ruleID, "action": "disabled"})

	if err := h.configs.RegenerateConfigsForWAF(ctx); err != nil {
		configFailed(w, "Rule exclusion saved", err)
		return
	}

	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusCreated)
	json.NewEncoder(w).Encode(exclusion)
}

// EnableGlobalRule enables a WAF rule globally (removes global exclusion)
func (h *WAFHandler) EnableGlobalRule(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()

	// Parse path: /api/v1/waf/global/rules/{ruleId}/disable
	path := r.URL.Path
	path = strings.TrimPrefix(path, "/api/v1/waf/global/rules/")
	path = strings.TrimPrefix(path, "/api/waf/global/rules/")
	ruleIDStr := strings.TrimSuffix(path, "/disable")

	ruleID, err := strconv.Atoi(ruleIDStr)
	if err != nil {
		httpJSONError(w, "Invalid rule ID", http.StatusBadRequest)
		return
	}

	// Get exclusion info before deleting (for history)
	exclusion, _ := h.wafRepo.GetGlobalExclusionByRuleID(ctx, ruleID)

	// Delete the global exclusion
	err = h.wafRepo.DeleteGlobalExclusion(ctx, ruleID)
	if err != nil {
		httpDatabaseError(w, "delete global WAF exclusion", err)
		return
	}

	// Record global policy history
	history := &model.GlobalWAFPolicyHistory{
		RuleID:    ruleID,
		Action:    "enabled",
		ChangedBy: getUsernameFromContext(ctx),
	}
	if exclusion != nil {
		history.RuleCategory = exclusion.RuleCategory
		history.RuleDescription = exclusion.RuleDescription
	}
	h.wafRepo.CreateGlobalPolicyHistory(ctx, history)
	h.auditRules(ctx, "", map[string]interface{}{"rule_id": ruleID, "action": "enabled"})

	if err := h.configs.RegenerateConfigsForWAF(ctx); err != nil {
		configFailed(w, "Rule exclusion removed", err)
		return
	}

	w.WriteHeader(http.StatusNoContent)
}

// GetGlobalPolicyHistory returns the global policy change history
func (h *WAFHandler) GetGlobalPolicyHistory(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()

	// Get limit from query params (default 100)
	limitStr := r.URL.Query().Get("limit")
	limit := 100
	if limitStr != "" {
		if l, err := strconv.Atoi(limitStr); err == nil && l > 0 {
			limit = l
		}
	}

	// Get history
	history, err := h.wafRepo.GetGlobalPolicyHistory(ctx, limit)
	if err != nil {
		httpDatabaseError(w, "get global WAF policy history", err)
		return
	}

	// Get total count
	total, err := h.wafRepo.CountGlobalPolicyHistory(ctx)
	if err != nil {
		httpDatabaseError(w, "count global WAF policy history", err)
		return
	}

	response := model.GlobalWAFPolicyHistoryResponse{
		History: history,
		Total:   total,
	}

	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(response)
}

// GetGlobalExclusions returns all global WAF rule exclusions
func (h *WAFHandler) GetGlobalExclusions(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()

	exclusions, err := h.wafRepo.GetGlobalExclusions(ctx)
	if err != nil {
		httpDatabaseError(w, "get global WAF exclusions", err)
		return
	}

	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]interface{}{
		"exclusions": exclusions,
		"total":      len(exclusions),
	})
}
