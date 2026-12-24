package handler

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"strconv"
	"strings"

	"nginx-proxy-guard/internal/model"
	"nginx-proxy-guard/internal/repository"
	"nginx-proxy-guard/internal/service"
)

// WAFConfigRegenerator renders hosts after a WAF rule was switched off or on.
type WAFConfigRegenerator interface {
	RegenerateConfigForHost(ctx context.Context, hostID string) error
	RegenerateConfigsForWAF(ctx context.Context) error
}

type WAFHandler struct {
	wafRepo       *repository.WAFRepository
	proxyHostRepo *repository.ProxyHostRepository
	globalWAFRepo *repository.GlobalWAFRepository
	configs       WAFConfigRegenerator
	audit         *service.AuditService // nil records nothing
	crsPath       string
	// logRepo reads back a WAF event's full audit record (GetEventRules).
	logRepo *repository.LogRepository
}

// resolvedHost applies the global WAF default to a stored row: what a host that
// follows it runs is not in its own columns (#272).
func (h *WAFHandler) resolvedHost(ctx context.Context, host *model.ProxyHost) *model.ProxyHost {
	if h.globalWAFRepo == nil {
		return host
	}
	g, err := h.globalWAFRepo.GetGlobal(ctx)
	if err != nil {
		return host
	}
	return model.ResolveWAF(g, host)
}

func NewWAFHandler(wafRepo *repository.WAFRepository, proxyHostRepo *repository.ProxyHostRepository, globalWAFRepo *repository.GlobalWAFRepository, configs WAFConfigRegenerator, logRepo *repository.LogRepository, audit *service.AuditService) *WAFHandler {
	crsPath := os.Getenv("CRS_PATH")
	if crsPath == "" {
		crsPath = "/etc/nginx/owasp-crs"
	}
	return &WAFHandler{
		globalWAFRepo: globalWAFRepo,
		wafRepo:       wafRepo,
		proxyHostRepo: proxyHostRepo,
		configs:       configs,
		audit:         audit,
		crsPath:       crsPath,
		logRepo:       logRepo,
	}
}

// GetRules returns all available OWASP CRS rules
func (h *WAFHandler) GetRules(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()

	// Get global exclusions first
	globalExclusions, err := h.wafRepo.GetGlobalExclusions(ctx)
	if err != nil {
		httpDatabaseError(w, "get global WAF exclusions", err)
		return
	}

	// Create maps for global exclusions
	globalExcludedRules := make(map[int]bool)
	globalExclusionMap := make(map[int]*model.GlobalWAFRuleExclusion)
	for i := range globalExclusions {
		ex := &globalExclusions[i]
		globalExcludedRules[ex.RuleID] = true
		globalExclusionMap[ex.RuleID] = ex
	}

	// Get optional proxy_host_id to check which rules are excluded
	proxyHostID := r.URL.Query().Get("proxy_host_id")
	var exclusions []model.WAFRuleExclusion
	if proxyHostID != "" {
		exclusions, err = h.wafRepo.GetExclusionsByProxyHost(ctx, proxyHostID)
		if err != nil {
			httpDatabaseError(w, "get WAF exclusions", err)
			return
		}
	}

	// Create maps of host-specific excluded rule IDs. Only a host-wide
	// exclusion switches the rule off; a uri or param scope narrows it and the
	// rule keeps protecting everything else, so reporting those as "disabled"
	// misstated how much of the host was still covered. (#286)
	excludedRules := make(map[int]bool)
	exclusionMap := make(map[int]*model.WAFRuleExclusion)
	exclusionsMap := make(map[int][]model.WAFRuleExclusion)
	for i := range exclusions {
		ex := &exclusions[i]
		exclusionsMap[ex.RuleID] = append(exclusionsMap[ex.RuleID], *ex)
		// An empty scope_type is a legacy host-wide row: rows written before
		// #231, and rows the clone path produced until this change. The three
		// merge sites and the config template all read "" as host, so reading it
		// as a narrow exemption here would report a rule as enabled while nginx
		// removes it for the whole host. (#286)
		if ex.ScopeType == "" || ex.ScopeType == model.WAFScopeHost {
			excludedRules[ex.RuleID] = true
			exclusionMap[ex.RuleID] = ex
		}
	}

	// Parse CRS rules with both global and host-specific exclusion info
	categories, err := h.parseAllRules(RuleParseOptions{
		HostExcludedRules:   excludedRules,
		HostExclusionMap:    exclusionMap,
		HostExclusionsMap:   exclusionsMap,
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

	response := model.WAFRulesResponse{
		Categories: categories,
		TotalRules: totalRules,
	}

	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(response)
}

// GetHostConfigs returns WAF configuration for all proxy hosts
func (h *WAFHandler) GetHostConfigs(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()

	// Get all proxy hosts
	hosts, _, err := h.proxyHostRepo.List(ctx, 1, 1000, "", "", "", model.ProxyHostListFilter{})
	if err != nil {
		httpDatabaseError(w, "list proxy hosts for WAF", err)
		return
	}

	// Get exclusion counts for all hosts
	exclusionCounts, err := h.wafRepo.CountExclusionsByProxyHost(ctx)
	if err != nil {
		httpDatabaseError(w, "count WAF exclusions", err)
		return
	}

	var configs []model.WAFHostConfig
	for i := range hosts {
		host := hosts[i]
		hostName := ""
		if len(host.DomainNames) > 0 {
			hostName = host.DomainNames[0]
		}

		// Report the EFFECTIVE settings. Showing the raw columns made an
		// inheriting host display "blocking" while it actually ran whatever the
		// global default said — an operator reading that badge believed the WAF
		// was enforcing when it was only observing (#272).
		eff := h.resolvedHost(ctx, &hosts[i])
		config := model.WAFHostConfig{
			ProxyHostID:    host.ID,
			ProxyHostName:  hostName,
			WAFEnabled:     eff.WAFEnabled,
			WAFMode:        eff.WAFMode,
			ExclusionCount: exclusionCounts[host.ID],
		}
		configs = append(configs, config)
	}

	response := model.WAFHostConfigListResponse{
		Hosts: configs,
		Total: len(configs),
	}

	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(response)
}

// GetHostConfig returns detailed WAF configuration for a specific proxy host
func (h *WAFHandler) GetHostConfig(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()

	// Extract proxy host ID from URL path (handles both /api/waf/hosts/ and /api/v1/waf/hosts/)
	path := r.URL.Path
	path = strings.TrimPrefix(path, "/api/v1/waf/hosts/")
	path = strings.TrimPrefix(path, "/api/waf/hosts/")
	proxyHostID := strings.TrimSuffix(path, "/config")

	// Get the proxy host
	host, err := h.proxyHostRepo.GetByID(ctx, proxyHostID)
	if err != nil {
		httpDatabaseError(w, "get proxy host for WAF config", err)
		return
	}
	if host == nil {
		httpJSONError(w, "Proxy host not found", http.StatusNotFound)
		return
	}

	// Get exclusions for this host
	exclusions, err := h.wafRepo.GetExclusionsByProxyHost(ctx, proxyHostID)
	if err != nil {
		httpDatabaseError(w, "get WAF exclusions", err)
		return
	}

	hostName := ""
	if len(host.DomainNames) > 0 {
		hostName = host.DomainNames[0]
	}

	eff := h.resolvedHost(ctx, host)
	config := model.WAFHostConfig{
		ProxyHostID:    host.ID,
		ProxyHostName:  hostName,
		WAFEnabled:     eff.WAFEnabled,
		WAFMode:        eff.WAFMode,
		Exclusions:     exclusions,
		ExclusionCount: len(exclusions),
	}

	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(config)
}

// DisableRule disables a WAF rule for a specific proxy host
func (h *WAFHandler) DisableRule(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()

	// Parse path: /api/v1/waf/hosts/{hostId}/rules/{ruleId}/disable
	path := r.URL.Path
	path = strings.TrimPrefix(path, "/api/v1/waf/hosts/")
	path = strings.TrimPrefix(path, "/api/waf/hosts/")
	parts := strings.Split(path, "/")
	if len(parts) < 3 {
		httpJSONError(w, "Invalid path", http.StatusBadRequest)
		return
	}

	proxyHostID := parts[0]
	ruleIDStr := parts[2]

	ruleID, err := strconv.Atoi(ruleIDStr)
	if err != nil {
		httpJSONError(w, "Invalid rule ID", http.StatusBadRequest)
		return
	}

	// An empty body is allowed and means "disable this rule for the host", which
	// is what the rule id in the path already says. A body that is present but
	// malformed is not the same thing: swallowing it used to widen the request
	// to a host-wide exclusion, so a caller asking to switch a rule off for one
	// path got it switched off everywhere — the exact over-broad behaviour
	// scoped exclusions exist to avoid. (#231)
	var req model.CreateWAFRuleExclusionRequest
	body, err := io.ReadAll(io.LimitReader(r.Body, 1<<20))
	if err != nil {
		httpJSONError(w, "Could not read request body", http.StatusBadRequest)
		return
	}
	if len(bytes.TrimSpace(body)) > 0 {
		if err := json.Unmarshal(body, &req); err != nil {
			httpJSONError(w, "Invalid request body", http.StatusBadRequest)
			return
		}
	}
	req.RuleID = ruleID
	// The scope ends up inside a ModSecurity directive, so it is validated
	// before it can reach a config file. (#231)
	if err := req.ValidateScope(); err != nil {
		httpJSONError(w, err.Error(), http.StatusBadRequest)
		return
	}
	// The rule's description and category and the reason end up in comments
	// of the host's ModSecurity file, one line each.
	if err := model.ValidateExclusionText(req.RuleCategory, req.RuleDescription, req.Reason); err != nil {
		httpJSONError(w, trimInvalidInputPrefix(err), http.StatusBadRequest)
		return
	}

	// Check whether this exact scope is already excluded. Two scopes on one
	// rule are legitimate — /api/a and /api/b are separate exemptions — so the
	// duplicate test has to match the storage key, not just the rule. (#286)
	existing, err := h.wafRepo.GetExclusionByScope(ctx, proxyHostID, ruleID, req.ScopeType, req.ScopeValue)
	if err != nil {
		httpDatabaseError(w, "check WAF exclusion", err)
		return
	}
	if existing != nil {
		httpJSONError(w, "Rule already disabled for this scope", http.StatusConflict)
		return
	}

	// Create the exclusion
	req.DisabledBy = requestUsername(ctx)
	exclusion, err := h.wafRepo.CreateExclusion(ctx, proxyHostID, &req)
	if err != nil {
		httpDatabaseError(w, "create WAF exclusion", err)
		return
	}

	// Record policy history
	history := &model.WAFPolicyHistory{
		ProxyHostID:     proxyHostID,
		RuleID:          ruleID,
		RuleCategory:    req.RuleCategory,
		RuleDescription: req.RuleDescription,
		Action:          "disabled",
		Reason:          req.Reason,
		ChangedBy:       requestUsername(ctx),
	}
	h.wafRepo.CreatePolicyHistory(ctx, history)
	h.auditRules(ctx, proxyHostID, map[string]interface{}{"rule_id": ruleID, "action": "disabled", "scope_type": exclusion.ScopeType, "scope_value": exclusion.ScopeValue})

	if err := h.configs.RegenerateConfigForHost(ctx, proxyHostID); err != nil {
		configFailed(w, "Rule exclusion saved", err)
		return
	}

	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusCreated)
	json.NewEncoder(w).Encode(exclusion)
}

// DisableRuleByHost disables a WAF rule for a proxy host identified by domain name
func (h *WAFHandler) DisableRuleByHost(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()

	// Parse request body
	var req struct {
		Host            string `json:"host"`
		RuleID          int    `json:"rule_id"`
		RuleCategory    string `json:"rule_category,omitempty"`
		RuleDescription string `json:"rule_description,omitempty"`
		Reason          string `json:"reason,omitempty"`
		ScopeType       string `json:"scope_type,omitempty"`
		ScopeValue      string `json:"scope_value,omitempty"`
	}

	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		httpJSONError(w, "Invalid request body", http.StatusBadRequest)
		return
	}

	if req.Host == "" {
		httpJSONError(w, "Host is required", http.StatusBadRequest)
		return
	}
	if req.RuleID == 0 {
		httpJSONError(w, "Rule ID is required", http.StatusBadRequest)
		return
	}
	// Written into comments of the host's ModSecurity file, one line each.
	if err := model.ValidateExclusionText(req.RuleCategory, req.RuleDescription, req.Reason); err != nil {
		httpJSONError(w, trimInvalidInputPrefix(err), http.StatusBadRequest)
		return
	}

	// Strip port suffix from host (e.g. "example.com:443" → "example.com")
	hostLookup := req.Host
	if h, _, err := net.SplitHostPort(hostLookup); err == nil {
		hostLookup = h
	}

	// Look up proxy host by domain name
	host, err := h.proxyHostRepo.GetByDomain(ctx, hostLookup)
	if err != nil {
		httpDatabaseError(w, "lookup proxy host by domain", err)
		return
	}
	if host == nil {
		httpJSONError(w, "Proxy host not found for domain: "+hostLookup+". Use global disable instead.", http.StatusNotFound)
		return
	}

	proxyHostID := host.ID

	// Create the exclusion request. Validation runs before the duplicate check
	// because it normalises the scope — an omitted scope_type becomes "host",
	// and comparing the raw "" against stored rows would never match. (#286)
	exclusionReq := &model.CreateWAFRuleExclusionRequest{
		RuleID:          req.RuleID,
		RuleCategory:    req.RuleCategory,
		RuleDescription: req.RuleDescription,
		Reason:          req.Reason,
		ScopeType:       req.ScopeType,
		ScopeValue:      req.ScopeValue,
		DisabledBy:      requestUsername(ctx),
	}
	if err := exclusionReq.ValidateScope(); err != nil {
		httpJSONError(w, err.Error(), http.StatusBadRequest)
		return
	}

	// Check whether this exact scope is already excluded (#286).
	existing, err := h.wafRepo.GetExclusionByScope(ctx, proxyHostID, req.RuleID, exclusionReq.ScopeType, exclusionReq.ScopeValue)
	if err != nil {
		httpDatabaseError(w, "check WAF exclusion", err)
		return
	}
	if existing != nil {
		httpJSONError(w, "Rule already disabled for this host and scope", http.StatusConflict)
		return
	}

	// Create the exclusion
	exclusion, err := h.wafRepo.CreateExclusion(ctx, proxyHostID, exclusionReq)
	if err != nil {
		httpDatabaseError(w, "create WAF exclusion", err)
		return
	}

	// Record policy history
	history := &model.WAFPolicyHistory{
		ProxyHostID:     proxyHostID,
		RuleID:          req.RuleID,
		RuleCategory:    req.RuleCategory,
		RuleDescription: req.RuleDescription,
		Action:          "disabled",
		Reason:          req.Reason,
		ChangedBy:       requestUsername(ctx),
	}
	h.wafRepo.CreatePolicyHistory(ctx, history)
	h.auditRules(ctx, proxyHostID, map[string]interface{}{"rule_id": req.RuleID, "action": "disabled", "scope_type": exclusion.ScopeType, "scope_value": exclusion.ScopeValue})

	if err := h.configs.RegenerateConfigForHost(ctx, proxyHostID); err != nil {
		configFailed(w, "Rule exclusion saved", err)
		return
	}

	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusCreated)
	json.NewEncoder(w).Encode(exclusion)
}

// EnableRule enables a WAF rule for a specific proxy host (removes exclusion)
func (h *WAFHandler) EnableRule(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()

	// Parse path: /api/v1/waf/hosts/{hostId}/rules/{ruleId}/disable
	path := r.URL.Path
	path = strings.TrimPrefix(path, "/api/v1/waf/hosts/")
	path = strings.TrimPrefix(path, "/api/waf/hosts/")
	parts := strings.Split(path, "/")
	if len(parts) < 3 {
		httpJSONError(w, "Invalid path", http.StatusBadRequest)
		return
	}

	proxyHostID := parts[0]
	ruleIDStr := parts[2]

	ruleID, err := strconv.Atoi(ruleIDStr)
	if err != nil {
		httpJSONError(w, "Invalid rule ID", http.StatusBadRequest)
		return
	}

	// A rule may carry several scoped exclusions. Naming a scope removes just
	// that one; omitting it re-enables the rule outright, which is what the
	// rule toggle has always meant and what older clients still send. (#286)
	scopeType := r.URL.Query().Get("scope_type")
	scopeValue := r.URL.Query().Get("scope_value")
	// A scope_value on its own is a caller mistake, not an instruction to remove
	// everything — falling through to the rule-wide delete would silently throw
	// away exemptions the caller never named. (#286)
	if scopeType == "" && scopeValue != "" {
		httpJSONError(w, "scope_value requires scope_type", http.StatusBadRequest)
		return
	}
	scoped := scopeType != ""

	var exclusion *model.WAFRuleExclusion
	if scoped {
		// Here the scope is a lookup key, not a new value, so only the type is
		// checked. Running the create-time value rules would make any row an
		// older release stored — a bare "/" uri scope, say — impossible to
		// remove through this endpoint. (#286)
		switch scopeType {
		case model.WAFScopeHost, model.WAFScopeURI, model.WAFScopeParam:
		default:
			httpJSONError(w, "invalid scope_type: must be host, uri or param", http.StatusBadRequest)
			return
		}
		if scopeType == model.WAFScopeHost {
			scopeValue = ""
		}
		exclusion, _ = h.wafRepo.GetExclusionByScope(ctx, proxyHostID, ruleID, scopeType, scopeValue)
		err = h.wafRepo.DeleteExclusionByScope(ctx, proxyHostID, ruleID, scopeType, scopeValue)
	} else {
		// Get exclusion info before deleting (for history)
		exclusion, _ = h.wafRepo.GetExclusionByRuleID(ctx, proxyHostID, ruleID)
		err = h.wafRepo.DeleteExclusion(ctx, proxyHostID, ruleID)
	}
	if errors.Is(err, sql.ErrNoRows) {
		httpJSONError(w, "Rule exclusion not found", http.StatusNotFound)
		return
	}
	if err != nil {
		httpDatabaseError(w, "delete WAF exclusion", err)
		return
	}

	// Record policy history
	history := &model.WAFPolicyHistory{
		ProxyHostID: proxyHostID,
		RuleID:      ruleID,
		Action:      "enabled",
		ChangedBy:   requestUsername(ctx),
	}
	if exclusion != nil {
		history.RuleCategory = exclusion.RuleCategory
		history.RuleDescription = exclusion.RuleDescription
	}
	h.wafRepo.CreatePolicyHistory(ctx, history)
	details := map[string]interface{}{"rule_id": ruleID, "action": "enabled"}
	if scoped {
		details["scope_type"], details["scope_value"] = scopeType, scopeValue
	}
	h.auditRules(ctx, proxyHostID, details)

	if err := h.configs.RegenerateConfigForHost(ctx, proxyHostID); err != nil {
		configFailed(w, "Rule exclusion removed", err)
		return
	}

	w.WriteHeader(http.StatusNoContent)
}

// GetPolicyHistory returns the policy change history for a proxy host
func (h *WAFHandler) GetPolicyHistory(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()

	// Parse path: /api/v1/waf/hosts/{hostId}/history
	path := r.URL.Path
	path = strings.TrimPrefix(path, "/api/v1/waf/hosts/")
	path = strings.TrimPrefix(path, "/api/waf/hosts/")
	proxyHostID := strings.TrimSuffix(path, "/history")

	// Get limit from query params (default 100)
	limitStr := r.URL.Query().Get("limit")
	limit := 100
	if limitStr != "" {
		if l, err := strconv.Atoi(limitStr); err == nil && l > 0 {
			limit = l
		}
	}

	// Get history
	history, err := h.wafRepo.GetPolicyHistory(ctx, proxyHostID, limit)
	if err != nil {
		httpDatabaseError(w, "get WAF policy history", err)
		return
	}

	// Get total count
	total, err := h.wafRepo.CountPolicyHistory(ctx, proxyHostID)
	if err != nil {
		httpDatabaseError(w, "count WAF policy history", err)
		return
	}

	response := model.WAFPolicyHistoryResponse{
		History: history,
		Total:   total,
	}

	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(response)
}

// configFailed answers a rule change that was saved and that nginx did not take.
func configFailed(w http.ResponseWriter, what string, err error) {
	log.Printf("[WAF] %s but nginx did not take it: %v", what, err)
	if !writeReloadRejected(w, err) {
		httpJSONErrorWithDetails(w, what+" but failed to apply nginx config", http.StatusInternalServerError, SafeErrorDetail(err))
	}
}

// auditRules records a rule change; hostID is "" for a change on all hosts.
func (h *WAFHandler) auditRules(ctx context.Context, hostID string, details map[string]interface{}) {
	if h.audit == nil {
		return
	}
	if hostID == "" {
		details["all_hosts"] = true
	}
	h.audit.LogWAFRulesUpdated(ctx, hostNameForAudit(ctx, h.proxyHostRepo, hostID), details)
}

// hostNameForAudit returns a host's first name, "" for no host.
func hostNameForAudit(ctx context.Context, hosts *repository.ProxyHostRepository, id string) string {
	if id == "" {
		return ""
	}
	if host, err := hosts.GetByID(ctx, id); err == nil && host != nil && len(host.DomainNames) > 0 {
		return host.DomainNames[0]
	}
	return id
}
