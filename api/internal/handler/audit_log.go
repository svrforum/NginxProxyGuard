package handler

import (
	"encoding/json"
	"net/http"
	"time"

	"github.com/google/uuid"
	"github.com/labstack/echo/v4"

	"nginx-proxy-guard/internal/config"
	"nginx-proxy-guard/internal/redact"
	"nginx-proxy-guard/internal/repository"
	"nginx-proxy-guard/internal/util"
)

type AuditLogHandler struct {
	repo      *repository.AuditLogRepository
	tokenRepo *repository.APITokenRepository
}

func NewAuditLogHandler(repo *repository.AuditLogRepository, tokenRepo *repository.APITokenRepository) *AuditLogHandler {
	return &AuditLogHandler{repo: repo, tokenRepo: tokenRepo}
}

// ListAuditLogs returns audit logs with optional filters
// GET /api/v1/audit-logs
func (h *AuditLogHandler) ListAuditLogs(c echo.Context) error {
	filter := repository.AuditLogFilter{
		Action:       c.QueryParam("action"),
		ResourceType: c.QueryParam("resource_type"),
		Search:       c.QueryParam("search"),
	}
	// Validate uuid; an invalid value would hit the uuid column and raise a
	// Postgres "invalid input syntax for type uuid" error (500 + DB log).
	//
	// Answering 400 rather than dropping the value. Silently ignoring it meant
	// a request for ONE user's audit trail came back as everyone's, with a 200
	// and no indication the filter had not been applied — the one failure mode
	// an audit log must not have.
	if uid := c.QueryParam("user_id"); uid != "" {
		if _, err := uuid.Parse(uid); err != nil {
			return badRequestError(c, "user_id: "+ErrMsgInvalidIdentifier)
		}
		filter.UserID = uid
	}

	// Parse limit and offset using utility functions
	filter.Limit = util.ParseLimitParam(c, config.DefaultAuditLogLimit)
	filter.Offset = util.ParseOffsetParam(c)

	// Parse time range
	filter.StartTime, filter.EndTime = util.ParseTimeRange(c)

	logs, total, err := h.repo.List(c.Request().Context(), filter)
	if err != nil {
		return directInternalError(c, err)
	}

	// Format logs for display
	formattedLogs := make([]map[string]interface{}, len(logs))
	for i, log := range logs {
		hideListKeys(&log)
		formattedLogs[i] = map[string]interface{}{
			"id":            log.ID,
			"username":      log.Username,
			"action":        log.Action,
			"action_label":  formatActionLabel(log.Action),
			"resource_type": log.ResourceType,
			"resource_id":   log.ResourceID,
			"resource_name": log.ResourceName,
			"details":       log.Details,
			"ip_address":    log.IPAddress,
			"user_agent":    log.UserAgent,
			"created_at":    log.CreatedAt,
		}
	}

	return c.JSON(http.StatusOK, map[string]interface{}{
		"logs":   formattedLogs,
		"total":  total,
		"limit":  filter.Limit,
		"offset": filter.Offset,
	})
}

// hideListKeys takes the keys of blocklist addresses out of an entry: versions
// before 3.0 stored the whole address, also as the name of a list without one.
func hideListKeys(log *repository.AuditLog) {
	if log.ResourceType == nil || *log.ResourceType != "filter_subscription" {
		return
	}
	if log.ResourceName != nil {
		name := redact.Addresses(*log.ResourceName)
		log.ResourceName = &name
	}
	if log.Details != nil {
		log.Details = json.RawMessage(redact.Addresses(string(log.Details)))
	}
}

// GetActions returns available action types
// GET /api/v1/audit-logs/actions
func (h *AuditLogHandler) GetActions(c echo.Context) error {
	actions, err := h.repo.GetActions(c.Request().Context())
	if err != nil {
		return directInternalError(c, err)
	}

	// Format actions with labels
	formattedActions := make([]map[string]string, len(actions))
	for i, action := range actions {
		formattedActions[i] = map[string]string{
			"value": action,
			"label": formatActionLabel(action),
		}
	}

	return c.JSON(http.StatusOK, formattedActions)
}

// GetResourceTypes returns available resource types
// GET /api/v1/audit-logs/resource-types
func (h *AuditLogHandler) GetResourceTypes(c echo.Context) error {
	types, err := h.repo.GetResourceTypes(c.Request().Context())
	if err != nil {
		return directInternalError(c, err)
	}

	// Format types with labels
	formattedTypes := make([]map[string]string, len(types))
	for i, t := range types {
		formattedTypes[i] = map[string]string{
			"value": t,
			"label": formatResourceTypeLabel(t),
		}
	}

	return c.JSON(http.StatusOK, formattedTypes)
}

// ListAPITokenUsage returns API token usage logs
// GET /api/v1/audit-logs/api-tokens
func (h *AuditLogHandler) ListAPITokenUsage(c echo.Context) error {
	// Parse limit and offset using utility functions
	limit := util.ParseLimitParam(c, config.DefaultAuditLogLimit)
	offset := util.ParseOffsetParam(c)

	// Get all tokens first to map them
	tokens, err := h.tokenRepo.ListAll(c.Request().Context())
	if err != nil {
		return c.JSON(http.StatusInternalServerError, map[string]string{
			"error": "Failed to fetch tokens",
		})
	}

	tokenMap := make(map[string]*struct {
		Name     string
		Prefix   string
		Username string
	})
	for _, t := range tokens {
		tokenMap[t.ID] = &struct {
			Name     string
			Prefix   string
			Username string
		}{t.Name, t.TokenPrefix, t.Username}
	}

	// Get usage logs for all tokens
	since := time.Now().Add(-7 * 24 * time.Hour) // Last 7 days
	var allUsages []map[string]interface{}

	for _, t := range tokens {
		usages, err := h.tokenRepo.GetUsageStats(c.Request().Context(), t.ID, since)
		if err != nil {
			continue
		}

		for _, u := range usages {
			allUsages = append(allUsages, map[string]interface{}{
				"id":            u.ID,
				"token_id":      u.TokenID,
				"token_name":    t.Name,
				"token_prefix":  t.TokenPrefix,
				"username":      t.Username,
				"endpoint":      u.Endpoint,
				"method":        u.Method,
				"status_code":   u.StatusCode,
				"client_ip":     u.ClientIP,
				"user_agent":    u.UserAgent,
				"response_time": u.ResponseTimeMs,
				"created_at":    u.CreatedAt,
			})
		}
	}

	// Sort by created_at descending
	for i := 0; i < len(allUsages)-1; i++ {
		for j := i + 1; j < len(allUsages); j++ {
			ti := allUsages[i]["created_at"].(time.Time)
			tj := allUsages[j]["created_at"].(time.Time)
			if ti.Before(tj) {
				allUsages[i], allUsages[j] = allUsages[j], allUsages[i]
			}
		}
	}

	// Apply pagination
	total := len(allUsages)
	start := offset
	end := offset + limit
	if start > total {
		start = total
	}
	if end > total {
		end = total
	}
	pagedUsages := allUsages[start:end]

	return c.JSON(http.StatusOK, map[string]interface{}{
		"logs":   pagedUsages,
		"total":  total,
		"limit":  limit,
		"offset": offset,
	})
}

// Helper functions for formatting labels
func formatActionLabel(action string) string {
	labels := map[string]string{
		"proxy_host_created":       "프록시 호스트 생성",
		"proxy_host_updated":       "프록시 호스트 수정",
		"proxy_host_deleted":       "프록시 호스트 삭제",
		"protection_changed":        "보안 수준 변경",
		"proxy_host_cloned":        "프록시 호스트 복제",
		"proxy_host_enabled":       "프록시 호스트 켜기",
		"proxy_host_disabled":      "프록시 호스트 끄기",
		"certificate_created":      "인증서 생성",
		"certificate_updated":      "인증서 수정",
		"certificate_deleted":      "인증서 삭제",
		"certificate_renewed":      "인증서 갱신",
		"certificate_downloaded":   "인증서 다운로드",
		"waf_enabled":              "WAF 켜기",
		"waf_disabled":             "WAF 끄기",
		"waf_rules_updated":        "WAF 규칙 수정",
		"exploit_rules_updated":    "취약점 공격 차단 규칙 수정",
		"settings_updated":         "설정 변경",
		"global_geo_updated":       "국가 제한 기본값 수정",
		"global_bot_filter_updated": "봇 차단 기본값 수정",
		"global_security_headers_updated": "보안 헤더 기본값 수정",
		"global_rate_limit_updated": "요청 수 제한 기본값 수정",
		"global_waf_updated": "WAF 기본값 수정",
		"global_cloud_providers_updated": "클라우드 차단 기본값 수정",
		"cloudflare_tunnel_updated": "Cloudflare Tunnel 설정 수정",
		"role_created":              "역할 생성",
		"role_updated":              "역할 수정",
		"role_deleted":              "역할 삭제",
		"user_role_assigned":        "사용자 역할 변경",
		"user_password_reset":       "사용자 비밀번호 초기화",
		"user_email_changed":        "사용자 이메일 변경",
		"user_login":               "로그인",
		"user_login_failed":        "로그인 실패",
		"user_logout":              "로그아웃",
		"user_created":             "사용자 생성",
		"user_updated":             "사용자 수정",
		"user_deleted":             "사용자 삭제",
		"password_changed":         "비밀번호 변경",
		"username_changed":         "사용자 이름 변경",
		"totp_enabled":             "2FA 켜기",
		"totp_disabled":            "2FA 끄기",
		"totp_failed":              "2FA 확인 실패",
		"backup_created":           "백업 생성",
		"backup_restored":          "백업 복원",
		"backup_downloaded":        "백업 다운로드",
		"backup_deleted":           "백업 삭제",
		"api_token_created":        "API 토큰 생성",
		"api_token_updated":        "API 토큰 수정",
		"api_token_revoked":        "API 토큰 폐기",
		"api_token_deleted":        "API 토큰 삭제",
		"api_token_ip_denied":      "API 토큰: 허용되지 않은 IP",
		"api_call":                 "API 호출",
		"api_call_error":           "API 호출 오류",
		"access_list_created":      "접근 목록 생성",
		"access_list_updated":      "접근 목록 수정",
		"access_list_deleted":      "접근 목록 삭제",
		"redirect_host_created":    "리다이렉트 호스트 생성",
		"redirect_host_updated":    "리다이렉트 호스트 수정",
		"redirect_host_deleted":    "리다이렉트 호스트 삭제",
		"rate_limit_enabled":       "요청 수 제한 저장 (켜짐)",
		"rate_limit_disabled":      "요청 수 제한 저장 (꺼짐)",
		"bot_filter_enabled":       "봇 차단 저장 (켜짐)",
		"bot_filter_disabled":      "봇 차단 저장 (꺼짐)",
		"security_headers_enabled": "보안 헤더 저장 (켜짐)",
		"security_headers_disabled": "보안 헤더 저장 (꺼짐)",
		"uri_block_enabled":        "차단 경로 저장 (켜짐)",
		"uri_block_disabled":       "차단 경로 저장 (꺼짐)",
		"fail2ban_enabled":         "Fail2ban 저장 (켜짐)",
		"fail2ban_disabled":        "Fail2ban 저장 (꺼짐)",
		"maintenance_enabled":      "점검 모드 저장 (켜짐)",
		"maintenance_disabled":     "점검 모드 저장 (꺼짐)",
		"host_monitor_enabled":     "상태 확인 켜기",
		"host_monitor_disabled":    "상태 확인 끄기",
		"log_rules_enabled":        "로그 수집 규칙 저장 (켜짐)",
		"log_rules_disabled":       "로그 수집 규칙 저장 (꺼짐)",
		"global_uri_block_enabled": "모든 호스트의 차단 경로 저장 (켜짐)",
		"global_uri_block_disabled": "모든 호스트의 차단 경로 저장 (꺼짐)",
		"geo_restriction_updated":  "국가 제한 수정",
		"upstream_updated":         "로드 밸런싱 수정",
		"ip_banned":                "IP 차단",
		"ip_unbanned":              "IP 차단 해제",
		"ip_ban_duration_changed":  "IP 차단 기간 변경",
		"ip_bulk_unbanned":         "IP 여러 개 차단 해제",
		"filter_subscription_created":   "차단 목록 구독 추가",
		"filter_subscription_updated":   "차단 목록 구독 수정",
		"filter_subscription_deleted":   "차단 목록 구독 삭제",
		"filter_subscription_refreshed": "차단 목록 새로 받기",
		"filter_subscription_catalog_subscribe": "추천 차단 목록 구독",
		"dns_entry_confirmed":      "도메인 다시 허용",
		"dns_entry_apply_requested": "허용 도메인 지금 다시 적용",
		"dns_entry_applied":        "허용 도메인 주소 적용",
		"dns_entry_review_needed":  "허용 도메인 검토 필요",
		"dns_entry_revoke_blocked": "허용 도메인 변경 미적용·해소",
		"dns_entries_env_disabled": "허용 도메인이 환경 변수로 꺼짐",
		"dns_entry_settings_changed": "허용 도메인 설정 변경",
		"dns_entries_changed":        "허용 도메인 목록 변경",
	}

	if label, ok := labels[action]; ok {
		return label
	}
	return action
}

func formatResourceTypeLabel(resourceType string) string {
	labels := map[string]string{
		"proxy_host":    "프록시 호스트",
		"certificate":   "인증서",
		"waf":           "WAF",
		"settings":      "설정",
		"user":          "사용자",
		"backup":        "백업",
		"api_token":     "API 토큰",
		"access_list":   "접근 목록",
		"redirect_host": "리다이렉트 호스트",
		"dns_entry":     "허용 도메인",

		"role":                "역할",
		"exploit_rules":       "취약점 공격 차단",
		"upstream":            "로드 밸런싱",
		"geo_restriction":     "국가 제한",
		"rate_limit":          "요청 수 제한",
		"bot_filter":          "봇 차단",
		"security_headers":    "보안 헤더",
		"uri_block":           "차단 경로",
		"global_uri_block":    "차단 경로",
		"fail2ban":            "Fail2ban",
		"maintenance":         "점검 모드",
		"host_monitor":        "상태 확인",
		"log_rules":           "로그 수집 규칙",
		"banned_ip":           "차단된 IP",
		"filter_subscription": "차단 목록 구독",
	}

	if label, ok := labels[resourceType]; ok {
		return label
	}
	return resourceType
}
