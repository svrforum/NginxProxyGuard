package handler

import "testing"

// The audit screen and GET /audit-logs/actions label every domain entry
// action; an unlabelled one would show its raw key.
func TestDNSEntryAuditLabels(t *testing.T) {
	for action, want := range map[string]string{
		"dns_entry_confirmed":        "도메인 다시 허용",
		"dns_entry_apply_requested":  "허용 도메인 지금 다시 적용",
		"dns_entry_applied":          "허용 도메인 주소 적용",
		"dns_entry_review_needed":    "허용 도메인 검토 필요",
		"dns_entry_revoke_blocked":   "허용 도메인 변경 미적용·해소",
		"dns_entries_env_disabled":   "허용 도메인이 환경 변수로 꺼짐",
		"dns_entry_settings_changed": "허용 도메인 설정 변경",
	} {
		if got := formatActionLabel(action); got != want {
			t.Errorf("formatActionLabel(%q) = %q, want %q", action, got, want)
		}
	}
	if got := formatResourceTypeLabel("dns_entry"); got != "허용 도메인" {
		t.Errorf("formatResourceTypeLabel(dns_entry) = %q", got)
	}
}
