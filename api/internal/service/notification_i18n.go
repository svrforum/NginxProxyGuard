package service

import "strings"

// Notification wording, per language (#221).
//
// The first version derived English text and called that a design decision on
// the grounds that "the server has no locale". That was a technical excuse: the
// person who configured the channel in Korean is the person who reads the
// alert, and sending them English is simply wrong. The language is now the
// channel's own setting, because one instance can legitimately post to a
// Korean team channel and an English one.
//
// This is a small hand-rolled table rather than a translation library. The
// vocabulary is fixed and tiny — nine events, three severities, a handful of
// field labels — and pulling in i18n machinery for it would cost more than it
// explains.

const (
	LangKorean  = "ko"
	LangEnglish = "en"
)

// SupportedNotificationLanguages is what the UI offers and Validate accepts.
var SupportedNotificationLanguages = []string{LangEnglish, LangKorean}

func normaliseLang(lang string) string {
	switch strings.ToLower(strings.TrimSpace(lang)) {
	case LangKorean, "ko-kr":
		return LangKorean
	default:
		return LangEnglish
	}
}

var notificationStrings = map[string]map[string]string{
	LangEnglish: {
		"severity.error":    "Problem",
		"severity.warning":  "Notice",
		"severity.info":     "Info",
		"severity.resolved": "Resolved",

		"event.cert.renewal_failed": "certificate renewal failed",
		"event.cert.renewed":        "certificate renewed",
		"event.ddns.sync_failed":    "DDNS update failed",
		"event.ddns.recovered":      "DDNS updating again",
		"event.backup.failed":       "scheduled backup failed",
		// Recovery titles for events whose recovery travels under the failure's
		// own key. Without them the headline reads "Resolved — backup failed".
		"event.backup.failed.resolved":       "scheduled backup working again",
		"event.nginx.reload_failed":          "nginx reload failed",
		"event.nginx.reload_failed.resolved": "nginx reloading again",
		"event.auth.login_failed":            "admin sign-in locked out",
		"event.ip.banned":                    "addresses banned",
		"event.ip.detected":                  "addresses detected (not banned)",
		"event.sso.login_refused":            "SSO sign-in refused",
		"event.digest.daily":                 "daily summary",
		"event.disk.space_low":               "disk space running low",
		"event.disk.space_critical":          "disk space critical",
		"event.disk.space_recovered":         "disk space back to normal",
		"event.host.down":                    "site not answering",
		"event.host.recovered":               "site answering again",
		"value.reason.backend_connect":       "the backend accepts no connection",
		"value.reason.backend_gateway":       "every answer lately was 502 or 504",
		"value.reason.proxy_stopped":         "nginx is not running, so no site answers",
		"field.free":                         "free",
		"field.growth_per_day":               "growth per day",
		"field.days_to_full":                 "days until full",
		"field.roles":                        "holds",
		"value.roles.db":                     "database",
		"value.roles.nginx_logs":             "nginx logs",
		"value.roles.backups":                "backups",
		"value.roles.docker":                 "Docker images and container logs",
		"value.roles.archive":                "raw log archive",
		"field.action":                       "action",
		"value.action.emergency_compression": "compressing older log chunks now; nothing is deleted",
		"value.action.nothing_to_compress":   "older log chunks are already compressed; free space by hand",
		"value.action.insufficient_space":    "too little room left to compress safely; free space by hand",
		"value.action.disabled":              "emergency compression is turned off (NPG_DISK_EMERGENCY_COMPRESS)",
		"value.action.dry_run":               "dry run: only logging what would be compressed",
		"value.action.unavailable":           "could not check what can be compressed; free space by hand",
		"event.test":                         "test notification",

		// Domain entries (#320). Both recover under their own key.
		"event.dns_entry.review":                "domain entry needs review",
		"event.dns_entry.review.resolved":       "domain entry confirmed",
		"event.dns_entry.apply_failed":          "domain entry change not applied",
		"event.dns_entry.apply_failed.resolved": "domain entry alert cleared",
		"sample.dnsReview":                      "partner.example.com needs review: its CNAME target changed from home.example.com to edge.example.com. NPG allows none of its addresses until an operator confirms it.",
		"sample.dnsApplyFailed":                 "nginx still allows addresses removed from 1 domain entry (partner.example.com): nginx -t fails in proxy_host_1.conf.",

		"field.host":     "host",
		"field.ip":       "address",
		"field.country":  "country",
		"field.count":    "count",
		"field.reason":   "reason",
		"field.detail":   "detail",
		"field.subject":  "subject",
		"field.time":     "time",
		"field.instance": "instance",

		"digest.title":         "Nginx Proxy Guard — last 24 hours",
		"digest.requests":      "Requests",
		"digest.hosts":         "Proxy hosts active",
		"digest.redirects":     "Redirects active",
		"digest.certificates":  "Certificates",
		"digest.bannedActive":  "Addresses currently banned",
		"digest.quiet":         "Nothing was blocked.",
		"digest.blocked":       "Blocked requests",
		"digest.topIPs":        "Most blocked addresses",
		"digest.overview":      "Overview",
		"digest.parked":        "Held for this summary",
		"digest.resources":     "Server resources",
		"digest.cpu":           "CPU",
		"digest.memory":        "Memory",
		"digest.disk":          "Disk",
		"digest.database":      "Database",
		"digest.uptime":        "Uptime",
		"unit.day":             "d",
		"unit.hour":            "h",
		"unit.minute":          "m",
		"digest.certs":         "Certificates expiring within 30 days",
		"digest.failing":       "Still failing",
		"digest.since":         "since",
		"digest.openDashboard": "Open the dashboard",
		"sample.test":          "This is a test from Nginx Proxy Guard.",
		"sample.certFail":      "DNS challenge timed out after 120s",
		"sample.certOK":        "valid for another 90 days",
		"sample.ddnsFail":      "provider rejected the update: invalid credentials",
		"sample.backup":        "no space left on device",
		"sample.nginx":         "nginx -t failed: duplicate location \"/\"",
		"sample.andMore":       "and 2 more",
		"footer.signature":     "Nginx Proxy Guard",
	},
	LangKorean: {
		"severity.error":    "문제",
		"severity.warning":  "주의",
		"severity.info":     "알림",
		"severity.resolved": "복구됨",

		"event.cert.renewal_failed":          "인증서 갱신 실패",
		"event.cert.renewed":                 "인증서 갱신 성공",
		"event.ddns.sync_failed":             "DDNS 갱신 실패",
		"event.ddns.recovered":               "DDNS 갱신 복구",
		"event.backup.failed":                "예약 백업 실패",
		"event.backup.failed.resolved":       "예약 백업 정상화",
		"event.nginx.reload_failed":          "nginx 리로드 실패",
		"event.nginx.reload_failed.resolved": "nginx 리로드 정상화",
		"event.auth.login_failed":            "관리자 로그인 잠금",
		"event.ip.banned":                    "IP 차단",
		"event.ip.detected":                  "IP 감지 (차단 안 함)",
		"event.sso.login_refused":            "SSO 로그인 거부",
		"event.digest.daily":                 "일일 요약",
		"event.disk.space_low":               "디스크 공간 부족",
		"event.disk.space_critical":          "디스크 공간 위험",
		"event.disk.space_recovered":         "디스크 공간 정상화",
		"event.host.down":                    "사이트 응답 없음",
		"event.host.recovered":               "사이트 정상화",
		"value.reason.backend_connect":       "백엔드에 연결되지 않습니다",
		"value.reason.backend_gateway":       "최근 응답이 모두 502·504입니다",
		"value.reason.proxy_stopped":         "nginx가 실행되고 있지 않아 모든 사이트가 열리지 않습니다",
		"field.free":                         "여유 공간",
		"field.growth_per_day":               "하루 증가량",
		"field.days_to_full":                 "가득 차기까지(일)",
		"field.roles":                        "저장 내용",
		"value.roles.db":                     "데이터베이스",
		"value.roles.nginx_logs":             "nginx 로그",
		"value.roles.backups":                "백업",
		"value.roles.docker":                 "Docker 이미지·컨테이너 로그",
		"value.roles.archive":                "원본 로그 보관소",
		"field.action":                       "조치",
		"value.action.emergency_compression": "지난 로그 청크를 지금 압축합니다. 지우는 데이터는 없습니다",
		"value.action.nothing_to_compress":   "지난 로그 청크는 이미 압축되어 있습니다. 공간을 직접 확보하세요",
		"value.action.insufficient_space":    "안전하게 압축할 여유 공간이 없습니다. 공간을 직접 확보하세요",
		"value.action.disabled":              "비상 압축이 꺼져 있습니다 (NPG_DISK_EMERGENCY_COMPRESS)",
		"value.action.dry_run":               "시험 실행: 압축할 대상만 기록합니다",
		"value.action.unavailable":           "압축할 대상을 확인하지 못했습니다. 공간을 직접 확보하세요",
		"event.test":                         "테스트 알림",

		// Domain entries (#320).
		"event.dns_entry.review":                "도메인 항목 검토 필요",
		"event.dns_entry.review.resolved":       "도메인 항목 확인됨",
		"event.dns_entry.apply_failed":          "도메인 항목 변경 미반영",
		"event.dns_entry.apply_failed.resolved": "도메인 항목 경보 해제",
		"sample.dnsReview":                      "partner.example.com 검토 필요: CNAME 대상이 home.example.com에서 edge.example.com(으)로 바뀌었습니다. 운영자가 확인할 때까지 이 도메인의 주소를 허용하지 않습니다.",
		"sample.dnsApplyFailed":                 "도메인 항목 1개(partner.example.com)에서 뺀 주소를 nginx가 아직 허용합니다: proxy_host_1.conf에서 nginx -t가 실패합니다.",

		"field.host":     "호스트",
		"field.ip":       "주소",
		"field.country":  "국가",
		"field.count":    "건수",
		"field.reason":   "사유",
		"field.detail":   "상세",
		"field.subject":  "대상",
		"field.time":     "시각",
		"field.instance": "인스턴스",

		"digest.title":         "Nginx Proxy Guard — 최근 24시간",
		"digest.requests":      "요청 수",
		"digest.hosts":         "활성 프록시 호스트",
		"digest.redirects":     "활성 리다이렉트",
		"digest.certificates":  "인증서",
		"digest.bannedActive":  "현재 차단 중인 주소",
		"digest.quiet":         "차단된 요청이 없습니다.",
		"digest.blocked":       "차단된 요청",
		"digest.topIPs":        "가장 많이 차단된 주소",
		"digest.overview":      "현황",
		"digest.parked":        "요약으로 모아둔 알림",
		"digest.resources":     "서버 자원",
		"digest.cpu":           "CPU",
		"digest.memory":        "메모리",
		"digest.disk":          "디스크",
		"digest.database":      "데이터베이스",
		"digest.uptime":        "가동 시간",
		"unit.day":             "일",
		"unit.hour":            "시간",
		"unit.minute":          "분",
		"digest.certs":         "30일 내 만료 예정 인증서",
		"digest.failing":       "아직 복구되지 않음",
		"digest.since":         "시작",
		"digest.openDashboard": "대시보드 열기",
		"sample.test":          "Nginx Proxy Guard 테스트 알림입니다.",
		"sample.certFail":      "DNS 챌린지가 120초 후 시간 초과되었습니다",
		"sample.certOK":        "90일 더 유효합니다",
		"sample.ddnsFail":      "공급자가 갱신을 거부했습니다: 자격증명 오류",
		"sample.backup":        "디스크 공간이 부족합니다",
		"sample.nginx":         "nginx -t 실패: location \"/\" 중복",
		"sample.andMore":       "외 2건",
		"footer.signature":     "Nginx Proxy Guard",
	},
}

// tr looks up one string, falling back to English and then to the key itself so
// a missing entry degrades to something readable rather than to blank.
func tr(lang, key string) string {
	l := normaliseLang(lang)
	if v, ok := notificationStrings[l][key]; ok && v != "" {
		return v
	}
	if v, ok := notificationStrings[LangEnglish][key]; ok && v != "" {
		return v
	}
	return key
}
