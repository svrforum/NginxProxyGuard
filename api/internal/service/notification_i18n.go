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
		"severity.warning":  "Warning",
		"severity.info":     "Info",
		"severity.resolved": "Resolved",

		"event.cert.renewal_failed": "certificate renewal failed",
		"event.cert.renewed":        "certificate renewed",
		"event.ddns.sync_failed":    "DDNS update failed",
		"event.ddns.recovered":      "DDNS updating again",
		"event.backup.failed":       "automatic backup failed",
		// Recovery titles for events whose recovery travels under the failure's
		// own key. Without them the headline reads "Resolved — backup failed".
		"event.backup.failed.resolved":       "automatic backup working again",
		"event.nginx.reload_failed":          "nginx configuration not applied",
		"event.nginx.reload_failed.resolved": "nginx configuration applied again",
		"event.auth.login_failed":            "admin sign-in locked out",
		"event.ip.banned":                    "IPs banned",
		"event.ip.detected":                  "IPs that keep failing (not banned)",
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

		// Why a sign-in was refused (sso.go) or locked out (auth.go).
		"value.reason.no_local_account":             "no NPG account is linked",
		"value.reason.no_verified_email":            "the SSO provider sent no email address",
		"value.reason.not_on_allowlist":             "not among the allowed emails or domains",
		"value.reason.required_group":               "not in the required group",
		"value.reason.required_group_claim_missing": "the SSO provider sent no groups",
		"value.reason.role_not_mapped":              "no matching group and no default role",
		"value.reason.role_sync_failed":             "could not set the role",
		"value.reason.locked_out":                   "5 failed sign-ins",
		// Why an address was banned, and why an allowed domain needs a look or was not applied.
		"value.reason.fail2ban":        "Fail2ban of the host",
		"value.reason.fail2ban_global": "Fail2ban for unknown domains",
		"value.reason.waf_auto_ban":    "automatic ban by the WAF",
		"value.reason.cname_changed":   "it points to another name (CNAME) now",
		"value.reason.reappeared":      "it came back with addresses it never had",
		"value.reason.unstable":        "its addresses changed too often within 24 hours",
		"value.reason.blocked":         "another error in the nginx configuration",
		"value.reason.failed":          "nginx could not be reached",
		"value.reason.rejected":        "nginx refused the new configuration",
		"value.reason.not_up":          "nginx is not running",

		"field.free":                         "free",
		"field.growth_per_day":               "growth per day",
		"field.days_to_full":                 "days until full",
		"field.roles":                        "holds",
		"value.roles.db":                     "database",
		"value.roles.nginx_logs":             "nginx logs",
		"value.roles.backups":                "backups",
		"value.roles.docker":                 "Docker images and container logs",
		"value.roles.archive":                "raw log archive",
		"field.action":                       "what NPG does",
		"value.action.emergency_compression": "compressing older logs now; nothing is deleted",
		"value.action.nothing_to_compress":   "older logs are already compressed; free space by hand",
		"value.action.insufficient_space":    "too little room left to compress safely; free space by hand",
		"value.action.disabled":              "emergency compression is turned off (NPG_DISK_EMERGENCY_COMPRESS)",
		"value.action.dry_run":               "dry run: only logging what would be compressed",
		"value.action.unavailable":           "could not check what can be compressed; free space by hand",
		"event.test":                         "test notification",

		// Domain entries (#320). Both recover under their own key.
		"event.dns_entry.review":                "allowed domain needs review",
		"event.dns_entry.review.resolved":       "allowed domain confirmed",
		"event.dns_entry.apply_failed":          "allowed domain change not applied",
		"event.dns_entry.apply_failed.resolved": "allowed domain alert cleared",
		"sample.dnsReview":                      "partner.example.com needs review: its CNAME target changed from home.example.com to edge.example.com. NPG allows none of its addresses until an operator confirms it.",
		"sample.dnsApplyFailed":                 "nginx still allows addresses removed from 1 allowed domain (partner.example.com): proxy_host_1.conf has an error.",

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
		"digest.hosts":         "Proxy hosts on",
		"digest.redirects":     "Redirect hosts on",
		"digest.certificates":  "Certificates",
		"digest.bannedActive":  "IPs banned now",
		"digest.quiet":         "Nothing was blocked.",
		"digest.blocked":       "Blocked requests",
		"digest.topIPs":        "IPs with the most blocked requests",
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
		"sample.certFail":      "the domain check (DNS) timed out after 120s",
		"sample.certOK":        "valid for another 90 days",
		"sample.ddnsFail":      "the DNS provider did not accept the update: invalid credentials",
		"sample.backup":        "no space left on device",
		"sample.nginx":         "nginx -t failed: duplicate location \"/\"",
		"sample.andMore":       "and 2 more",
		"footer.signature":     "Nginx Proxy Guard",

		// Why requests were blocked, in the words of the log screens.
		"value.block_reason.waf":                      "Attack check (WAF)",
		"value.block_reason.exploit_block":            "Exploit blocking",
		"value.block_reason.geo_block":                "Country",
		"value.block_reason.rate_limit":               "Rate limit",
		"value.block_reason.access_denied":            "Access list",
		"value.block_reason.filter_subscription":      "Blocklist",
		"value.block_reason.banned_ip":                "Banned IP",
		"value.block_reason.bot_filter":               "Bot",
		"value.block_reason.cloud_provider_block":     "Cloud",
		"value.block_reason.cloud_provider_challenge": "Cloud (CAPTCHA)",
		"value.block_reason.uri_block":                "Blocked path",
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
		"event.backup.failed":                "자동 백업 실패",
		"event.backup.failed.resolved":       "자동 백업 정상화",
		"event.nginx.reload_failed":          "nginx 설정 적용 실패",
		"event.nginx.reload_failed.resolved": "nginx 설정 적용 정상화",
		"event.auth.login_failed":            "관리자 로그인 잠금",
		"event.ip.banned":                    "IP 차단",
		"event.ip.detected":                  "실패가 반복된 IP (차단 안 함)",
		"event.sso.login_refused":            "SSO 로그인 차단",
		"event.digest.daily":                 "일일 요약",
		"event.disk.space_low":               "디스크 공간 부족",
		"event.disk.space_critical":          "디스크 공간 위험",
		"event.disk.space_recovered":         "디스크 공간 정상화",
		"event.host.down":                    "사이트 응답 없음",
		"event.host.recovered":               "사이트 정상화",
		"value.reason.backend_connect":       "백엔드에 연결되지 않습니다",
		"value.reason.backend_gateway":       "최근 응답이 모두 502·504입니다",
		"value.reason.proxy_stopped":         "nginx가 실행되고 있지 않아 모든 사이트가 열리지 않습니다",

		"value.reason.no_local_account":             "연결된 NPG 계정이 없습니다",
		"value.reason.no_verified_email":            "SSO 제공자가 이메일 주소를 알려 주지 않았습니다",
		"value.reason.not_on_allowlist":             "허용 이메일이나 도메인에 없습니다",
		"value.reason.required_group":               "필수 그룹에 속하지 않습니다",
		"value.reason.required_group_claim_missing": "SSO 제공자가 그룹을 알려 주지 않았습니다",
		"value.reason.role_not_mapped":              "맞는 그룹도 기본 역할도 없습니다",
		"value.reason.role_sync_failed":             "역할을 정하지 못했습니다",
		"value.reason.locked_out":                   "로그인 5번 실패",
		// Why an address was banned, and why an allowed domain needs a look or was not applied.
		"value.reason.fail2ban":        "호스트의 Fail2ban",
		"value.reason.fail2ban_global": "모르는 도메인의 Fail2ban",
		"value.reason.waf_auto_ban":    "WAF 자동 차단",
		"value.reason.cname_changed":   "다른 이름(CNAME)을 가리키게 되었습니다",
		"value.reason.reappeared":      "예전에 없던 주소로 다시 나타났습니다",
		"value.reason.unstable":        "24시간 안에 주소가 너무 자주 바뀌었습니다",
		"value.reason.blocked":         "nginx 설정에 다른 오류가 있습니다",
		"value.reason.failed":          "nginx에 전달하지 못했습니다",
		"value.reason.rejected":        "nginx가 새 설정을 받아들이지 않았습니다",
		"value.reason.not_up":          "nginx가 실행되고 있지 않습니다",

		"field.free":                         "여유 공간",
		"field.growth_per_day":               "하루 증가량",
		"field.days_to_full":                 "가득 차기까지(일)",
		"field.roles":                        "저장 내용",
		"value.roles.db":                     "데이터베이스",
		"value.roles.nginx_logs":             "nginx 로그",
		"value.roles.backups":                "백업",
		"value.roles.docker":                 "Docker 이미지·컨테이너 로그",
		"value.roles.archive":                "원본 로그 보관 폴더",
		"field.action":                       "NPG가 하는 일",
		"value.action.emergency_compression": "지난 로그를 지금 압축합니다. 삭제하는 데이터는 없습니다",
		"value.action.nothing_to_compress":   "지난 로그는 이미 압축되어 있습니다. 공간을 직접 확보하세요",
		"value.action.insufficient_space":    "안전하게 압축할 여유 공간이 없습니다. 공간을 직접 확보하세요",
		"value.action.disabled":              "비상 압축이 꺼져 있습니다 (NPG_DISK_EMERGENCY_COMPRESS)",
		"value.action.dry_run":               "시험 실행: 압축할 대상만 기록합니다",
		"value.action.unavailable":           "압축할 대상을 확인하지 못했습니다. 공간을 직접 확보하세요",
		"event.test":                         "테스트 알림",

		// Domain entries (#320).
		"event.dns_entry.review":                "허용 도메인 검토 필요",
		"event.dns_entry.review.resolved":       "허용 도메인 확인됨",
		"event.dns_entry.apply_failed":          "허용 도메인 변경 미적용",
		"event.dns_entry.apply_failed.resolved": "허용 도메인 경보 해제",
		"sample.dnsReview":                      "partner.example.com 검토 필요: CNAME 대상이 home.example.com에서 edge.example.com(으)로 바뀌었습니다. 운영자가 확인할 때까지 이 도메인의 주소를 허용하지 않습니다.",
		"sample.dnsApplyFailed":                 "허용 도메인 1개(partner.example.com)에서 뺀 주소를 nginx가 아직 허용합니다: proxy_host_1.conf에 오류가 있습니다.",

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
		"digest.hosts":         "켜진 프록시 호스트",
		"digest.redirects":     "켜진 리다이렉트 호스트",
		"digest.certificates":  "인증서",
		"digest.bannedActive":  "지금 차단된 IP",
		"digest.quiet":         "차단된 요청이 없습니다.",
		"digest.blocked":       "차단된 요청",
		"digest.topIPs":        "요청이 가장 많이 차단된 IP",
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
		"sample.certFail":      "도메인 확인(DNS)이 120초 안에 끝나지 않았습니다",
		"sample.certOK":        "90일 더 유효합니다",
		"sample.ddnsFail":      "DNS 제공자가 갱신을 받아들이지 않았습니다: 자격 증명 오류",
		"sample.backup":        "디스크 공간이 부족합니다",
		"sample.nginx":         "nginx -t 실패: location \"/\" 중복",
		"sample.andMore":       "외 2건",
		"footer.signature":     "Nginx Proxy Guard",

		"value.block_reason.waf":                      "공격 검사 (WAF)",
		"value.block_reason.exploit_block":            "취약점 공격 차단",
		"value.block_reason.geo_block":                "국가 제한",
		"value.block_reason.rate_limit":               "요청 수 제한",
		"value.block_reason.access_denied":            "접근 목록",
		"value.block_reason.filter_subscription":      "차단 목록 구독",
		"value.block_reason.banned_ip":                "차단된 IP",
		"value.block_reason.bot_filter":               "봇 차단",
		"value.block_reason.cloud_provider_block":     "클라우드 차단",
		"value.block_reason.cloud_provider_challenge": "클라우드 차단 (CAPTCHA)",
		"value.block_reason.uri_block":                "차단 경로",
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
