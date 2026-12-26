package model

import (
	"fmt"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"time"
)

// RateLimit represents rate limiting configuration for a proxy host
type RateLimit struct {
	ID                string    `json:"id"`
	ProxyHostID       string    `json:"proxy_host_id"`
	Enabled           bool      `json:"enabled"`
	RequestsPerSecond int       `json:"requests_per_second"`
	BurstSize         int       `json:"burst_size"`
	ZoneSize          string    `json:"zone_size"`
	LimitBy           string    `json:"limit_by"` // ip, uri, ip_uri
	LimitResponse     int       `json:"limit_response"`
	WhitelistIPs      string    `json:"whitelist_ips,omitempty"`
	// DisableGlobal opts this host out of the global rate-limit default when it
	// is not running its own (enabled=false). Tri-state with Enabled (#198 slice 5).
	DisableGlobal     bool      `json:"disable_global"`
	CreatedAt         time.Time `json:"created_at"`
	UpdatedAt         time.Time `json:"updated_at"`

	// WhitelistHostnames are domain names (#320) whose addresses are
	// exempt like WhitelistIPs. Never null.
	WhitelistHostnames []string `json:"whitelist_hostnames"`
	// WhitelistDNS is what a host config renders of the names, with the
	// scope of the list the host uses: its own when it overrides, the
	// global one when it inherits (resolveRateLimit). Set for the render
	// only, never stored or sent.
	WhitelistDNS []DNSRef `json:"-"`
}

// CreateRateLimitRequest is the request to create/update rate limit config
type CreateRateLimitRequest struct {
	Enabled           *bool  `json:"enabled,omitempty"`
	RequestsPerSecond int    `json:"requests_per_second,omitempty"`
	BurstSize         int    `json:"burst_size,omitempty"`
	ZoneSize          string `json:"zone_size,omitempty"`
	LimitBy           string `json:"limit_by,omitempty"`
	LimitResponse     int    `json:"limit_response,omitempty"`
	// WhitelistIPs is a pointer so "" can mean "clear it". As a plain string the
	// repository could not tell an omitted field from a cleared one, mapped both
	// to NULL, and COALESCE brought the old list back — the per-host exception
	// list could never be emptied once set (#263).
	WhitelistIPs  *string `json:"whitelist_ips,omitempty"`
	DisableGlobal *bool   `json:"disable_global,omitempty"`

	// WhitelistHostnames replaces the stored names; nil (the field left
	// out) keeps them and [] clears them, for the same reason.
	WhitelistHostnames *[]string `json:"whitelist_hostnames,omitempty"`
}

// GlobalRateLimit is the singleton global rate-limit default hosts inherit
// unless they override or opt out (#198 slice 5). The nginx limit_req zone
// stays per-host; only these values are inherited.
type GlobalRateLimit struct {
	ID                string    `json:"id"`
	Enabled           bool      `json:"enabled"`
	RequestsPerSecond int       `json:"requests_per_second"`
	BurstSize         int       `json:"burst_size"`
	ZoneSize          string    `json:"zone_size"`
	LimitBy           string    `json:"limit_by"`
	LimitResponse     int       `json:"limit_response"`
	WhitelistIPs      string    `json:"whitelist_ips,omitempty"`
	CreatedAt         time.Time `json:"created_at"`
	UpdatedAt         time.Time `json:"updated_at"`

	// WhitelistHostnames are domain names (#320) whose addresses are
	// exempt like WhitelistIPs. Never null.
	WhitelistHostnames []string `json:"whitelist_hostnames"`
}

// UpdateGlobalRateLimitRequest is the partial-update request for the singleton.
type UpdateGlobalRateLimitRequest struct {
	Enabled           *bool  `json:"enabled,omitempty"`
	RequestsPerSecond int    `json:"requests_per_second,omitempty"`
	BurstSize         int    `json:"burst_size,omitempty"`
	ZoneSize          string `json:"zone_size,omitempty"`
	LimitBy           string `json:"limit_by,omitempty"`
	LimitResponse     int    `json:"limit_response,omitempty"`
	// Pointer for the same reason as the per-host request: absent keeps the
	// stored list, "" clears it. Previously an absent field silently wiped it.
	WhitelistIPs *string `json:"whitelist_ips,omitempty"`

	// WhitelistHostnames: nil keeps the stored names, [] clears them.
	WhitelistHostnames *[]string `json:"whitelist_hostnames,omitempty"`
}

// ParseIPWhitelist splits a rate-limit exception list into entries an nginx geo
// block can hold, returning the usable ones and the rejects separately.
//
// The two inputs disagree on shape: the per-host field is a textarea while its
// placeholder shows a comma-separated list, so commas, newlines and stray
// whitespace all have to work. A trailing `# comment` is dropped, matching the
// global trusted-IP list operators already know.
//
// Entries are normalized to their network address (10.0.0.1/8 -> 10.0.0.0/8)
// and de-duplicated. nginx does accept a prefix with host bits set — it warns
// ("low address bits are meaningless") and matches the same network — so this
// is about keeping the stored value equal to what nginx enforces, silencing
// that warn, and making the de-dup see 10.1.2.3/8 and 10.0.0.0/8 as one entry.
//
// Rejects come back to the caller instead of being dropped quietly. Both
// callers need them: the write path answers 400, and the render path skips
// them. The render-side skip is not optional — this column was never validated
// before, so rows written by earlier versions can hold anything, and one bad
// token inside a geo block is an [emerg] that blocks the reload for every host
// on the instance, not just this one.
func ParseIPWhitelist(raw string) (valid, invalid []string) {
	if strings.TrimSpace(raw) == "" {
		return nil, nil
	}
	seen := make(map[string]struct{})
	fields := strings.FieldsFunc(raw, func(r rune) bool {
		return r == ',' || r == '\n' || r == '\r' || r == ';'
	})
	for _, field := range fields {
		entry := strings.TrimSpace(field)
		if idx := strings.Index(entry, "#"); idx >= 0 {
			entry = strings.TrimSpace(entry[:idx])
		}
		if entry == "" {
			continue
		}
		normalized, ok := NormalizeIPOrCIDR(entry)
		if !ok {
			invalid = append(invalid, entry)
			continue
		}
		if _, dup := seen[normalized]; dup {
			continue
		}
		seen[normalized] = struct{}{}
		valid = append(valid, normalized)
	}
	return valid, invalid
}

// ValidateIPWhitelist names the first entry nginx could not use, so the API can
// say which value it rejected rather than failing the whole save anonymously.
func ValidateIPWhitelist(raw string) error {
	if _, invalid := ParseIPWhitelist(raw); len(invalid) > 0 {
		return fmt.Errorf("invalid rate limit exception %q: expected an IP address or CIDR range", invalid[0])
	}
	return nil
}

// Fail2banActions are the accepted values of Fail2banConfig.Action.
var Fail2banActions = []string{"block", "log", "notify"}

// ValidateFail2banRequest rejects fail codes and actions that would be
// accepted with HTTP 200 and then silently never match ("4o1", "401;403",
// "4xx") — the operator's "why doesn't fail2ban fire" experience. An empty
// FailCodes/Action is allowed: the upsert keeps the stored value.
func ValidateFail2banRequest(req *CreateFail2banRequest) error {
	if req.FailCodes != "" {
		if len(req.FailCodes) > 100 {
			return fmt.Errorf("%w: fail_codes is too long (max 100 characters)", ErrInvalidInput)
		}
		for _, part := range strings.Split(req.FailCodes, ",") {
			code, err := strconv.Atoi(strings.TrimSpace(part))
			if err != nil || code < 100 || code > 599 {
				return fmt.Errorf("%w: invalid fail code %q: expected comma-separated HTTP status codes (e.g. 401,403,429)", ErrInvalidInput, strings.TrimSpace(part))
			}
		}
	}
	if req.Action != "" {
		valid := false
		for _, a := range Fail2banActions {
			if req.Action == a {
				valid = true
				break
			}
		}
		if !valid {
			return fmt.Errorf("%w: invalid action %q: must be one of block, log, notify", ErrInvalidInput, req.Action)
		}
	}
	return nil
}

// NormalizeIPOrCIDR accepts a bare address or a prefix and returns the form
// nginx and ModSecurity match it as: a prefix as its network ("10.1.2.3/8" is
// 10.0.0.0/8), an IPv6 address in its short lower-case form, and an
// IPv4-mapped IPv6 address or range ("::ffff:192.0.2.1") as the IPv4 one
// clients connect from. ok=false for anything else. Rate limit exceptions,
// trusted proxies, priority allow and URI block exception entries all go
// through it.
func NormalizeIPOrCIDR(entry string) (string, bool) {
	if strings.Contains(entry, "/") {
		_, ipNet, err := net.ParseCIDR(entry)
		if err != nil {
			return "", false
		}
		return ipNet.String(), true
	}
	ip := net.ParseIP(entry)
	if ip == nil {
		return "", false
	}
	return ip.String(), true
}

// ParseIPRange reads an entry NormalizeIPOrCIDR takes. An address is a range of one.
func ParseIPRange(entry string) (netip.Prefix, bool) {
	entry, ok := NormalizeIPOrCIDR(strings.TrimSpace(entry))
	if !ok {
		return netip.Prefix{}, false
	}
	if a, err := netip.ParseAddr(entry); err == nil {
		return netip.PrefixFrom(a, a.BitLen()), true
	}
	p, err := netip.ParsePrefix(entry)
	return p, err == nil
}

// Fail2banConfig represents fail2ban-style auto blocking configuration
type Fail2banConfig struct {
	ID          string    `json:"id"`
	ProxyHostID string    `json:"proxy_host_id"`
	Enabled     bool      `json:"enabled"`
	MaxRetries  int       `json:"max_retries"`
	FindTime    int       `json:"find_time"`  // seconds
	BanTime     int       `json:"ban_time"`   // seconds, 0 = permanent
	FailCodes   string    `json:"fail_codes"` // comma separated: 403
	Action      string    `json:"action"`     // block, log, notify
	CreatedAt   time.Time `json:"created_at"`
	UpdatedAt   time.Time `json:"updated_at"`

	// UseGlobal takes max retries, find time and ban time from the global
	// Fail2ban settings instead of the stored ones. Fail codes and action stay
	// the host's own: the global jail's are chosen for traffic that matched no
	// host (400,444, log only), and a host using them would stop catching
	// failed logins or stop banning.
	UseGlobal bool `json:"use_global"`
}

// CreateFail2banRequest is the request to create/update fail2ban config
type CreateFail2banRequest struct {
	Enabled    *bool  `json:"enabled,omitempty"`
	MaxRetries int    `json:"max_retries,omitempty"`
	FindTime   int    `json:"find_time,omitempty"`
	BanTime    *int   `json:"ban_time,omitempty"` // pointer: absent keeps the stored value, 0 means permanent
	FailCodes  string `json:"fail_codes,omitempty"`
	Action     string `json:"action,omitempty"`
	UseGlobal  *bool  `json:"use_global,omitempty"` // absent keeps the stored value; a new row follows when it starts at the defaults
}

// Fail2banHostDefaults are the values a host's Fail2ban starts with. They
// match the global jail's, so a host left at them follows the global
// settings: on upgrade, and when restoring a backup made before UseGlobal.
const (
	Fail2banDefaultMaxRetries = 5
	Fail2banDefaultFindTime   = 600
	Fail2banDefaultBanTime    = 3600
	// 401 is left out: git, container registries and logged-out web apps get
	// it as a normal step, so counting it bans real users (#414).
	Fail2banDefaultFailCodes = "403"
)

// Fail2banValuesAreDefaults reports whether a host still has the values it
// started with.
func Fail2banValuesAreDefaults(maxRetries, findTime, banTime int) bool {
	return maxRetries == Fail2banDefaultMaxRetries && findTime == Fail2banDefaultFindTime && banTime == Fail2banDefaultBanTime
}

// GlobalFail2banConfig is the singleton jail for requests that matched NO
// configured host — the catch-all traffic a per-host jail structurally cannot
// see, because fail2ban counts a failure only after attributing it to a proxy
// host. That is why adding 444 to a host's fail codes never fires (#271): 444
// is emitted only by the catch-all default server, which by definition matched
// no host.
//
// Bans it creates carry proxy_host_id NULL and therefore apply to EVERY host,
// so the blast radius of a false positive is the whole instance. It ships
// disabled, with action "log", and the API refuses to enable it while trusted
// proxies are unconfigured — behind a CDN the address seen here is the edge,
// and banning one edge address takes every site down for everyone behind it.
type GlobalFail2banConfig struct {
	ID         string    `json:"id"`
	Enabled    bool      `json:"enabled"`
	MaxRetries int       `json:"max_retries"`
	FindTime   int       `json:"find_time"`   // seconds
	BanTime    int       `json:"ban_time"`    // seconds, 0 = permanent
	FailCodes  string    `json:"fail_codes"`  // comma separated
	Action     string    `json:"action"`      // block, log, notify
	CreatedAt  time.Time `json:"created_at"`
	UpdatedAt  time.Time `json:"updated_at"`
	// IgnorePrivateIPs keeps every jail, the per-host ones too, from banning
	// private and link-local addresses (#384).
	IgnorePrivateIPs bool `json:"ignore_private_ips"`
	// CountBinaryRequests also counts requests nginx could not read as HTTP
	// and so logged with no host, such as a TLS handshake sent to port 80
	// (#411). Off by default: without a host the request cannot be tied to a
	// site, and a ban here applies to every host.
	CountBinaryRequests bool `json:"count_binary_requests"`
	// NoProxyConfirmed records the operator's word that nothing sits in front
	// of NPG. With it the jail runs with no trusted proxy set (#415); without
	// it, an empty Trusted Proxies list leaves the jail inert.
	NoProxyConfirmed bool `json:"no_proxy_confirmed"`
	// TrustedProxiesConfigured is not stored. It tells the screen whether
	// switching the jail on needs ConfirmNoProxy (#400).
	TrustedProxiesConfigured bool `json:"trusted_proxies_configured"`
}

// UpdateGlobalFail2banRequest is a partial update of the singleton.
type UpdateGlobalFail2banRequest struct {
	Enabled    *bool   `json:"enabled,omitempty"`
	MaxRetries *int    `json:"max_retries,omitempty"`
	FindTime   *int    `json:"find_time,omitempty"`
	BanTime    *int    `json:"ban_time,omitempty"`
	FailCodes  *string `json:"fail_codes,omitempty"`
	Action     *string `json:"action,omitempty"`

	IgnorePrivateIPs *bool `json:"ignore_private_ips,omitempty"`

	CountBinaryRequests *bool `json:"count_binary_requests,omitempty"`

	// ConfirmNoProxy is the operator's word that no CDN or reverse proxy sits
	// in front of NPG, which lets the jail be switched on with no trusted
	// proxy set (#400). The service turns it into NoProxyConfirmed.
	ConfirmNoProxy *bool `json:"confirm_no_proxy,omitempty"`

	// NoProxyConfirmed is set by the service, never by the client.
	NoProxyConfirmed *bool `json:"-"`
}

// ValidateGlobalFail2banRequest applies the same rules as the per-host jail,
// plus bounds that only matter when one mistake bans every host at once.
func ValidateGlobalFail2banRequest(req *UpdateGlobalFail2banRequest) error {
	if req.FailCodes != nil {
		if err := ValidateFail2banRequest(&CreateFail2banRequest{FailCodes: *req.FailCodes}); err != nil {
			return err
		}
	}
	if req.Action != nil {
		if err := ValidateFail2banRequest(&CreateFail2banRequest{Action: *req.Action}); err != nil {
			return err
		}
	}
	if req.MaxRetries != nil && *req.MaxRetries < 1 {
		return fmt.Errorf("%w: max_retries must be at least 1", ErrInvalidInput)
	}
	if req.FindTime != nil && *req.FindTime < 1 {
		return fmt.Errorf("%w: find_time must be a positive number of seconds", ErrInvalidInput)
	}
	if req.BanTime != nil && *req.BanTime < 0 {
		return fmt.Errorf("%w: ban_time must be 0 (permanent) or a positive number of seconds", ErrInvalidInput)
	}
	return nil
}

// BannedIP represents an auto-blocked IP address
type BannedIP struct {
	ID           string     `json:"id"`
	ProxyHostID  *string    `json:"proxy_host_id,omitempty"`
	IPAddress    string     `json:"ip_address"`
	Reason       string     `json:"reason,omitempty"`
	FailCount    int        `json:"fail_count"`
	BannedAt     time.Time  `json:"banned_at"`
	ExpiresAt    *time.Time `json:"expires_at,omitempty"`
	IsPermanent  bool       `json:"is_permanent"`
	IsAutoBanned bool       `json:"is_auto_banned"`
	CreatedAt    time.Time  `json:"created_at"`
	// CountryCode and Country say where the address is, from GeoIP. Read
	// only: the list fills them in when a GeoIP database is installed (#369).
	CountryCode string `json:"country_code,omitempty"`
	Country     string `json:"country,omitempty"`
}

// BannedIPTypes are the values GET /banned-ips accepts in ?type= (#394):
// "auto" and "manual" by how the ban was made, the others by the kind of ban
// its reason names. Empty or "all" lists every ban.
var BannedIPTypes = []string{"auto", "manual", "waf", "fail2ban", "rate_limit", "bot"}

// BannedIPSearchMaxLen is the longest ?search= GET /banned-ips accepts: the
// ip_address column is varchar(45), so a longer text can never be part of one.
const BannedIPSearchMaxLen = 45

// ValidateBannedIPSearch checks GET /banned-ips ?search=, which matches any
// part of the banned address as text ("192.0.2." or a whole address). Only
// characters an IPv4/IPv6 address or CIDR can hold are accepted; anything
// else could never match and answers 400 instead of an empty page.
func ValidateBannedIPSearch(s string) error {
	if len(s) > BannedIPSearchMaxLen {
		return fmt.Errorf("%w: search must be at most %d characters", ErrInvalidInput, BannedIPSearchMaxLen)
	}
	for _, r := range s {
		switch {
		case r >= '0' && r <= '9', r >= 'a' && r <= 'f', r >= 'A' && r <= 'F', r == '.', r == ':', r == '/':
		default:
			return fmt.Errorf("%w: search matches IP addresses and may only hold digits, a-f, '.', ':' and '/'", ErrInvalidInput)
		}
	}
	return nil
}

// IsValidBannedIPType reports whether t is "", "all" or one of BannedIPTypes.
func IsValidBannedIPType(t string) bool {
	if t == "" || t == "all" {
		return true
	}
	for _, v := range BannedIPTypes {
		if t == v {
			return true
		}
	}
	return false
}

// BannedIPListResponse is the response for listing banned IPs
type BannedIPListResponse struct {
	Data       []BannedIP `json:"data"`
	Total      int        `json:"total"`
	Page       int        `json:"page"`
	PerPage    int        `json:"per_page"`
	TotalPages int        `json:"total_pages"`

	// Counted over every ban the list matches, like Total, not over Data. The
	// screen used to count the page it was showing, so with more bans than one
	// page holds the permanent card read the page size (#319).
	PermanentCount int            `json:"permanent_count"`
	AutoCount      int            `json:"auto_count"`
	HostCounts     map[string]int `json:"host_counts"` // by proxy_host_id; global bans are not in it
}

// IPBanHistory event types
const (
	BanEventTypeBan   = "ban"
	BanEventTypeUnban = "unban"
)

// IPBanHistory sources
const (
	BanSourceFail2ban    = "fail2ban"
	// BanSourceFail2banGlobal marks a ban from the global jail (#275). Distinct
	// from BanSourceFail2ban so the history makes it obvious the ban applies to
	// every host, not the one the operator was looking at.
	BanSourceFail2banGlobal = "fail2ban_global"
	BanSourceWAFAutoBan  = "waf_auto_ban"
	BanSourceManual      = "manual"
	BanSourceAPI         = "api"
	BanSourceExpired     = "expired"
)

// IPBanHistory represents a single ban/unban event in the history
type IPBanHistory struct {
	ID           string                 `json:"id"`
	EventType    string                 `json:"event_type"` // ban, unban
	IPAddress    string                 `json:"ip_address"`
	ProxyHostID  *string                `json:"proxy_host_id,omitempty"`
	DomainName   string                 `json:"domain_name,omitempty"`
	Reason       string                 `json:"reason,omitempty"`
	Source       string                 `json:"source"` // fail2ban, waf_auto_ban, manual, api, expired
	BanDuration  *int                   `json:"ban_duration,omitempty"` // seconds, 0 = permanent
	ExpiresAt    *time.Time             `json:"expires_at,omitempty"`
	IsPermanent  bool                   `json:"is_permanent"`
	IsAuto       bool                   `json:"is_auto"`
	FailCount    *int                   `json:"fail_count,omitempty"`
	UserID       *string                `json:"user_id,omitempty"`
	UserEmail    string                 `json:"user_email,omitempty"`
	Metadata     map[string]interface{} `json:"metadata,omitempty"`
	CreatedAt    time.Time              `json:"created_at"`
}

// IPBanHistoryListResponse is the response for listing ban history
type IPBanHistoryListResponse struct {
	Data       []IPBanHistory `json:"data"`
	Total      int            `json:"total"`
	Page       int            `json:"page"`
	PerPage    int            `json:"per_page"`
	TotalPages int            `json:"total_pages"`
}

// IPBanHistoryFilter represents filter options for querying ban history
type IPBanHistoryFilter struct {
	IPAddress   string     `json:"ip_address,omitempty"`
	EventType   string     `json:"event_type,omitempty"` // ban, unban
	Source      string     `json:"source,omitempty"`
	ProxyHostID string     `json:"proxy_host_id,omitempty"`
	StartDate   *time.Time `json:"start_date,omitempty"`
	EndDate     *time.Time `json:"end_date,omitempty"`
	Page        int        `json:"page"`
	PerPage     int        `json:"per_page"`
}

// IPBanHistoryStats represents statistics for ban history
type IPBanHistoryStats struct {
	TotalBans       int            `json:"total_bans"`
	TotalUnbans     int            `json:"total_unbans"`
	ActiveBans      int            `json:"active_bans"`
	BansBySource    map[string]int `json:"bans_by_source"`
	TopBannedIPs    []IPBanCount   `json:"top_banned_ips"`
}

// IPBanCount represents ban count for a specific IP
type IPBanCount struct {
	IPAddress string `json:"ip_address"`
	BanCount  int    `json:"ban_count"`
}

// BannedIPStatsWindowDays are the windows a caller may ask for. Traffic for one
// IP cannot use the client_ip index inside compressed chunks, so the scan cost
// grows with the window — the list is closed to keep an open-ended request from
// walking the whole hypertable. (#242)
var BannedIPStatsWindowDays = []int{1, 7, 30}

// DefaultBannedIPStatsWindowDays is what the modal opens with.
const DefaultBannedIPStatsWindowDays = 7

// BannedIPStats answers "who is this address, and what has it been doing here?"
// for one banned IP: where it geolocates, how much it asked for inside the
// window, how much of that was refused, and how often it has been banned.
type BannedIPStats struct {
	IPAddress   string `json:"ip_address"`
	WindowDays  int    `json:"window_days"`
	Country     string `json:"country,omitempty"`
	CountryCode string `json:"country_code,omitempty"`

	// Traffic inside the window. Zero everywhere is a real answer: the ban is
	// doing its job, or the logs have aged out.
	TotalRequests   int        `json:"total_requests"`
	BlockedRequests int        `json:"blocked_requests"`
	FirstSeen       *time.Time `json:"first_seen,omitempty"`
	LastSeen        *time.Time `json:"last_seen,omitempty"`

	TopHosts []BannedIPTarget `json:"top_hosts"`
	TopURIs  []BannedIPTarget `json:"top_uris"`

	// Ban history spans all time, not the window — "banned 4 times before" is
	// the point, and ip_ban_history is small enough to read in full.
	BanCount   int        `json:"ban_count"`
	FirstBanAt *time.Time `json:"first_ban_at,omitempty"`
	LastBanAt  *time.Time `json:"last_ban_at,omitempty"`
}

// BannedIPTarget is one host or URI this address went after, with how often.
type BannedIPTarget struct {
	Name  string `json:"name"`
	Count int    `json:"count"`
}
