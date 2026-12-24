package model

import (
	"encoding/json"
	"fmt"
	"net"
	"regexp"
	"strings"
	"time"

	"github.com/lib/pq"
)

const (
	ProxyTypeHTTP   = "http"
	ProxyTypeStream = "stream"

	StreamProtocolTCP = "tcp"
	StreamProtocolUDP = "udp"
)

func NormalizeProxyType(proxyType string) string {
	if strings.EqualFold(proxyType, ProxyTypeStream) {
		return ProxyTypeStream
	}
	return ProxyTypeHTTP
}

func NormalizeStreamProtocol(protocol string) string {
	if strings.EqualFold(protocol, StreamProtocolUDP) {
		return StreamProtocolUDP
	}
	return StreamProtocolTCP
}

func NormalizeStreamListenHost(host string) string {
	host = strings.TrimSpace(host)
	if host == "" || host == "*" || host == "0.0.0.0" || host == "::" {
		return ""
	}
	ipText := strings.TrimPrefix(strings.TrimSuffix(host, "]"), "[")
	if ip := net.ParseIP(ipText); ip != nil {
		return ip.String()
	}
	return host
}

func ValidateStreamListenHost(host string) bool {
	host = strings.TrimSpace(host)
	if host == "" || host == "*" || host == "0.0.0.0" || host == "::" {
		return true
	}
	ipText := strings.TrimPrefix(strings.TrimSuffix(host, "]"), "[")
	return net.ParseIP(ipText) != nil
}

// MaxDomainLength is the RFC 1035 max domain length.
const MaxDomainLength = 253

// domainRegex validates domain name format (RFC 1035). Mirrors the handler-layer
// validator so the service Update path can enforce the same rules without a
// reverse handler->service import. Kept in sync with handler.domainRegex.
var domainRegex = regexp.MustCompile(`^(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)*[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?$`)

// streamNameRegex accepts DNS-like SNI names plus simple service labels used for
// raw TCP/UDP listeners. Kept in sync with handler.streamNameRegex.
var streamNameRegex = regexp.MustCompile(`^[a-zA-Z0-9*_.-]+$`)

// ValidateDomainName validates a domain name format (allows a leading wildcard).
func ValidateDomainName(domain string) bool {
	if len(domain) == 0 || len(domain) > MaxDomainLength {
		return false
	}
	// Allow wildcards
	if strings.HasPrefix(domain, "*.") {
		domain = domain[2:]
	}
	return domainRegex.MatchString(domain)
}

// ValidateStreamName validates a stream listener name (SNI label or service label).
func ValidateStreamName(name string) bool {
	name = strings.TrimSpace(name)
	if len(name) == 0 || len(name) > MaxDomainLength {
		return false
	}
	return streamNameRegex.MatchString(name)
}

// ValidateHostnameOrIP validates that a string is either a valid hostname or IP
// address. Used to reject forward_host values that could break out of the
// generated proxy_pass directive (e.g. embedded spaces, semicolons, newlines).
func ValidateHostnameOrIP(host string) bool {
	if len(host) == 0 || len(host) > MaxDomainLength {
		return false
	}
	if net.ParseIP(host) != nil {
		return true
	}
	return ValidateDomainName(host)
}

// NormalizeForwardHost turns a bracketed IPv6 literal into the bare address,
// so "[2001:db8::1]" is stored as "2001:db8::1". The brackets are URL syntax,
// not part of the address: they are only needed where a port follows, and the
// config generator adds them there. Only an IPv6 literal is unwrapped —
// anything else, "[192.0.2.1]" and "[backend]" included, comes back unchanged
// so the format validators still reject it. Call it before
// ValidateHostnameOrIP, and before joining a stored forward host with a port:
// older versions and backups can still hold the bracketed form. (#314)
func NormalizeForwardHost(host string) string {
	if len(host) < 2 || host[0] != '[' || host[len(host)-1] != ']' {
		return host
	}
	inner := host[1 : len(host)-1]
	if strings.Contains(inner, ":") && net.ParseIP(inner) != nil {
		return inner
	}
	return host
}

// ValidatePort checks whether a TCP/UDP port is in the usable numeric range.
func ValidatePort(port int) bool {
	return port >= 1 && port <= 65535
}

// Dangerous nginx directives that should not be allowed in advanced config
// ANYWHERE — code execution, config escape, security disable, traffic/log
// redirection at any nesting depth. These are blocked regardless of context.
var dangerousDirectives = []string{
	"load_module", // Could load malicious modules
	"include",     // Could include arbitrary files
	"lua_",        // Lua scripting (various lua_* directives)
	"perl_",       // Perl scripting
	"js_",         // JavaScript scripting
	"njs_",        // njs scripting
	// Lua code execution directives (both inline and block variants)
	"set_by_lua",
	"set_by_lua_block",
	"set_by_lua_file",
	"content_by_lua",
	"content_by_lua_block",
	"content_by_lua_file",
	"access_by_lua",
	"access_by_lua_block",
	"access_by_lua_file",
	"rewrite_by_lua",
	"rewrite_by_lua_block",
	"rewrite_by_lua_file",
	"header_filter_by_lua",
	"header_filter_by_lua_block",
	"header_filter_by_lua_file",
	"body_filter_by_lua",
	"body_filter_by_lua_block",
	"body_filter_by_lua_file",
	"log_by_lua",
	"log_by_lua_block",
	"log_by_lua_file",
	"balancer_by_lua",
	"balancer_by_lua_block",
	"balancer_by_lua_file",
	"ssl_certificate_by_lua",
	"ssl_certificate_by_lua_block",
	"ssl_certificate_by_lua_file",
	"ssl_session_fetch_by_lua",
	"ssl_session_fetch_by_lua_block",
	"ssl_session_fetch_by_lua_file",
	"ssl_session_store_by_lua",
	"ssl_session_store_by_lua_block",
	"ssl_session_store_by_lua_file",
	"init_by_lua",
	"init_by_lua_block",
	"init_by_lua_file",
	"init_worker_by_lua",
	"init_worker_by_lua_block",
	"init_worker_by_lua_file",
	"exit_worker_by_lua",
	"exit_worker_by_lua_block",
	"exit_worker_by_lua_file",
	// Global directives
	"worker_processes",
	"worker_connections",
	"daemon",
	"master_process",
	"pid",
	"user",
	"env",                 // Environment variables
	"error_log",           // Could redirect logs
	"access_log",          // Could redirect logs (in root context)
	"ssl_certificate",     // Certificate paths (should use UI)
	"ssl_certificate_key", // Certificate paths (should use UI)
	"modsecurity",         // Could disable WAF protection
	"modsecurity_rules",   // Could modify WAF rules
	"SecRuleEngine",       // Could disable WAF (ModSecurity directive)
	"SecRule",             // Could add/modify WAF rules
	// Access-control / request-flow override directives — dangerous at any
	// context because they weaken the managed perimeter.
	"satisfy",      // Could weaken combined allow/deny + auth requirements
	"auth_request", // Could route auth subrequests to an attacker endpoint
	"sub_filter",   // Could inject content into responses
	"error_page",   // Could override managed security / challenge pages
	// Filesystem exposure directives — blocked at ANY depth. Unlike proxy_pass
	// (which only proxies to a network target the caller already controls via
	// forward_host), alias/root/autoindex expose the NGINX CONTAINER's local
	// filesystem to the internet (e.g. `location /x { alias /etc/; autoindex on; }`
	// → /etc/passwd disclosure), a privilege a proxy:write caller otherwise
	// has no way to obtain. Static-file serving from a custom location is not a
	// supported feature; keep these unconditionally blocked.
	"alias",
	"root",
	"autoindex",
	"internal",
}

// locationOnlyDirectives are legitimate ONLY inside a nested block
// (location / if / limit_except), which is the documented custom-location use
// case (#129 — e.g. a custom `location / { proxy_pass ... }`). They are
// rejected at server level (brace depth 0) where they would override the
// managed proxy_pass or escape the generated block. Allowing them inside a
// location grants no privilege a proxy:write caller doesn't already have via
// forward_host (proxy_pass is grammar-restricted to these contexts anyway),
// while still blocking naive top-level injection. NOTE: only the upstream
// *_pass family is here — filesystem directives (alias/root/...) stay in
// dangerousDirectives because they expose local files, not just network
// targets the caller already controls.
var locationOnlyDirectives = []string{
	"proxy_pass",
	"fastcgi_pass",
	"grpc_pass",
	"uwsgi_pass",
}

// Security-overriding directive phrases. These are multi-token / contextual
// patterns that the word-boundary denylist above cannot express precisely.
// Previously this slice was never wired (commented "warn but not block"); it is
// now actively blocked by ValidateAdvancedConfig below. The generic forms
// (error_page, satisfy) are also covered by dangerousDirectives, so this slice
// is defense-in-depth for the specific override phrasings.
var securityOverrideDirectives = []string{
	"error_page 403", // Could override security block pages
	"error_page 418", // Could override cloud challenge
	"satisfy",        // Could override access control
}

// validateAdvancedConfig checks if the advanced config contains dangerous directives.
//
// NOTE: This is a denylist (block known-bad) which is inherently bypassable —
// e.g. via include indirection, unusual whitespace, or directives we have not
// enumerated. The real fix is allowlist-based parsing of the nginx config (only
// permit a vetted set of directives in a vetted set of contexts). That is a
// larger follow-up; the checks below are bounded hardening, not a complete
// guarantee.
func ValidateAdvancedConfig(config string) error {
	if config == "" {
		return nil
	}

	// Normalize: lowercase for comparison
	configLower := strings.ToLower(config)

	// Check for dangerous directives
	for _, directive := range dangerousDirectives {
		// Match directive at word boundary (not as part of another word)
		pattern := regexp.MustCompile(`(?i)\b` + regexp.QuoteMeta(directive) + `\b`)
		if pattern.MatchString(configLower) {
			return fmt.Errorf("advanced config contains forbidden directive: %s", directive)
		}
	}

	// Check security-overriding directive phrases (substring match, since these
	// are multi-token patterns the word-boundary loop above cannot express).
	for _, phrase := range securityOverrideDirectives {
		if strings.Contains(configLower, strings.ToLower(phrase)) {
			return fmt.Errorf("advanced config contains forbidden security-override directive: %s", phrase)
		}
	}

	// Structural validation: brace balance + context for location-only
	// directives. This both restores #129 (proxy_pass inside a location) AND
	// closes a server-block breakout — an unbalanced '}' could otherwise close
	// the managed server{} early and let the config open a fresh top-level
	// server{} with none of the managed WAF/access/ratelimit includes.
	if err := validateAdvancedConfigStructure(config); err != nil {
		return err
	}

	// Check for potential shell command injection in proxy_pass
	if strings.Contains(configLower, "proxy_pass") {
		// Check for backticks or $() which could be shell command substitution
		if strings.Contains(config, "`") || strings.Contains(config, "$(") {
			return fmt.Errorf("advanced config contains potential command injection")
		}
	}

	// Check for semicolon at end of each line to detect potential injection
	// Allow empty lines and comments
	lines := strings.Split(config, "\n")
	for _, line := range lines {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}
		// Check for block start/end
		if strings.HasSuffix(trimmed, "{") || trimmed == "}" {
			continue
		}
		// Valid nginx directives should end with ; or { or }
		if !strings.HasSuffix(trimmed, ";") && !strings.HasSuffix(trimmed, "{") && !strings.HasSuffix(trimmed, "}") {
			// Allow if it's part of multi-line value (ends with quotes continuation)
			if !strings.HasSuffix(trimmed, "'") && !strings.HasSuffix(trimmed, "\"") {
				// This might be fine for multi-line configs, so just log a warning
				// return fmt.Errorf("advanced config line may be malformed: %s", trimmed)
			}
		}
	}

	// Check for null bytes
	if strings.Contains(config, "\x00") {
		return fmt.Errorf("advanced config contains null bytes")
	}

	return nil
}

// validateAdvancedConfigStructure walks the config tracking nginx brace depth
// (ignoring braces inside # comments and quoted strings) and enforces three
// invariants that together restore #129 while keeping the managed server block
// intact:
//
//  1. Depth never goes negative. A '}' that would drop below the starting
//     context would close the generated server{} early, after which the config
//     could open its own top-level server{} with NONE of the managed WAF /
//     access-list / rate-limit / GeoIP includes (SSRF, local-file serving,
//     server_name hijack). This is the breakout the brace check exists to stop.
//  2. Final depth is 0 (balanced). An unbalanced blob is rejected outright.
//  3. locationOnlyDirectives (proxy_pass etc.) only appear as the leading token
//     of a line while depth >= 1, i.e. inside a location/if/limit_except block;
//     at server level (depth 0) they are rejected (override of the managed
//     proxy_pass, or simply invalid nginx).
//
// nginx -t on the generated config remains the backstop for anything this
// heuristic does not model (e.g. a non-leading server-level directive), but the
// balance + non-negative checks make the perimeter breakout unreachable
// regardless of how the blob is wrapped.
func validateAdvancedConfigStructure(config string) error {
	depth := 0
	inSingle, inDouble := false, false

	for _, line := range strings.Split(config, "\n") {
		// Leading-token context check (only meaningful outside a quoted string
		// carried over from a previous line, which would be malformed anyway).
		if !inSingle && !inDouble && depth == 0 {
			trimmed := strings.TrimSpace(line)
			if trimmed != "" && !strings.HasPrefix(trimmed, "#") {
				token := strings.ToLower(trimmed)
				if i := strings.IndexAny(token, " \t{};"); i >= 0 {
					token = token[:i]
				}
				for _, d := range locationOnlyDirectives {
					if token == d {
						return fmt.Errorf("advanced config directive %q must be inside a location block, not at the server level", d)
					}
				}
			}
		}

		// Brace walk, respecting quotes and # comments.
		for i := 0; i < len(line); i++ {
			c := line[i]
			switch {
			case inSingle:
				if c == '\'' {
					inSingle = false
				}
			case inDouble:
				if c == '"' {
					inDouble = false
				}
			case c == '#':
				i = len(line) // rest of line is a comment
			case c == '\'':
				inSingle = true
			case c == '"':
				inDouble = true
			case c == '{':
				depth++
			case c == '}':
				depth--
				if depth < 0 {
					return fmt.Errorf("advanced config has an unbalanced '}' that would break out of the managed server block")
				}
			}
		}
	}

	if inSingle || inDouble {
		return fmt.Errorf("advanced config has an unterminated quoted string")
	}
	if depth != 0 {
		return fmt.Errorf("advanced config has unbalanced braces")
	}
	return nil
}

type ProxyHost struct {
	ID        string `json:"id"`
	ProxyType string `json:"proxy_type"`

	// Domain configuration
	DomainNames pq.StringArray `json:"domain_names"`
	Tags        pq.StringArray `json:"tags"`

	// Forward configuration
	ForwardScheme           string  `json:"forward_scheme"`
	ForwardHost             string  `json:"forward_host"`
	ForwardContainerName    *string `json:"forward_container_name,omitempty"`
	ForwardContainerNetwork *string `json:"forward_container_network,omitempty"`
	ForwardPort             int     `json:"forward_port"`

	// Stream proxy configuration (TCP/UDP, generated under nginx stream{})
	StreamListenHost          string `json:"stream_listen_host,omitempty"`
	StreamListenPort          int    `json:"stream_listen_port,omitempty"`
	StreamProtocol            string `json:"stream_protocol,omitempty"`
	StreamSSLPreread          bool   `json:"stream_ssl_preread"`
	StreamAcceptProxyProtocol bool   `json:"stream_accept_proxy_protocol"`
	StreamSendProxyProtocol   bool   `json:"stream_send_proxy_protocol"`
	StreamProxyConnectTimeout int    `json:"stream_proxy_connect_timeout,omitempty"` // seconds, 0 = nginx default
	StreamProxyTimeout        int    `json:"stream_proxy_timeout,omitempty"`         // seconds, 0 = nginx default

	// SSL configuration
	SSLEnabled    bool    `json:"ssl_enabled"`
	SSLForceHTTPS bool    `json:"ssl_force_https"`
	SSLHTTP2      bool    `json:"ssl_http2"`
	SSLHTTP3      bool    `json:"ssl_http3"`
	CertificateID *string `json:"certificate_id,omitempty"`

	// Access configuration
	AllowWebsocketUpgrade bool `json:"allow_websocket_upgrade"`

	// Cache configuration
	CacheEnabled    bool   `json:"cache_enabled"`
	CacheStaticOnly bool   `json:"cache_static_only"` // Only cache static assets (js, css, images, fonts)
	CacheTTL        string `json:"cache_ttl"`         // Cache duration (e.g., "1h", "7d", "30m")

	// Security
	BlockExploits           bool   `json:"block_exploits"`
	BlockExploitsExceptions string `json:"block_exploits_exceptions,omitempty"` // Newline-separated URI patterns to bypass RFI blocking

	// Custom configuration
	CustomLocations json.RawMessage `json:"custom_locations,omitempty"`
	AdvancedConfig  string          `json:"advanced_config,omitempty"`

	// Host-level proxy settings (override global settings if set)
	ProxyConnectTimeout   int    `json:"proxy_connect_timeout,omitempty"`    // seconds, 0 = use global
	ProxySendTimeout      int    `json:"proxy_send_timeout,omitempty"`       // seconds, 0 = use global
	ProxyReadTimeout      int    `json:"proxy_read_timeout,omitempty"`       // seconds, 0 = use global
	ProxyBuffering        string `json:"proxy_buffering,omitempty"`          // "on", "off", "" = use global
	ProxyRequestBuffering string `json:"proxy_request_buffering,omitempty"`  // "on", "off", "" = use global
	ClientMaxBodySize     string `json:"client_max_body_size,omitempty"`     // e.g. "100m", "" = use global
	ProxyMaxTempFileSize  string `json:"proxy_max_temp_file_size,omitempty"` // e.g. "0", "1024m", "" = use global

	// WAF configuration
	WAFEnabled          bool   `json:"waf_enabled"`
	WAFMode             string `json:"waf_mode"`
	WAFParanoiaLevel    int    `json:"waf_paranoia_level"`
	WAFAnomalyThreshold int    `json:"waf_anomaly_threshold"`
	// WAFUseGlobal makes this host inherit the global WAF default (enabled +
	// mode/paranoia/threshold) instead of its own WAF columns (#198 slice 6).
	WAFUseGlobal bool `json:"waf_use_global"`
	// WAFEffective is the WAF as it runs on this host (ResolveWAF): the global
	// default for an inheriting host, its own columns otherwise. Read only;
	// the host list fills it in for its WAF badge, which read the own columns
	// and so showed an inheriting host's stale ones (#369).
	WAFEffective *HostWAFState `json:"waf_effective,omitempty"`
	// MaintenanceEnabled is whether the host serves its maintenance page
	// (#419). Not a column: the list fills it in.
	MaintenanceEnabled bool `json:"maintenance_enabled,omitempty"`
	// HTTPS says how the HTTPS of a web host stands; nil while it is off.
	HTTPS *HostHTTPS `json:"https,omitempty"`

	// Access list
	AccessListID *string `json:"access_list_id,omitempty"`

	// ForwardAuth (external auth_request provider)
	AuthProviderID  *string        `json:"auth_provider_id,omitempty"`
	AuthBypassPaths pq.StringArray `json:"auth_bypass_paths,omitempty"`

	// Status
	Enabled      bool   `json:"enabled"`
	IsFavorite   bool   `json:"is_favorite"`
	ConfigStatus string `json:"config_status"`
	ConfigError  string `json:"config_error,omitempty"`

	// DDNS integration (#157): opt-in auto-registration of this host's domains
	// as managed DDNS records via the given provider (cloudflare/duckdns).
	DDNSEnabled    bool    `json:"ddns_enabled"`
	DDNSProviderID *string `json:"ddns_provider_id,omitempty"`
	DDNSProxied    bool    `json:"ddns_proxied"` // default Cloudflare proxied for this host's managed DDNS records (#160)

	// Metadata
	Meta      json.RawMessage `json:"meta,omitempty"`
	CreatedAt time.Time       `json:"created_at"`
	UpdatedAt time.Time       `json:"updated_at"`
}

func (h *ProxyHost) IsStream() bool {
	if h == nil {
		return false
	}
	return NormalizeProxyType(h.ProxyType) == ProxyTypeStream
}

type CreateProxyHostRequest struct {
	ProxyType                 string   `json:"proxy_type,omitempty"`
	DomainNames               []string `json:"domain_names" validate:"required,min=1"`
	Tags                      []string `json:"tags"`
	ForwardScheme             string   `json:"forward_scheme"`
	ForwardHost               string   `json:"forward_host" validate:"required"`
	ForwardContainerName      *string  `json:"forward_container_name,omitempty"`
	ForwardContainerNetwork   *string  `json:"forward_container_network,omitempty"`
	ForwardPort               int      `json:"forward_port" validate:"required,min=1,max=65535"`
	StreamListenHost          string   `json:"stream_listen_host,omitempty"`
	StreamListenPort          int      `json:"stream_listen_port,omitempty"`
	StreamProtocol            string   `json:"stream_protocol,omitempty"`
	StreamSSLPreread          bool     `json:"stream_ssl_preread"`
	StreamAcceptProxyProtocol bool     `json:"stream_accept_proxy_protocol"`
	StreamSendProxyProtocol   bool     `json:"stream_send_proxy_protocol"`
	StreamProxyConnectTimeout int      `json:"stream_proxy_connect_timeout,omitempty"`
	StreamProxyTimeout        int      `json:"stream_proxy_timeout,omitempty"`
	SSLEnabled                bool     `json:"ssl_enabled"`
	SSLForceHTTPS             bool     `json:"ssl_force_https"`
	SSLHTTP2                  bool     `json:"ssl_http2"`
	SSLHTTP3                  bool     `json:"ssl_http3"`
	CertificateID             *string  `json:"certificate_id,omitempty"`
	AllowWebsocketUpgrade     bool     `json:"allow_websocket_upgrade"`
	CacheEnabled              bool     `json:"cache_enabled"`
	CacheStaticOnly           bool     `json:"cache_static_only"`
	CacheTTL                  string   `json:"cache_ttl"`
	BlockExploits             bool     `json:"block_exploits"`
	BlockExploitsExceptions   string   `json:"block_exploits_exceptions,omitempty"`
	WAFEnabled                bool     `json:"waf_enabled"`
	WAFMode                   string   `json:"waf_mode"`
	WAFParanoiaLevel          int      `json:"waf_paranoia_level"`
	WAFAnomalyThreshold       int      `json:"waf_anomaly_threshold"`
	WAFUseGlobal              bool     `json:"waf_use_global"`
	AccessListID              *string  `json:"access_list_id,omitempty"`
	AuthProviderID            *string  `json:"auth_provider_id,omitempty"`
	AuthBypassPaths           []string `json:"auth_bypass_paths,omitempty"`
	AdvancedConfig            string   `json:"advanced_config,omitempty"`
	ProxyConnectTimeout       int      `json:"proxy_connect_timeout,omitempty"`
	ProxySendTimeout          int      `json:"proxy_send_timeout,omitempty"`
	ProxyReadTimeout          int      `json:"proxy_read_timeout,omitempty"`
	ProxyBuffering            string   `json:"proxy_buffering,omitempty"`
	ProxyRequestBuffering     string   `json:"proxy_request_buffering,omitempty"`
	ClientMaxBodySize         string   `json:"client_max_body_size,omitempty"`
	ProxyMaxTempFileSize      string   `json:"proxy_max_temp_file_size,omitempty"`
	Enabled                   bool     `json:"enabled"`
	DDNSEnabled               bool     `json:"ddns_enabled"`
	DDNSProviderID            *string  `json:"ddns_provider_id,omitempty"`
	DDNSProxied               bool     `json:"ddns_proxied"`
	// AutoHTTPS gets the host HTTPS by itself: with a certificate that covers
	// its names, or with a new one, obtained after the host is saved. Not
	// together with ssl_enabled or certificate_id.
	AutoHTTPS bool `json:"auto_https,omitempty"`
}

type UpdateProxyHostRequest struct {
	ProxyType                 string   `json:"proxy_type,omitempty"`
	DomainNames               []string `json:"domain_names,omitempty"`
	Tags                      []string `json:"tags,omitempty"` // nil = unchanged; an explicit [] clears every tag (omitempty affects marshalling only, so "tags": [] still decodes to a non-nil empty slice)
	ForwardScheme             string   `json:"forward_scheme,omitempty"`
	ForwardHost               string   `json:"forward_host,omitempty"`
	ForwardContainerName      *string  `json:"forward_container_name,omitempty"`
	ForwardContainerNetwork   *string  `json:"forward_container_network,omitempty"`
	ForwardPort               int      `json:"forward_port,omitempty"`
	StreamListenHost          *string  `json:"stream_listen_host,omitempty"`
	StreamListenPort          *int     `json:"stream_listen_port,omitempty"`
	StreamProtocol            *string  `json:"stream_protocol,omitempty"`
	StreamSSLPreread          *bool    `json:"stream_ssl_preread,omitempty"`
	StreamAcceptProxyProtocol *bool    `json:"stream_accept_proxy_protocol,omitempty"`
	StreamSendProxyProtocol   *bool    `json:"stream_send_proxy_protocol,omitempty"`
	StreamProxyConnectTimeout *int     `json:"stream_proxy_connect_timeout,omitempty"`
	StreamProxyTimeout        *int     `json:"stream_proxy_timeout,omitempty"`
	SSLEnabled                *bool    `json:"ssl_enabled,omitempty"`
	SSLForceHTTPS             *bool    `json:"ssl_force_https,omitempty"`
	SSLHTTP2                  *bool    `json:"ssl_http2,omitempty"`
	SSLHTTP3                  *bool    `json:"ssl_http3,omitempty"`
	CertificateID             *string  `json:"certificate_id,omitempty"`
	AllowWebsocketUpgrade     *bool    `json:"allow_websocket_upgrade,omitempty"`
	CacheEnabled              *bool    `json:"cache_enabled,omitempty"`
	CacheStaticOnly           *bool    `json:"cache_static_only,omitempty"`
	CacheTTL                  *string  `json:"cache_ttl,omitempty"`
	BlockExploits             *bool    `json:"block_exploits,omitempty"`
	BlockExploitsExceptions   *string  `json:"block_exploits_exceptions,omitempty"`
	WAFEnabled                *bool    `json:"waf_enabled,omitempty"`
	WAFMode                   *string  `json:"waf_mode,omitempty"`
	WAFParanoiaLevel          *int     `json:"waf_paranoia_level,omitempty"`
	WAFAnomalyThreshold       *int     `json:"waf_anomaly_threshold,omitempty"`
	WAFUseGlobal              *bool    `json:"waf_use_global,omitempty"`
	AccessListID              *string  `json:"access_list_id,omitempty"`
	AuthProviderID            *string  `json:"auth_provider_id,omitempty"`
	AuthBypassPaths           []string `json:"auth_bypass_paths,omitempty"`
	AdvancedConfig            *string  `json:"advanced_config,omitempty"`
	ProxyConnectTimeout       *int     `json:"proxy_connect_timeout,omitempty"`
	ProxySendTimeout          *int     `json:"proxy_send_timeout,omitempty"`
	ProxyReadTimeout          *int     `json:"proxy_read_timeout,omitempty"`
	ProxyBuffering            *string  `json:"proxy_buffering,omitempty"`
	ProxyRequestBuffering     *string  `json:"proxy_request_buffering,omitempty"`
	ClientMaxBodySize         *string  `json:"client_max_body_size,omitempty"`
	ProxyMaxTempFileSize      *string  `json:"proxy_max_temp_file_size,omitempty"`
	Enabled                   *bool    `json:"enabled,omitempty"`
	DDNSEnabled               *bool    `json:"ddns_enabled,omitempty"`
	DDNSProviderID            *string  `json:"ddns_provider_id,omitempty"`
	DDNSProxied               *bool    `json:"ddns_proxied,omitempty"`
}

// CloneProxyHostRequest is the request to clone a proxy host
type CloneProxyHostRequest struct {
	DomainNames             []string `json:"domain_names" validate:"required,min=1"`
	CertificateID           *string  `json:"certificate_id"`            // Optional: use existing certificate
	CertProvider            string   `json:"cert_provider"`             // Optional: 'letsencrypt' or 'selfsigned' to create new cert
	DNSProviderID           *string  `json:"dns_provider_id"`           // Optional: DNS provider for Let's Encrypt DNS challenge
	ForwardScheme           string   `json:"forward_scheme"`            // Optional: http/https or tcp/udp for stream
	ForwardHost             string   `json:"forward_host"`              // Optional: target host (default: copy from source)
	ForwardPort             int      `json:"forward_port"`              // Optional: target port (default: copy from source)
	ForwardContainerName    *string  `json:"forward_container_name"`    // Optional: pick a docker container
	ForwardContainerNetwork *string  `json:"forward_container_network"` // Optional: container network
	StreamListenHost        string   `json:"stream_listen_host"`        // Optional: stream listen host (default: copy from source)
	StreamListenPort        int      `json:"stream_listen_port"`        // Optional: stream listen port (default: copy from source)
	StreamProtocol          string   `json:"stream_protocol"`           // Optional: tcp or udp (default: copy from source)
	AutoHTTPS               bool     `json:"auto_https,omitempty"`      // Optional: get HTTPS by itself, as for a new host
}

// HostWAFState is a host's WAF as it runs (ProxyHost.WAFEffective).
type HostWAFState struct {
	Enabled bool   `json:"enabled"`
	Mode    string `json:"mode"`
}

type ProxyHostListResponse struct {
	Data       []ProxyHost `json:"data"`
	Total      int         `json:"total"`
	Page       int         `json:"page"`
	PerPage    int         `json:"per_page"`
	TotalPages int         `json:"total_pages"`
}

// ProxyHostTestResult contains the results of testing a proxy host configuration
type ProxyHostTestResult struct {
	Domain       string              `json:"domain"`
	TestedAt     time.Time           `json:"tested_at"`
	Success      bool                `json:"success"`
	ResponseTime int64               `json:"response_time_ms"`
	StatusCode   int                 `json:"status_code,omitempty"`
	Error        string              `json:"error,omitempty"`
	Stream       *StreamTestResult   `json:"stream,omitempty"`
	SSL          *SSLTestResult      `json:"ssl,omitempty"`
	HTTP         *HTTPTestResult     `json:"http,omitempty"`
	Cache        *CacheTestResult    `json:"cache,omitempty"`
	Security     *SecurityTestResult `json:"security,omitempty"`
	DDNS         *DDNSTestResult     `json:"ddns,omitempty"`
	Headers      map[string]string   `json:"headers,omitempty"`

	// The domain's public address could not be reached from the server, so the
	// test asked nginx for the host directly; PublicURLError says why. (#408)
	ViaNginx       bool   `json:"via_nginx,omitempty"`
	PublicURLError string `json:"public_url_error,omitempty"`
}

// DDNSTestResult reports DDNS health for a proxy host's config test (#157 follow-up).
type DDNSTestResult struct {
	Enabled          bool       `json:"enabled"`
	ProviderName     string     `json:"provider_name,omitempty"`
	ProviderType     string     `json:"provider_type,omitempty"`
	CredentialsValid bool       `json:"credentials_valid"`
	CredentialError  string     `json:"credential_error,omitempty"`
	LastStatus       string     `json:"last_status,omitempty"`
	LastIP           string     `json:"last_ip,omitempty"`
	LastSyncedAt     *time.Time `json:"last_synced_at,omitempty"`
}

type StreamTestResult struct {
	Protocol          string `json:"protocol"`
	TargetAddress     string `json:"target_address"`
	UpstreamAddress   string `json:"upstream_address,omitempty"`
	SSLPreread        bool   `json:"ssl_preread"`
	ProxyProtocolIn   bool   `json:"proxy_protocol_in"`
	ProxyProtocolOut  bool   `json:"proxy_protocol_out"`
	RemoteAddressNote string `json:"remote_address_note,omitempty"`
}

type SSLTestResult struct {
	Enabled       bool   `json:"enabled"`
	Valid         bool   `json:"valid"`
	Protocol      string `json:"protocol,omitempty"`
	Cipher        string `json:"cipher,omitempty"`
	Issuer        string `json:"issuer,omitempty"`
	Subject       string `json:"subject,omitempty"`
	NotBefore     string `json:"not_before,omitempty"`
	NotAfter      string `json:"not_after,omitempty"`
	DaysRemaining int    `json:"days_remaining,omitempty"`
	Error         string `json:"error,omitempty"`
}

type HTTPTestResult struct {
	HTTP2Enabled bool   `json:"http2_enabled"`
	HTTP3Enabled bool   `json:"http3_enabled"`
	AltSvcHeader string `json:"alt_svc_header,omitempty"`
	Protocol     string `json:"protocol,omitempty"`
}

type CacheTestResult struct {
	Enabled      bool   `json:"enabled"`
	CacheStatus  string `json:"cache_status,omitempty"`
	CacheControl string `json:"cache_control,omitempty"`
	Expires      string `json:"expires,omitempty"`
	ETag         string `json:"etag,omitempty"`
	LastModified string `json:"last_modified,omitempty"`
}

type SecurityTestResult struct {
	HSTS                  bool   `json:"hsts"`
	HSTSValue             string `json:"hsts_value,omitempty"`
	XFrameOptions         string `json:"x_frame_options,omitempty"`
	XContentTypeOptions   string `json:"x_content_type_options,omitempty"`
	ContentSecurityPolicy string `json:"content_security_policy,omitempty"`
	XSSProtection         string `json:"xss_protection,omitempty"`
	ReferrerPolicy        string `json:"referrer_policy,omitempty"`
	PermissionsPolicy     string `json:"permissions_policy,omitempty"`
	ServerHeader          string `json:"server_header,omitempty"`
}
