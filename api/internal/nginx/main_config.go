package nginx

import (
	"bytes"
	"context"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"strings"
	"text/template"

	"nginx-proxy-guard/internal/model"
)

// mainNginxConfigTemplate renders /etc/nginx/nginx.conf from DB-stored global
// settings. Historically this file was a static copy baked into the Docker
// image, so every HTTP/stream setting the operator edited in the UI silently
// stayed in the database and never reached nginx (issue #121).
//
// Structural sections (module loads, real_ip, GeoIP include, log_format, map
// blocks, proxy_cache_path, modsecurity base, include conf.d/*.conf) are kept
// fixed because they are deployment invariants. Everything operators can tune
// from the Global Settings UI flows through here.
const mainNginxConfigTemplate = `# Nginx Proxy Guard main configuration
# Auto-generated from global_settings — do NOT edit by hand. Changes made here
# are overwritten on every reload. Edit via the Global Settings UI instead.
# HTTP/3, ModSecurity v3, Brotli compression, GeoIP2

# Load dynamic modules
load_module /usr/lib/nginx/modules/ngx_http_modsecurity_module.so;
load_module /usr/lib/nginx/modules/ngx_http_brotli_filter_module.so;
load_module /usr/lib/nginx/modules/ngx_http_brotli_static_module.so;
load_module /usr/lib/nginx/modules/ngx_http_headers_more_filter_module.so;
load_module /usr/lib/nginx/modules/ngx_http_geoip2_module.so;
load_module /usr/lib/nginx/modules/ngx_stream_geoip2_module.so;

user nginx;
worker_processes {{.WorkerProcessesStr}};
# Each host's server block runs dozens of regex checks per request (bot and
# scanner User-Agents, exploit patterns); compiled, they cost a fraction.
pcre_jit on;
{{if .WorkerRlimitNofileSet}}worker_rlimit_nofile {{.WorkerRlimitNofile}};
{{else}}worker_rlimit_nofile 65535;
{{end}}{{if .WorkerShutdownTimeout}}worker_shutdown_timeout {{.WorkerShutdownTimeout}}s;
{{end}}error_log /var/log/nginx/error.log {{.ErrorLogLevel}};
pid /var/run/nginx.pid;

events {
    worker_connections {{.WorkerConnections}};
{{if .UseEpoll}}    use epoll;
{{end}}{{if .MultiAccept}}    multi_accept on;
{{end}}}

http {
    include /etc/nginx/mime.types;
    default_type application/octet-stream;

    # ==========================================================================
    # Real IP Configuration
    # Extract real client IP from X-Forwarded-For when behind proxies/Docker
    # ==========================================================================
{{range .TrustedProxyBuiltins}}    set_real_ip_from {{.}};
{{end}}{{if .TrustedProxyExtra}}    # Operator-configured proxies in front of NPG (Settings -> Trusted Proxies)
{{range .TrustedProxyExtra}}    set_real_ip_from {{.}};
{{end}}{{end}}    real_ip_header {{.RealIPHeader}};
    real_ip_recursive on;

    # ==========================================================================
    # GeoIP2 Configuration (conditionally loaded by entrypoint)
    # ==========================================================================
    include /etc/nginx/geoip/geoip-active.conf;

    # ==========================================================================
    # Proxy Cache
    # ==========================================================================
    # inactive is how long an entry nobody asks for is kept, whatever the
    # host's cache TTL: at 60m a home server's cache was empty again by the
    # next visit. min_free gives the space back when the disk runs low.
    proxy_cache_path /var/cache/nginx/proxy levels=1:2 keys_zone=proxy_cache:100m max_size=10g min_free=1g inactive=7d use_temp_path=off;
{{if .SetProxyCacheRevalidate}}    # An expired entry is refreshed with If-Modified-Since / If-None-Match,
    # so an unchanged file is not downloaded from the backend again.
    proxy_cache_revalidate on;
{{end}}
    # ==========================================================================
    # Log variables and formats
    # block_reason_var / bot_category_var / exploit_rule_var are set by server
    # blocks when blocking occurs.
    # ==========================================================================
    map $uri $block_reason_var  { default "-"; }
    map $uri $bot_category_var  { default "-"; }
    map $uri $exploit_rule_var  { default "-"; }

    # Access-log request field. With access_log_strip_query (#195) the query
    # string is dropped so secrets passed as query params (?apiKey=, ?access_token=)
    # never land in access_raw.log / rotated archives. The path is the one that
    # was asked for: $uri is /403.html once a request is blocked. nginx has none
    # for an address it refuses itself, and the default is for that. The PipelineCanary nonce
    # travels in the query ("/__npg_canary?n=<nonce>"), so the canary path is
    # exempted here — its full request is kept so CanaryRowExists still works.
    map $request_uri $npg_log_request {
{{if .AccessLogStripQuery}}        ~^/__npg_canary  "$request";
        ~^([^?#]+)       "$request_method $1 $server_protocol";
        default          "$request_method $uri $server_protocol";
{{else}}        default          "$request";
{{end}}    }

    log_format main '$remote_addr - $remote_user [$time_local] "$host" '
                    '"$npg_log_request" $status $body_bytes_sent '
                    '"$http_referer" "$http_user_agent" "$http_x_forwarded_for" '
                    'rt=$request_time uct="$upstream_connect_time" '
                    'uht="$upstream_header_time" urt="$upstream_response_time" '
                    'ua="$upstream_addr" us="$upstream_status" '
                    'geo="$geoip2_country_code" asn="$geoip2_asn" '
                    'block="$block_reason_var" bot="$bot_category_var" '
                    'exploit_rule="$exploit_rule_var" '
                    'sp=$server_port';

    log_format json_combined escape=json '{'
        '"time":"$time_iso8601",'
        '"remote_addr":"$remote_addr",'
        '"host":"$host",'
        '"request_method":"$request_method",'
        '"request_uri":"$request_uri",'
        '"status":$status,'
        '"body_bytes_sent":$body_bytes_sent,'
        '"request_time":$request_time,'
        '"http_referer":"$http_referer",'
        '"http_user_agent":"$http_user_agent",'
        '"http_x_forwarded_for":"$http_x_forwarded_for",'
        '"upstream_response_time":"$upstream_response_time",'
        '"upstream_addr":"$upstream_addr",'
        '"upstream_status":"$upstream_status",'
        '"geoip_country":"$geoip2_country_code",'
        '"geoip_country_name":"$geoip2_country_name",'
        '"geoip_continent":"$geoip2_continent_code",'
        '"geoip_asn":$geoip2_asn,'
        '"geoip_org":"$geoip2_org",'
        '"block_reason":"$block_reason_var",'
        '"bot_category":"$bot_category_var",'
        '"exploit_rule":"$exploit_rule_var"'
    '}';

{{if .AccessLogEnabled}}    access_log /var/log/nginx/access.log main buffer=64k flush=5s;
{{else}}    # Copy of the access log to docker logs is off (Global Settings -> Advanced).
    # Logging is deliberately not switched off here: an http-level "off" also
    # silences access_raw.log (conf.d/00-raw-logging.conf), which the log
    # collector reads.
{{end}}
    # WebSocket and keepalive support
    map $http_upgrade $connection_upgrade {
        default upgrade;
        '' '';
    }

    # ==========================================================================
    # Redirect handling
    # Keep Location headers relative. nginx otherwise absolutizes them with its
    # own listen port, which leaks an internal port when NPG sits behind a
    # router forwarding 443 to a non-standard port (#264). port_in_redirect is
    # deliberately left on so a client that really did connect on that port
    # still gets it back.
    # ==========================================================================
    absolute_redirect off;

    # ==========================================================================
    # Performance
    # ==========================================================================
{{if .Sendfile}}    sendfile on;
{{else}}    sendfile off;
{{end}}{{if .TCPNopush}}    tcp_nopush on;
{{else}}    tcp_nopush off;
{{end}}{{if .TCPNodelay}}    tcp_nodelay on;
{{else}}    tcp_nodelay off;
{{end}}    keepalive_timeout {{.KeepaliveTimeout}};
    keepalive_requests {{.KeepaliveRequests}};
    types_hash_max_size {{.TypesHashMaxSize}};
    variables_hash_bucket_size 256;
{{if .SetVariablesHashMaxSize}}    variables_hash_max_size 4096;
{{end}}    server_names_hash_bucket_size 128;
{{if .ServerTokens}}    server_tokens on;
{{else}}    server_tokens off;
{{end}}{{if .ResetTimedoutConnection}}    reset_timedout_connection on;
{{else}}    reset_timedout_connection off;
{{end}}{{if gt .LimitRate 0}}    limit_rate {{.LimitRate}};
    limit_rate_after {{.LimitRateAfter}};
{{end}}
{{if .OpenFileCacheEnabled}}    # File descriptor cache for static files
    open_file_cache max={{.OpenFileCacheMax}} inactive={{.OpenFileCacheInactive}};
    open_file_cache_valid {{.OpenFileCacheValid}};
    open_file_cache_min_uses {{.OpenFileCacheMinUses}};
{{if .OpenFileCacheErrors}}    open_file_cache_errors on;
{{else}}    open_file_cache_errors off;
{{end}}{{else}}    open_file_cache off;
{{end}}
    # ==========================================================================
    # Client buffer / size limits
    # ==========================================================================
    client_body_buffer_size {{.ClientBodyBufferSize}};
    client_header_buffer_size {{.ClientHeaderBufferSize}};
    client_max_body_size {{.ClientMaxBodySize}};
    large_client_header_buffers {{.LargeClientHeaderBuffers}};
    client_body_timeout {{.ClientBodyTimeout}};
    client_header_timeout {{.ClientHeaderTimeout}};
    send_timeout {{.SendTimeout}};

    # Proxy timeouts (defaults; per-host may override)
    proxy_connect_timeout {{.ProxyConnectTimeout}};
    proxy_send_timeout {{.ProxySendTimeout}};
    proxy_read_timeout {{.ProxyReadTimeout}};

    # Proxy buffering (defaults; per-host may override)
    proxy_buffer_size {{.ProxyBufferSize}};
    proxy_buffers {{.ProxyBuffers}};
    proxy_busy_buffers_size {{.ProxyBusyBuffersSize}};
    proxy_max_temp_file_size {{.ProxyMaxTempFileSize}};
    proxy_temp_file_write_size {{.ProxyTempFileWriteSize}};
{{if ne .ProxyBuffering ""}}    proxy_buffering {{.ProxyBuffering}};
{{end}}{{if ne .ProxyRequestBuffering ""}}    proxy_request_buffering {{.ProxyRequestBuffering}};
{{end}}
    # ==========================================================================
    # Gzip
    # ==========================================================================
{{if .GzipEnabled}}    gzip on;
{{if .GzipVary}}    gzip_vary on;
{{end}}{{if ne .GzipProxied ""}}    gzip_proxied {{.GzipProxied}};
{{end}}    gzip_comp_level {{.GzipCompLevel}};
{{if ne .GzipBuffers ""}}    gzip_buffers {{.GzipBuffers}};
{{end}}{{if ne .GzipHTTPVersion ""}}    gzip_http_version {{.GzipHTTPVersion}};
{{end}}    gzip_min_length {{.GzipMinLength}};
{{if ne .GzipTypes ""}}    gzip_types {{.GzipTypes}};
{{end}}{{else}}    gzip off;
{{end}}
    # ==========================================================================
    # Brotli
    # ==========================================================================
{{if .BrotliEnabled}}    brotli on;
{{if .BrotliStatic}}    brotli_static on;
{{else}}    brotli_static off;
{{end}}    brotli_comp_level {{.BrotliCompLevel}};
    brotli_min_length {{.BrotliMinLength}};
{{if ne .BrotliTypes ""}}    brotli_types {{.BrotliTypes}};
{{end}}{{else}}    brotli off;
{{end}}
    # ==========================================================================
    # SSL / TLS
    # ==========================================================================
    ssl_protocols {{.SSLProtocols}};
{{if ne .SSLCiphers ""}}    ssl_ciphers {{.SSLCiphers}};
{{end}}{{if .SSLPreferServerCiphers}}    ssl_prefer_server_ciphers on;
{{else}}    ssl_prefer_server_ciphers off;
{{end}}{{if ne .SSLSessionCache ""}}    ssl_session_cache {{.SSLSessionCache}};
{{end}}{{if ne .SSLSessionTimeout ""}}    ssl_session_timeout {{.SSLSessionTimeout}};
{{end}}{{if .SSLSessionTickets}}    ssl_session_tickets on;
{{else}}    ssl_session_tickets off;
{{end}}{{if ne .SSLECDHCurve ""}}    ssl_ecdh_curve {{.SSLECDHCurve}};
{{end}}
    # OCSP Stapling
{{if .SSLStapling}}    ssl_stapling on;
{{if .SSLStaplingVerify}}    ssl_stapling_verify on;
{{else}}    ssl_stapling_verify off;
{{end}}{{else}}    ssl_stapling off;
{{end}}{{if ne .Resolver ""}}    resolver {{.Resolver}};
{{end}}{{if ne .ResolverTimeout ""}}    resolver_timeout {{.ResolverTimeout}};
{{end}}
    # HTTP/3 (QUIC)
    ssl_early_data on;
    quic_retry on;
    # quic_gso enables UDP segmentation offload (Linux 4.18+); on older kernels
    # nginx silently disables it so it's safe to leave on. Improves HTTP/3
    # throughput by batching outgoing UDP packets.
    quic_gso on;
    # Bound the number of concurrent connection IDs nginx tracks per QUIC
    # connection. Default is 2; raising to 4 gives more room for connection
    # migration (e.g. mobile network handover) without unbounded growth.
    quic_active_connection_id_limit 4;

    # ==========================================================================
    # HTTP/3 Host header fix for ModSecurity
    # HTTP/3 uses :authority pseudo-header; forward it as Host for audit logs.
    # ==========================================================================
    more_set_input_headers "Host: $host";

    # Security headers (safe defaults for all responses)
    add_header X-Frame-Options "SAMEORIGIN" always;
    add_header X-Content-Type-Options "nosniff" always;
    add_header X-XSS-Protection "1; mode=block" always;
    add_header Referrer-Policy "strict-origin-when-cross-origin" always;

    # ==========================================================================
    # ModSecurity / OWASP CRS Global Configuration
    # CRS rules are loaded ONCE here at the http level for performance.
    # Per-host WAF tuning (paranoia, exclusions, mode) merges with this base
    # via modsecurity_rules in each server block.
    # ==========================================================================
    modsecurity on;
    modsecurity_rules_file /etc/nginx/modsec/crs-global.conf;
{{if .GlobalTrustedIPsBypassWAFCSV}}    # Global trusted IPs — ALSO bypass ModSecurity/WAF for these source IPs
    # across ALL hosts (opt-in advanced mode, #166; default OFF). Phase-1
    # ctl:ruleEngine=Off disables CRS for the matching request before the
    # blocking-evaluation phase, the same mechanism per-host Priority Allow IPs
    # use. NOTE: this exempts the WAF (CRS) only — nginx-level exploit/scanner
    # blocking still applies. Anti-spoof: REMOTE_ADDR is nginx's post-real_ip
    # client address — resolved from X-Forwarded-For ONLY when the TCP peer is
    # within set_real_ip_from (trusted proxy ranges), otherwise the raw peer IP.
    # A direct public client cannot forge it; operators must keep set_real_ip_from
    # limited to genuinely trusted fronting proxies. Same trust model as the
    # per-host Priority Allow rule (id:900900).
    modsecurity_rules 'SecRule REMOTE_ADDR "@ipMatch {{.GlobalTrustedIPsBypassWAFCSV}}" "id:9000001,phase:1,t:none,nolog,pass,ctl:ruleEngine=Off"';
{{end}}

{{if or .LimitConnEnabled .LimitReqEnabled}}    # ==========================================================================
    # Global trusted IPs — bypass http-level limit_conn / limit_req zones.
    # Same pattern as per-host rate_limit.conf.tmpl: empty key = no counting.
    # Written even with no trusted IPs, so the zones' keys never change: a
    # running nginx refuses a reload that changes the key of a zone it has.
    # Sourced from system_settings.global_trusted_ips, and an include per
    # global trusted domain (global_trusted_hostnames).
    # ==========================================================================
    geo $global_trusted_ip {
        default 0;
{{range .GlobalTrustedIPs}}        {{.}} 1;
{{end}}{{range .GlobalTrustedDNSIncludes}}        # dns: {{.Name}}
        include {{.Path}};
{{end}}    }
{{end}}{{if .LimitConnEnabled}}    # ==========================================================================
    # Global connection limit (DDoS protection)
    # ==========================================================================
    map $global_trusted_ip $global_conn_key {
        1       "";
        default $binary_remote_addr;
    }
    limit_conn_zone $global_conn_key zone=npg_global_conn:{{.LimitConnZoneSize}};
{{if .LegacyGlobalConnAlias}}    # The zone's name before v2.62.0, still used by name in Advanced Config or
    # the custom HTTP config. It counts separately from the zone above.
    limit_conn_zone $global_conn_key zone=global_conn_limit:{{.LimitConnZoneSize}};
{{end}}    limit_conn npg_global_conn {{.LimitConnPerIP}};
{{end}}{{if .LimitReqEnabled}}    # ==========================================================================
    # Global request rate limit (DDoS protection)
    # 429 (not default 503) so the existing log_collector status→reason fallback
    # tags blocked requests as block_reason=rate_limit in the access log.
    # ==========================================================================
    map $global_trusted_ip $global_req_key {
        1       "";
        default $binary_remote_addr;
    }
    limit_req_zone $global_req_key zone=npg_global_req:{{.LimitReqZoneSize}} rate={{.LimitReqRate}}r/s;
{{if .LegacyGlobalReqAlias}}    # The zone's name before v2.62.0, still used by name in Advanced Config or
    # the custom HTTP config. It counts separately from the zone above.
    limit_req_zone $global_req_key zone=global_req_limit:{{.LimitReqZoneSize}} rate={{.LimitReqRate}}r/s;
{{end}}    limit_req zone=npg_global_req burst={{.LimitReqBurst}} nodelay;
    limit_req_status 429;
{{end}}{{if ne .CustomHTTPConfig ""}}
    # ==========================================================================
    # Custom HTTP config (from Global Settings → Advanced)
    # ==========================================================================
{{.CustomHTTPConfig}}
{{end}}
    # Virtual hosts, default server, redirect hosts, filter subscriptions, etc.
    # zzz_default.conf supplies /health, /nginx_status, ACME challenge, and
    # direct-IP access policy.
    include /etc/nginx/conf.d/*.conf;
}
# ==============================================================================
# Stream block
# ==============================================================================
stream {
    log_format stream_main '$remote_addr [$time_local] '
                           '$protocol $status $bytes_sent $bytes_received '
                           '$session_time "$upstream_addr" '
                           '"$upstream_bytes_sent" "$upstream_bytes_received" '
                           '"$upstream_connect_time" sp=$server_port '
                           'sa=$server_addr sni=$ssl_preread_server_name';
{{.CustomStreamConfig}}
    # Managed TCP/UDP stream proxy hosts
    include /etc/nginx/stream.d/*.conf;
}
`

// MainConfigData carries the rendered values for mainNginxConfigTemplate.
// It is constructed from a *model.GlobalSettings; see buildMainConfigData.
type MainConfigData struct {
	WorkerProcessesStr    string // "auto" when 0, else the number
	WorkerRlimitNofileSet bool
	WorkerRlimitNofile    int
	// Seconds; 0 leaves the directive out, so old workers wait for every connection.
	WorkerShutdownTimeout int
	WorkerConnections     int
	MultiAccept           bool
	UseEpoll              bool
	ErrorLogLevel         string

	Sendfile          bool
	TCPNopush         bool
	TCPNodelay        bool
	KeepaliveTimeout  int
	KeepaliveRequests int
	TypesHashMaxSize  int
	ServerTokens      bool

	ResetTimedoutConnection bool
	LimitRate               int
	LimitRateAfter          string

	OpenFileCacheEnabled  bool
	OpenFileCacheMax      int
	OpenFileCacheInactive string
	OpenFileCacheValid    string
	OpenFileCacheMinUses  int
	OpenFileCacheErrors   bool

	ClientBodyBufferSize     string
	ClientHeaderBufferSize   string
	ClientMaxBodySize        string
	LargeClientHeaderBuffers string
	ClientBodyTimeout        int
	ClientHeaderTimeout      int
	SendTimeout              int

	ProxyConnectTimeout    int
	ProxySendTimeout       int
	ProxyReadTimeout       int
	ProxyBufferSize        string
	ProxyBuffers           string
	ProxyBusyBuffersSize   string
	ProxyMaxTempFileSize   string
	ProxyTempFileWriteSize string
	ProxyBuffering         string
	ProxyRequestBuffering  string

	GzipEnabled     bool
	GzipVary        bool
	GzipProxied     string
	GzipCompLevel   int
	GzipBuffers     string
	GzipHTTPVersion string
	GzipMinLength   int
	GzipTypes       string

	BrotliEnabled   bool
	BrotliStatic    bool
	BrotliCompLevel int
	BrotliMinLength int
	BrotliTypes     string

	SSLProtocols           string
	SSLCiphers             string
	SSLPreferServerCiphers bool
	SSLSessionCache        string
	SSLSessionTimeout      string
	SSLSessionTickets      bool
	SSLStapling            bool
	SSLStaplingVerify      bool
	SSLECDHCurve           string

	Resolver        string
	ResolverTimeout string

	AccessLogEnabled    bool // copy of the access log to docker logs only; access_raw.log is always written
	AccessLogStripQuery bool // #195: log $request_method $uri $proto (no query) instead of $request

	LimitConnEnabled  bool
	LimitConnZoneSize string
	LimitConnPerIP    int

	LimitReqEnabled  bool
	LimitReqZoneSize string
	LimitReqRate     int
	LimitReqBurst    int

	// LegacyGlobalConnAlias and LegacyGlobalReqAlias also define the global
	// zones under their names from before v2.62.0, which Advanced Config or the
	// custom HTTP config still uses (LegacyZoneRefs).
	LegacyGlobalConnAlias bool
	LegacyGlobalReqAlias  bool

	// TrustedProxyBuiltins are the private/loopback ranges NPG has always
	// trusted. Always emitted, always first — a containerised deployment
	// depends on them and they are not operator-removable.
	TrustedProxyBuiltins []string
	// TrustedProxyExtra are the operator's additions (preset + custom list),
	// already validated and de-duplicated against the built-ins.
	TrustedProxyExtra []string
	// RealIPHeader is the header nginx reads the client address from. Never
	// empty: an empty value renders `real_ip_header ;`, which fails nginx -t.
	RealIPHeader string

	// GlobalTrustedIPs are IP/CIDR entries from system_settings.global_trusted_ips
	// that should bypass http-level limit_conn / limit_req. Empty when none are
	// configured; the geo+map blocks are written either way while a limit is on.
	GlobalTrustedIPs []string

	// GlobalTrustedDNSIncludes are the include lines, in that geo block, of
	// the .geo files of the global trusted domains (#320): set only while a
	// global limit is on, as the geo is. The names are checked
	// (model.ValidateDNSName), so they are safe in the comment above each.
	GlobalTrustedDNSIncludes []DNSIncludeLine

	// GlobalTrustedIPsBypassWAFCSV is the comma-joined trusted IP list, set ONLY
	// when the opt-in global_trusted_ips_bypass_waf flag is on AND there are
	// trusted IPs (#166). Empty string disables the http-level WAF-bypass rule.
	// Pre-joined in Go because the main nginx template has no func map.
	GlobalTrustedIPsBypassWAFCSV string

	// SetVariablesHashMaxSize writes variables_hash_max_size: each
	// rate-limited host defines six variables, too many for nginx's default
	// from about 31 such hosts (with 256-byte buckets, 4096 fits about 400;
	// both measured with five, before $npg_trusted_<id>, which lowers them
	// by about an eighth).
	// Not when the custom HTTP config sets it: a second one fails nginx -t.
	SetVariablesHashMaxSize bool
	// SetProxyCacheRevalidate writes proxy_cache_revalidate, unless the
	// custom HTTP config has its own.
	SetProxyCacheRevalidate bool

	CustomHTTPConfig   string
	CustomStreamConfig string
}

// validErrorLogLevels keeps the error_log directive from rejecting a bogus
// value persisted in DB (e.g. old row where the column was never populated).
var validErrorLogLevels = map[string]bool{
	"debug": true, "info": true, "notice": true,
	"warn": true, "error": true, "crit": true, "alert": true, "emerg": true,
}

// TrustedIPConfig is the global trusted list nginx.conf renders: Static, the
// valid IP/CIDR entries of system_settings.global_trusted_ips; Hostnames, the
// global trusted domains (#320), included by name in the limits' geo; and
// BypassWAF, the #166 opt-in, which lets the Static entries alone past the
// WAF. A domain never bypasses the WAF.
type TrustedIPConfig struct {
	Static, Hostnames []string
	BypassWAF         bool
}

// buildMainConfigData translates a GlobalSettings row into template inputs,
// applying fallbacks for fields where a zero value would produce an invalid
// nginx directive (e.g. empty ssl_protocols, 0 worker_connections).
//
// The global trusted list (TrustedIPConfig) is wired into the http-level
// limit_conn / limit_req zones so trusted clients bypass DDoS limits the same
// way they bypass per-host rate limits and bot checks. Pass the zero value
// when no trusted list applies.
// TrustedProxyConfig carries the operator's real-IP settings into the render.
// The zero value is meaningful and safe: it reproduces the behaviour NPG had
// before the setting existed (private/loopback ranges only, X-Forwarded-For).
type TrustedProxyConfig struct {
	// CIDRs are the operator's additions, already parsed and validated.
	CIDRs []string
	// Header is the real-IP header name. "" resolves to the default rather
	// than rendering an empty directive.
	Header string
}

// resolveTrustedProxies returns the built-in ranges, the operator additions
// with built-in duplicates removed, and a header that is never empty.
//
// The de-duplication matters because repeating a range in set_real_ip_from is
// legal but confusing to read, and a fresh install must render exactly what it
// rendered before this setting existed.
func resolveTrustedProxies(cfg TrustedProxyConfig) (builtins, extra []string, header string) {
	builtins = model.AlwaysTrustedProxyRanges()
	seen := make(map[string]struct{}, len(builtins))
	for _, b := range builtins {
		seen[b] = struct{}{}
	}
	for _, entry := range cfg.CIDRs {
		if _, dup := seen[entry]; dup {
			continue
		}
		seen[entry] = struct{}{}
		extra = append(extra, entry)
	}
	header, err := model.NormalizeRealIPHeader(cfg.Header)
	if err != nil {
		// Unreachable through the API (the handler validates first), but a row
		// hand-edited in the database must not be able to break nginx.conf.
		log.Printf("[MainConfig] ignoring unsupported real_ip_header %q; using %s", cfg.Header, model.RealIPHeaderDefault)
		header = model.RealIPHeaderDefault
	}
	return builtins, extra, header
}

func buildMainConfigData(s *model.GlobalSettings, trusted TrustedIPConfig, proxies TrustedProxyConfig) MainConfigData {
	builtins, extraProxies, realIPHeader := resolveTrustedProxies(proxies)
	d := MainConfigData{
		TrustedProxyBuiltins:     builtins,
		TrustedProxyExtra:        extraProxies,
		RealIPHeader:             realIPHeader,
		WorkerConnections:        s.WorkerConnections,
		MultiAccept:              s.MultiAccept,
		UseEpoll:                 s.UseEpoll,
		ErrorLogLevel:            s.ErrorLogLevel,
		Sendfile:                 s.Sendfile,
		TCPNopush:                s.TCPNopush,
		TCPNodelay:               s.TCPNodelay,
		KeepaliveTimeout:         s.KeepaliveTimeout,
		KeepaliveRequests:        s.KeepaliveRequests,
		TypesHashMaxSize:         s.TypesHashMaxSize,
		ServerTokens:             s.ServerTokens,
		ResetTimedoutConnection:  s.ResetTimedoutConnection,
		LimitRate:                s.LimitRate,
		LimitRateAfter:           s.LimitRateAfter,
		OpenFileCacheEnabled:     s.OpenFileCacheEnabled,
		OpenFileCacheMax:         s.OpenFileCacheMax,
		OpenFileCacheInactive:    s.OpenFileCacheInactive,
		OpenFileCacheValid:       s.OpenFileCacheValid,
		OpenFileCacheMinUses:     s.OpenFileCacheMinUses,
		OpenFileCacheErrors:      s.OpenFileCacheErrors,
		ClientBodyBufferSize:     s.ClientBodyBufferSize,
		ClientHeaderBufferSize:   s.ClientHeaderBufferSize,
		ClientMaxBodySize:        s.ClientMaxBodySize,
		LargeClientHeaderBuffers: s.LargeClientHeaderBuffers,
		ClientBodyTimeout:        s.ClientBodyTimeout,
		ClientHeaderTimeout:      s.ClientHeaderTimeout,
		SendTimeout:              s.SendTimeout,
		ProxyConnectTimeout:      s.ProxyConnectTimeout,
		ProxySendTimeout:         s.ProxySendTimeout,
		ProxyReadTimeout:         s.ProxyReadTimeout,
		ProxyBufferSize:          s.ProxyBufferSize,
		ProxyBuffers:             s.ProxyBuffers,
		ProxyBusyBuffersSize:     s.ProxyBusyBuffersSize,
		ProxyMaxTempFileSize:     s.ProxyMaxTempFileSize,
		ProxyTempFileWriteSize:   s.ProxyTempFileWriteSize,
		ProxyBuffering:           s.ProxyBuffering,
		ProxyRequestBuffering:    s.ProxyRequestBuffering,
		GzipEnabled:              s.GzipEnabled,
		GzipVary:                 s.GzipVary,
		GzipProxied:              s.GzipProxied,
		GzipCompLevel:            s.GzipCompLevel,
		GzipBuffers:              s.GzipBuffers,
		GzipHTTPVersion:          s.GzipHTTPVersion,
		GzipMinLength:            s.GzipMinLength,
		GzipTypes:                s.GzipTypes,
		BrotliEnabled:            s.BrotliEnabled,
		BrotliStatic:             s.BrotliStatic,
		BrotliCompLevel:          s.BrotliCompLevel,
		BrotliMinLength:          s.BrotliMinLength,
		BrotliTypes:              s.BrotliTypes,
		SSLProtocols:             s.SSLProtocols,
		SSLCiphers:               s.SSLCiphers,
		SSLPreferServerCiphers:   s.SSLPreferServerCiphers,
		SSLSessionCache:          s.SSLSessionCache,
		SSLSessionTimeout:        s.SSLSessionTimeout,
		SSLSessionTickets:        s.SSLSessionTickets,
		SSLStapling:              s.SSLStapling,
		SSLStaplingVerify:        s.SSLStaplingVerify,
		SSLECDHCurve:             s.SSLECDHCurve,
		Resolver:                 s.Resolver,
		ResolverTimeout:          s.ResolverTimeout,
		AccessLogEnabled:         s.AccessLogEnabled,
		AccessLogStripQuery:      s.AccessLogStripQuery,
		LimitConnEnabled:         s.LimitConnEnabled,
		LimitConnZoneSize:        s.LimitConnZoneSize,
		LimitConnPerIP:           s.LimitConnPerIP,
		LimitReqEnabled:          s.LimitReqEnabled,
		LimitReqZoneSize:         s.LimitReqZoneSize,
		LimitReqRate:             s.LimitReqRate,
		LimitReqBurst:            s.LimitReqBurst,
		CustomHTTPConfig:         strings.TrimSpace(s.CustomHTTPConfig),
		CustomStreamConfig:       strings.TrimSpace(s.CustomStreamConfig),
		GlobalTrustedIPs:         trusted.Static,
	}
	// Opt-in WAF bypass (#166): only emit the http-level ctl:ruleEngine=Off rule
	// when the flag is on AND there are trusted IPs to match. The trusted
	// domains never reach it (#320).
	if trusted.BypassWAF && len(trusted.Static) > 0 {
		d.GlobalTrustedIPsBypassWAFCSV = strings.Join(trusted.Static, ",")
	}
	if s.LimitConnEnabled || s.LimitReqEnabled {
		d.GlobalTrustedDNSIncludes = trustedDNSIncludes(trusted.Hostnames, ".geo")
	}
	// The custom HTTP config sits at the http block's top level, as Advanced
	// Config sits at the server block's.
	d.SetVariablesHashMaxSize = !advancedConfigHasTopLevel(s.CustomHTTPConfig, "variables_hash_max_size")
	d.SetProxyCacheRevalidate = !advancedConfigHasTopLevel(s.CustomHTTPConfig, "proxy_cache_revalidate")
	if s.WorkerProcesses <= 0 {
		d.WorkerProcessesStr = "auto"
	} else {
		d.WorkerProcessesStr = fmt.Sprintf("%d", s.WorkerProcesses)
	}
	if s.WorkerRlimitNofile != nil && *s.WorkerRlimitNofile > 0 {
		d.WorkerRlimitNofileSet = true
		d.WorkerRlimitNofile = *s.WorkerRlimitNofile
	}
	// Without it, a reload leaves every worker held open by a WebSocket or a
	// long download running for good, and they pile up (#358).
	d.WorkerShutdownTimeout = model.DefaultWorkerShutdownTimeout
	if s.WorkerShutdownTimeout != nil {
		d.WorkerShutdownTimeout = min(max(*s.WorkerShutdownTimeout, 0), model.MaxWorkerShutdownTimeout)
	}
	if !validErrorLogLevels[d.ErrorLogLevel] {
		d.ErrorLogLevel = "warn"
	}
	return d
}

// GenerateMainNginxConfig renders /etc/nginx/nginx.conf from DB global
// settings, writes it atomically, and runs `nginx -t` against the result.
// On test failure it restores the previous nginx.conf so a bad save can
// never leave the container unable to reload or restart.
//
// trusted is the global trusted list (TrustedIPConfig, built by the caller
// from system_settings). Pass the zero value when no trusted list applies. It
// flows into the http-level limit_conn / limit_req zones so trusted clients
// bypass DDoS limits — same trust contract as per-host limits. The files of
// the trusted domains it includes are created, empty, before nginx -t when
// they do not exist yet.
//
// Call from startup and from SettingsService.UpdateGlobalSettings, and also
// from SystemSettingsHandler when global_trusted_ips changes.
func (m *Manager) GenerateMainNginxConfig(ctx context.Context, s *model.GlobalSettings, trusted TrustedIPConfig, proxies TrustedProxyConfig) error {
	if s == nil {
		return fmt.Errorf("global settings are nil")
	}

	tmpl, err := template.New("nginx_main").Parse(mainNginxConfigTemplate)
	if err != nil {
		return fmt.Errorf("parse main nginx template: %w", err)
	}

	var buf bytes.Buffer
	d := buildMainConfigData(s, trusted, proxies)
	// The aliases render only inside the limit blocks: with both limits off
	// there is nothing to read the old names for.
	if s.LimitConnEnabled || s.LimitReqEnabled {
		refs, err := m.legacyZoneRefs(ctx, s.CustomHTTPConfig)
		if err != nil {
			return fmt.Errorf("generate nginx.conf: %w", err)
		}
		d.LegacyGlobalConnAlias, d.LegacyGlobalReqAlias = refs.GlobalConn, refs.GlobalReq
	}
	if err := tmpl.Execute(&buf, d); err != nil {
		return fmt.Errorf("execute main nginx template: %w", err)
	}

	// nginx.conf lives one directory up from conf.d/ (configPath).
	nginxRoot := filepath.Dir(m.configPath)
	target := filepath.Join(nginxRoot, "nginx.conf")

	// All nginx file ops share globalNginxMutex; other writers must not
	// interleave a reload while we swap nginx.conf and validate it.
	return m.executeWithLock(ctx, func() error {
		// Back up the existing file so a bad template render can be undone.
		// Captured INSIDE the lock so the snapshot reflects the last committed
		// on-disk state — capturing it before the lock let a concurrent writer's
		// just-validated nginx.conf get clobbered by our rollback to a staler copy.
		// On the very first boot no backup exists yet — that's fine; a template
		// failure there just means nginx stays on whatever the image seeded.
		var backup []byte
		backupExists := false
		if b, err := os.ReadFile(target); err == nil {
			backup = b
			backupExists = true
		}

		if err := os.MkdirAll(filepath.Join(nginxRoot, "stream.d"), 0755); err != nil {
			return fmt.Errorf("create stream.d: %w", err)
		}
		// nginx -t fails on a missing include, and the rollback below would
		// then keep the previous nginx.conf: a trusted domain's file the DNS
		// entry service has not written yet is created empty (#320).
		if err := m.ensureDNSIncludeLines(d.GlobalTrustedDNSIncludes); err != nil {
			return fmt.Errorf("ensure domain include files: %w", err)
		}
		if err := m.writeFileAtomic(target, buf.Bytes(), 0644); err != nil {
			return fmt.Errorf("write %s: %w", target, err)
		}

		// Skip validation in unit tests (no docker) and when explicitly
		// disabled; the production path always runs it.
		if m.skipTest || m.cli == nil {
			return nil
		}
		if err := m.testConfigInternal(ctx); err != nil {
			log.Printf("[MainConfig] nginx -t rejected generated nginx.conf; rolling back: %v", err)
			if backupExists {
				if writeErr := m.writeFileAtomic(target, backup, 0644); writeErr != nil {
					log.Printf("[MainConfig] ERROR: failed to restore previous nginx.conf: %v", writeErr)
				}
			} else {
				if rmErr := os.Remove(target); rmErr != nil && !os.IsNotExist(rmErr) {
					log.Printf("[MainConfig] ERROR: failed to remove invalid first-boot nginx.conf: %v", rmErr)
				}
			}
			return fmt.Errorf("generated nginx.conf failed nginx -t: %w", err)
		}
		return nil
	})
}
