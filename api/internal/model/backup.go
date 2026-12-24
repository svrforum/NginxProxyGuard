package model

import (
	"encoding/json"
	"time"
)

// Backup represents a backup record
type Backup struct {
	ID       string `json:"id" db:"id"`
	Filename string `json:"filename" db:"filename"`
	FileSize int64  `json:"file_size" db:"file_size"`
	FilePath string `json:"file_path" db:"file_path"`

	// Backup contents
	IncludesConfig       bool `json:"includes_config" db:"includes_config"`
	IncludesCertificates bool `json:"includes_certificates" db:"includes_certificates"`
	IncludesDatabase     bool `json:"includes_database" db:"includes_database"`

	// Metadata
	BackupType  string `json:"backup_type" db:"backup_type"` // manual, scheduled, auto
	Description string `json:"description,omitempty" db:"description"`

	// Status
	Status       string `json:"status" db:"status"` // pending, in_progress, completed, failed
	ErrorMessage string `json:"error_message,omitempty" db:"error_message"`

	// Checksum
	ChecksumSHA256 string `json:"checksum_sha256,omitempty" db:"checksum_sha256"`

	CreatedAt   time.Time  `json:"created_at" db:"created_at"`
	CompletedAt *time.Time `json:"completed_at,omitempty" db:"completed_at"`
}

// CreateBackupRequest is the request to create a backup
type CreateBackupRequest struct {
	IncludesConfig       bool   `json:"includes_config"`
	IncludesCertificates bool   `json:"includes_certificates"`
	IncludesDatabase     bool   `json:"includes_database"`
	Description          string `json:"description,omitempty"`
}

// RestoreRequest is the request to restore from a backup
type RestoreRequest struct {
	BackupID string `json:"backup_id"`

	// What to restore (default: all that were backed up)
	RestoreConfig       *bool `json:"restore_config,omitempty"`
	RestoreCertificates *bool `json:"restore_certificates,omitempty"`
	RestoreDatabase     *bool `json:"restore_database,omitempty"`
}

// BackupListResponse is the paginated list of backups
type BackupListResponse struct {
	Data       []Backup `json:"data"`
	Total      int      `json:"total"`
	Page       int      `json:"page"`
	PerPage    int      `json:"per_page"`
	TotalPages int      `json:"total_pages"`
}

// BackupStats represents backup statistics
type BackupStats struct {
	TotalBackups     int        `json:"total_backups"`
	TotalSize        int64      `json:"total_size"`
	LastBackup       *time.Time `json:"last_backup,omitempty"`
	LastSuccessful   *time.Time `json:"last_successful,omitempty"`
	ScheduledEnabled bool       `json:"scheduled_enabled"`
	ScheduleInterval string     `json:"schedule_interval,omitempty"`
	RetentionDays    int        `json:"retention_days"`
}

// BackupContents represents the contents of a backup for preview
type BackupContents struct {
	BackupID string `json:"backup_id"`

	// Config files
	ConfigFiles []string `json:"config_files,omitempty"`

	// Certificates
	Certificates []CertificateInfo `json:"certificates,omitempty"`

	// Database tables and counts
	DatabaseTables []TableInfo `json:"database_tables,omitempty"`
}

// CertificateInfo represents certificate info in backup
type CertificateInfo struct {
	Domain    string    `json:"domain"`
	ExpiresAt time.Time `json:"expires_at"`
	Type      string    `json:"type"`
}

// TableInfo represents database table info in backup
type TableInfo struct {
	TableName string `json:"table_name"`
	RowCount  int    `json:"row_count"`
}

// RestoreProgress represents the progress of a restore operation
type RestoreProgress struct {
	BackupID     string     `json:"backup_id"`
	Status       string     `json:"status"` // in_progress, completed, failed
	CurrentStep  string     `json:"current_step"`
	TotalSteps   int        `json:"total_steps"`
	CurrentStepN int        `json:"current_step_n"`
	Progress     float64    `json:"progress"` // 0-100
	StartedAt    time.Time  `json:"started_at"`
	CompletedAt  *time.Time `json:"completed_at,omitempty"`
	ErrorMessage string     `json:"error_message,omitempty"`
}

// RestoreResult represents the detailed result of a restore operation (Issue #28 fix)
type RestoreResult struct {
	Status           string `json:"status"` // "success", "partial", "failed"
	Message          string `json:"message"`
	IsPartialRestore bool   `json:"is_partial_restore"`

	// Database restore
	DatabaseRestored bool   `json:"database_restored"`
	DatabaseError    string `json:"database_error,omitempty"`

	// Config regeneration results
	ProxyHostsTotal   int      `json:"proxy_hosts_total"`
	ProxyHostsSuccess int      `json:"proxy_hosts_success"`
	ProxyHostsFailed  []string `json:"proxy_hosts_failed,omitempty"`

	RedirectHostsTotal   int      `json:"redirect_hosts_total"`
	RedirectHostsSuccess int      `json:"redirect_hosts_success"`
	RedirectHostsFailed  []string `json:"redirect_hosts_failed,omitempty"`

	// Nginx status
	NginxConfigValid bool   `json:"nginx_config_valid"`
	NginxConfigError string `json:"nginx_config_error,omitempty"`
	NginxReloaded    bool   `json:"nginx_reloaded"`
	NginxReloadError string `json:"nginx_reload_error,omitempty"`

	// File restoration
	FilesRestored int      `json:"files_restored"`
	FileErrors    []string `json:"file_errors,omitempty"`

	// DNSEntries is what the restore audit records about domain entries
	// (#320): the names the restored access lists use and which of them need
	// review, read back after the import. The API response leaves it out.
	DNSEntries DNSRestoreSummary `json:"-"`
}

// NewRestoreResult creates a new RestoreResult with default values
func NewRestoreResult() *RestoreResult {
	return &RestoreResult{
		Status:              "success",
		Message:             "Restore completed successfully",
		IsPartialRestore:    false,
		DatabaseRestored:    false,
		NginxConfigValid:    true,
		NginxReloaded:       false,
		ProxyHostsFailed:    []string{},
		RedirectHostsFailed: []string{},
		FileErrors:          []string{},
	}
}

// DetermineStatus calculates the final status based on results
func (r *RestoreResult) DetermineStatus() {
	// Check for failures
	hasFailures := len(r.ProxyHostsFailed) > 0 ||
		len(r.RedirectHostsFailed) > 0 ||
		!r.NginxConfigValid ||
		!r.NginxReloaded ||
		len(r.FileErrors) > 0

	hasPartialSuccess := r.DatabaseRestored ||
		r.ProxyHostsSuccess > 0 ||
		r.RedirectHostsSuccess > 0

	if !r.DatabaseRestored && !hasPartialSuccess {
		r.Status = "failed"
		r.Message = "Restore failed completely"
	} else if hasFailures {
		r.Status = "partial"
		r.IsPartialRestore = true
		r.Message = "Restore completed with some failures"
	} else {
		r.Status = "success"
		r.Message = "Restore completed successfully"
	}
}

// ExportData represents data for export/import
type ExportData struct {
	Version    string    `json:"version"`
	ExportedAt time.Time `json:"exported_at"`

	// Configuration
	GlobalSettings *GlobalSettingsExport `json:"global_settings,omitempty"`
	SystemSettings *SystemSettingsExport `json:"system_settings,omitempty"`

	// Log Settings (log_settings table) — nil for backups created before
	// this section existed; import keeps existing values when nil.
	LogSettings *LogSettingsExport `json:"log_settings,omitempty"`

	// Proxy hosts with all related data
	ProxyHosts []ProxyHostExport `json:"proxy_hosts,omitempty"`

	// Log rules of the proxy hosts that have some (#347). nil in backups
	// made before they existed; then every restored host stores every line.
	HostLogRules []HostLogRulesExport `json:"host_log_rules,omitempty"`

	// Maintenance mode of the hosts that have it set (#419). nil in older
	// backups; then every restored host is out of maintenance.
	HostMaintenance []HostMaintenanceExport `json:"host_maintenance,omitempty"`
	// The outage alert switch of the hosts that have it set.
	HostMonitor []HostMonitorExport `json:"host_monitor,omitempty"`
	// The shared maintenance page (#419). Absent in older backups: a restore
	// of one leaves the current page alone. Present with html "", the restore
	// goes back to the built-in page.
	MaintenancePage *MaintenancePageExport `json:"maintenance_page,omitempty"`

	// DNS Providers
	DNSProviders []DNSProviderExport `json:"dns_providers,omitempty"`

	// Access Lists
	AccessLists []AccessListExport `json:"access_lists,omitempty"`

	// Auth Providers (#179)
	AuthProviders []AuthProviderExport `json:"auth_providers,omitempty"`

	// Redirect Hosts
	RedirectHosts []RedirectHostExport `json:"redirect_hosts,omitempty"`

	// Certificates
	Certificates []CertificateExport `json:"certificates,omitempty"`

	// WAF Rule Exclusions
	WAFExclusions []WAFExclusionExport `json:"waf_exclusions,omitempty"`

	// Security: Banned IPs
	BannedIPs []BannedIPExport `json:"banned_ips,omitempty"`

	// Security: URI Blocks (per proxy host)
	URIBlocks []URIBlockExport `json:"uri_blocks,omitempty"`

	// Security: Global URI Blocks
	GlobalURIBlock        *GlobalURIBlockExport        `json:"global_uri_block,omitempty"`
	GlobalGeoRestriction  *GlobalGeoRestrictionExport  `json:"global_geo_restriction,omitempty"`
	GlobalBotFilter       *GlobalBotFilterExport       `json:"global_bot_filter,omitempty"`
	GlobalSecurityHeaders *GlobalSecurityHeadersExport `json:"global_security_headers,omitempty"`
	GlobalCloudProviders  *GlobalCloudProvidersExport  `json:"global_cloud_providers,omitempty"`
	GlobalRateLimit       *GlobalRateLimitExport       `json:"global_rate_limit,omitempty"`
	GlobalFail2ban        *GlobalFail2banExport        `json:"global_fail2ban,omitempty"`
	GlobalWAF             *GlobalWAFExport             `json:"global_waf,omitempty"`
	CloudflareTunnel      *CloudflareTunnelExport      `json:"cloudflare_tunnel,omitempty"`

	// Custom error pages (#335). Absent in older backups: a restore of one
	// leaves the current pages alone. Present, it replaces them.
	CustomErrorPages []CustomErrorPageExport `json:"custom_error_pages"`

	// Notification channels. Absent in backups made before v2.75.4: a restore
	// of one leaves the current channels alone. Present, it replaces them.
	NotificationChannels []NotificationChannelExport `json:"notification_channels"`

	// Roles (#222). Assignments are deliberately NOT exported — see RoleExport.
	Roles []RoleExport `json:"roles,omitempty"`

	// SSO providers (#227). Identity links are NOT exported: they point at user
	// accounts, which this backup deliberately excludes, so a restored provider
	// starts with nobody linked and re-links on the next sign-in.
	SSOProviders []SSOProviderExport `json:"sso_providers,omitempty"`

	// Cloud Providers
	CloudProviders []CloudProviderExport `json:"cloud_providers,omitempty"`

	// Exploit Block Rules
	ExploitBlockRules []ExploitBlockRuleExport `json:"exploit_block_rules,omitempty"`

	// Global WAF Rule Exclusions
	GlobalWAFExclusions []GlobalWAFExclusionExport `json:"global_waf_exclusions,omitempty"`

	// Global Exploit Rule Exclusions
	GlobalExploitExclusions []GlobalExploitExclusionExport `json:"global_exploit_exclusions,omitempty"`

	// Host Exploit Rule Exclusions
	HostExploitExclusions []HostExploitExclusionExport `json:"host_exploit_exclusions,omitempty"`

	// Global Challenge Config (CAPTCHA)
	GlobalChallengeConfig *ChallengeConfigExport `json:"global_challenge_config,omitempty"`

	// Filter Subscriptions
	FilterSubscriptions []FilterSubscriptionExport `json:"filter_subscriptions,omitempty"`

	// DDNS Records (#154)
	DDNSRecords []DDNSRecordExport `json:"ddns_records,omitempty"`

	// Domain entry state (#320) for the names the exported access lists use.
	// Only what keeps a restored name closed until an operator has looked at
	// it travels: review flag and reason, pinned CNAME target, last published
	// addresses. nil in backups made before domain entries existed.
	DNSEntryStates []DNSEntryStateExport `json:"dns_entry_states,omitempty"`
}

// HostMaintenanceExport is a proxy host's maintenance mode (#419).
type HostMaintenanceExport struct {
	ProxyHostID string `json:"proxy_host_id"`
	Enabled     bool   `json:"enabled"`
	HTML        string `json:"html,omitempty"`
}

// HostMonitorExport is a host's outage alert switch.
type HostMonitorExport struct {
	ProxyHostID string `json:"proxy_host_id"`
	Alerts      bool   `json:"alerts"`
}

// MaintenancePageExport is the shared maintenance page (#419).
type MaintenancePageExport struct {
	HTML string `json:"html"`
}

// HostLogRulesExport is a proxy host's log rules (#347): the access log lines
// it does not store.
type HostLogRulesExport struct {
	ProxyHostID  string   `json:"proxy_host_id"`
	SkipAll      bool     `json:"skip_all"`
	SkipStatuses []string `json:"skip_statuses,omitempty"`
	SkipMethods  []string `json:"skip_methods,omitempty"`
	SkipPaths    []string `json:"skip_paths,omitempty"`
}

// DDNSRecordExport represents a DDNS record for export (#154)
type DDNSRecordExport struct {
	ID            string     `json:"id"`
	Hostname      string     `json:"hostname"`
	DNSProviderID string     `json:"dns_provider_id"`
	RecordType    string     `json:"record_type"`
	Proxied       bool       `json:"proxied"`
	TTL           int        `json:"ttl"`
	Enabled       bool       `json:"enabled"`
	LastIP        string     `json:"last_ip,omitempty"`
	LastSyncedAt  *time.Time `json:"last_synced_at,omitempty"`
	LastStatus    string     `json:"last_status,omitempty"`
	LastError     string     `json:"last_error,omitempty"`
	// ProxyHostID links a managed record to its proxy host (#157). On import it is
	// remapped via proxyHostIDMap; records whose host wasn't imported are skipped.
	ProxyHostID *string `json:"proxy_host_id,omitempty"`
}

// GlobalSettingsExport represents global settings for export
type GlobalSettingsExport struct {
	// Worker settings
	WorkerProcesses    int  `json:"worker_processes"`
	WorkerConnections  int  `json:"worker_connections"`
	WorkerRlimitNofile *int `json:"worker_rlimit_nofile,omitempty"`
	// Absent from a backup taken before v2.66.0: the restored row keeps it unset.
	WorkerShutdownTimeout *int `json:"worker_shutdown_timeout,omitempty"`
	// The direct IP access action nginx enforces (#413). Absent from older
	// backups, which carried only the system_settings copy: the restored row
	// then keeps its current value.
	DirectIPAccessAction string `json:"direct_ip_access_action,omitempty"`

	// Event settings
	MultiAccept bool `json:"multi_accept"`
	UseEpoll    bool `json:"use_epoll"`

	// HTTP settings
	Sendfile          bool `json:"sendfile"`
	TCPNopush         bool `json:"tcp_nopush"`
	TCPNodelay        bool `json:"tcp_nodelay"`
	KeepaliveTimeout  int  `json:"keepalive_timeout"`
	KeepaliveRequests int  `json:"keepalive_requests"`
	TypesHashMaxSize  int  `json:"types_hash_max_size"`
	ServerTokens      bool `json:"server_tokens"`

	// Buffer settings
	ClientBodyBufferSize     string `json:"client_body_buffer_size"`
	ClientHeaderBufferSize   string `json:"client_header_buffer_size"`
	ClientMaxBodySize        string `json:"client_max_body_size"`
	LargeClientHeaderBuffers string `json:"large_client_header_buffers"`

	// Timeout settings
	ClientBodyTimeout   int `json:"client_body_timeout"`
	ClientHeaderTimeout int `json:"client_header_timeout"`
	SendTimeout         int `json:"send_timeout"`
	ProxyConnectTimeout int `json:"proxy_connect_timeout"`
	ProxySendTimeout    int `json:"proxy_send_timeout"`
	ProxyReadTimeout    int `json:"proxy_read_timeout"`

	// Gzip settings
	GzipEnabled     bool   `json:"gzip_enabled"`
	GzipVary        bool   `json:"gzip_vary"`
	GzipProxied     string `json:"gzip_proxied"`
	GzipCompLevel   int    `json:"gzip_comp_level"`
	GzipBuffers     string `json:"gzip_buffers"`
	GzipHTTPVersion string `json:"gzip_http_version"`
	GzipMinLength   int    `json:"gzip_min_length"`
	GzipTypes       string `json:"gzip_types"`

	// SSL/TLS settings
	SSLProtocols           string `json:"ssl_protocols"`
	SSLCiphers             string `json:"ssl_ciphers"`
	SSLPreferServerCiphers bool   `json:"ssl_prefer_server_ciphers"`
	SSLSessionCache        string `json:"ssl_session_cache"`
	SSLSessionTimeout      string `json:"ssl_session_timeout"`
	SSLSessionTickets      bool   `json:"ssl_session_tickets"`
	SSLStapling            bool   `json:"ssl_stapling"`
	SSLStaplingVerify      bool   `json:"ssl_stapling_verify"`
	SSLECDHCurve           string `json:"ssl_ecdh_curve"`

	// Logging settings
	AccessLogEnabled    bool   `json:"access_log_enabled"`
	AccessLogStripQuery bool   `json:"access_log_strip_query"`
	ErrorLogLevel       string `json:"error_log_level"`

	// Resolver settings
	Resolver        string `json:"resolver,omitempty"`
	ResolverTimeout string `json:"resolver_timeout,omitempty"`

	// Custom config
	CustomHTTPConfig   string `json:"custom_http_config,omitempty"`
	CustomStreamConfig string `json:"custom_stream_config,omitempty"`

	// IPv6 settings
	EnableIPv6 *bool `json:"enable_ipv6,omitempty"` // pointer for old backup compatibility (nil = default true)

	GlobalTuningExport
}

// GlobalTuningExport holds the global settings that backups made before
// v2.75.4 lack. A field that is absent keeps the value the installation has.
type GlobalTuningExport struct {
	// Compression
	BrotliEnabled   *bool   `json:"brotli_enabled,omitempty"`
	BrotliStatic    *bool   `json:"brotli_static,omitempty"`
	BrotliCompLevel *int    `json:"brotli_comp_level,omitempty"`
	BrotliMinLength *int    `json:"brotli_min_length,omitempty"`
	BrotliTypes     *string `json:"brotli_types,omitempty"`

	// Proxy buffers
	ProxyBufferSize        *string `json:"proxy_buffer_size,omitempty"`
	ProxyBuffers           *string `json:"proxy_buffers,omitempty"`
	ProxyBusyBuffersSize   *string `json:"proxy_busy_buffers_size,omitempty"`
	ProxyMaxTempFileSize   *string `json:"proxy_max_temp_file_size,omitempty"`
	ProxyTempFileWriteSize *string `json:"proxy_temp_file_write_size,omitempty"`
	ProxyBuffering         *string `json:"proxy_buffering,omitempty"`
	ProxyRequestBuffering  *string `json:"proxy_request_buffering,omitempty"`

	// Open file cache
	OpenFileCacheEnabled  *bool   `json:"open_file_cache_enabled,omitempty"`
	OpenFileCacheMax      *int    `json:"open_file_cache_max,omitempty"`
	OpenFileCacheInactive *string `json:"open_file_cache_inactive,omitempty"`
	OpenFileCacheValid    *string `json:"open_file_cache_valid,omitempty"`
	OpenFileCacheMinUses  *int    `json:"open_file_cache_min_uses,omitempty"`
	OpenFileCacheErrors   *bool   `json:"open_file_cache_errors,omitempty"`

	// DDoS protection
	LimitConnEnabled        *bool   `json:"limit_conn_enabled,omitempty"`
	LimitConnZoneSize       *string `json:"limit_conn_zone_size,omitempty"`
	LimitConnPerIP          *int    `json:"limit_conn_per_ip,omitempty"`
	LimitReqEnabled         *bool   `json:"limit_req_enabled,omitempty"`
	LimitReqZoneSize        *string `json:"limit_req_zone_size,omitempty"`
	LimitReqRate            *int    `json:"limit_req_rate,omitempty"`
	LimitReqBurst           *int    `json:"limit_req_burst,omitempty"`
	ResetTimedoutConnection *bool   `json:"reset_timedout_connection,omitempty"`
	LimitRate               *int    `json:"limit_rate,omitempty"`
	LimitRateAfter          *string `json:"limit_rate_after,omitempty"`
}

// ProxyHostData represents proxy host data for export
type ProxyHostData struct {
	ID                        string                 `json:"id"`
	ProxyType                 string                 `json:"proxy_type,omitempty"`
	DomainNames               []string               `json:"domain_names"`
	Tags                      []string               `json:"tags"`
	ForwardScheme             string                 `json:"forward_scheme"`
	ForwardHost               string                 `json:"forward_host"`
	ForwardContainerName      *string                `json:"forward_container_name,omitempty"`
	ForwardContainerNetwork   *string                `json:"forward_container_network,omitempty"`
	ForwardPort               int                    `json:"forward_port"`
	StreamListenHost          string                 `json:"stream_listen_host,omitempty"`
	StreamListenPort          int                    `json:"stream_listen_port,omitempty"`
	StreamProtocol            string                 `json:"stream_protocol,omitempty"`
	StreamSSLPreread          bool                   `json:"stream_ssl_preread,omitempty"`
	StreamAcceptProxyProtocol bool                   `json:"stream_accept_proxy_protocol,omitempty"`
	StreamSendProxyProtocol   bool                   `json:"stream_send_proxy_protocol,omitempty"`
	StreamProxyConnectTimeout int                    `json:"stream_proxy_connect_timeout,omitempty"`
	StreamProxyTimeout        int                    `json:"stream_proxy_timeout,omitempty"`
	SSLEnabled                bool                   `json:"ssl_enabled"`
	SSLForceHTTPS             bool                   `json:"ssl_force_https"`
	SSLHTTP2                  bool                   `json:"ssl_http2"`
	SSLHTTP3                  bool                   `json:"ssl_http3"`
	CertificateID             string                 `json:"certificate_id,omitempty"`
	AllowWebsocketUpgrade     bool                   `json:"allow_websocket_upgrade"`
	CacheEnabled              bool                   `json:"cache_enabled"`
	CacheStaticOnly           bool                   `json:"cache_static_only"`
	CacheTTL                  string                 `json:"cache_ttl"`
	BlockExploits             bool                   `json:"block_exploits"`
	BlockExploitsExceptions   string                 `json:"block_exploits_exceptions,omitempty"`
	CustomLocations           []interface{}          `json:"custom_locations,omitempty"`
	AdvancedConfig            string                 `json:"advanced_config,omitempty"`
	WAFEnabled                bool                   `json:"waf_enabled"`
	WAFMode                   string                 `json:"waf_mode,omitempty"`
	WAFParanoiaLevel          int                    `json:"waf_paranoia_level"`
	WAFAnomalyThreshold       int                    `json:"waf_anomaly_threshold"`
	WAFUseGlobal              bool                   `json:"waf_use_global"`
	AccessListID              string                 `json:"access_list_id,omitempty"`
	Enabled                   bool                   `json:"enabled"`
	IsFavorite                bool                   `json:"is_favorite"`
	RateLimitEnabled          bool                   `json:"rate_limit_enabled"`
	Fail2banEnabled           bool                   `json:"fail2ban_enabled"`
	BotFilterEnabled          bool                   `json:"bot_filter_enabled"`
	SecurityHeadersEnabled    bool                   `json:"security_headers_enabled"`
	ProxyConnectTimeout       int                    `json:"proxy_connect_timeout"`
	ProxySendTimeout          int                    `json:"proxy_send_timeout"`
	ProxyReadTimeout          int                    `json:"proxy_read_timeout"`
	ProxyBuffering            string                 `json:"proxy_buffering,omitempty"`
	ProxyRequestBuffering     string                 `json:"proxy_request_buffering,omitempty"`
	ClientMaxBodySize         string                 `json:"client_max_body_size,omitempty"`
	ProxyMaxTempFileSize      string                 `json:"proxy_max_temp_file_size,omitempty"`
	DDNSEnabled               bool                   `json:"ddns_enabled,omitempty"`
	DDNSProviderID            string                 `json:"ddns_provider_id,omitempty"`
	DDNSProxied               bool                   `json:"ddns_proxied,omitempty"`
	AuthProviderID            string                 `json:"auth_provider_id,omitempty"`
	AuthBypassPaths           []string               `json:"auth_bypass_paths,omitempty"`
	Meta                      map[string]interface{} `json:"meta,omitempty"`
}

// ProxyHostExport represents a proxy host with related configs for export
type ProxyHostExport struct {
	ProxyHost       ProxyHostData          `json:"proxy_host"`
	RateLimit       *RateLimitExport       `json:"rate_limit,omitempty"`
	Fail2ban        *Fail2banExport        `json:"fail2ban,omitempty"`
	BotFilter       *BotFilterExport       `json:"bot_filter,omitempty"`
	SecurityHeaders *SecurityHeadersExport `json:"security_headers,omitempty"`
	GeoRestriction  *GeoRestrictionExport  `json:"geo_restriction,omitempty"`
	Upstream        *UpstreamExport        `json:"upstream,omitempty"`
	ChallengeConfig *ChallengeConfigExport `json:"challenge_config,omitempty"`
}

// RateLimitExport represents rate limit config for export
type RateLimitExport struct {
	Enabled           bool   `json:"enabled"`
	RequestsPerSecond int    `json:"requests_per_second"`
	BurstSize         int    `json:"burst_size"`
	ZoneSize          string `json:"zone_size"`
	LimitBy           string `json:"limit_by"`
	LimitResponse     int    `json:"limit_response"`
	WhitelistIPs      string `json:"whitelist_ips,omitempty"`
	DisableGlobal     bool   `json:"disable_global"`

	// WhitelistHostnames are the domain names of the exceptions (#320). A
	// backup without them restores the list without names.
	WhitelistHostnames []string `json:"whitelist_hostnames,omitempty"`
}

// Fail2banExport represents fail2ban config for export
type Fail2banExport struct {
	Enabled    bool   `json:"enabled"`
	MaxRetries int    `json:"max_retries"`
	FindTime   int    `json:"find_time"`
	BanTime    int    `json:"ban_time"`
	FailCodes  string `json:"fail_codes"`
	Action     string `json:"action"`
	// UseGlobal is a pointer because backups made before it existed lack it,
	// and the import then decides from the values (Fail2banValuesAreDefaults).
	UseGlobal *bool `json:"use_global,omitempty"`
}

// BotFilterExport represents bot filter config for export
type BotFilterExport struct {
	Enabled                bool   `json:"enabled"`
	BlockBadBots           bool   `json:"block_bad_bots"`
	BlockAIBots            bool   `json:"block_ai_bots"`
	AllowSearchEngines     bool   `json:"allow_search_engines"`
	BlockSuspiciousClients bool   `json:"block_suspicious_clients"`
	CustomBlockedAgents    string `json:"custom_blocked_agents,omitempty"`
	CustomAllowedAgents    string `json:"custom_allowed_agents,omitempty"`
	ChallengeSuspicious    bool   `json:"challenge_suspicious"`
	DisableGlobal          bool   `json:"disable_global"`
}

// GlobalBotFilterExport represents the singleton global bot-filter default (#198).
type GlobalBotFilterExport struct {
	Enabled                bool   `json:"enabled"`
	BlockBadBots           bool   `json:"block_bad_bots"`
	BlockAIBots            bool   `json:"block_ai_bots"`
	AllowSearchEngines     bool   `json:"allow_search_engines"`
	BlockSuspiciousClients bool   `json:"block_suspicious_clients"`
	CustomBlockedAgents    string `json:"custom_blocked_agents,omitempty"`
	CustomAllowedAgents    string `json:"custom_allowed_agents,omitempty"`
	ChallengeSuspicious    bool   `json:"challenge_suspicious"`
}

// SecurityHeadersExport represents security headers config for export
type SecurityHeadersExport struct {
	Enabled               bool                   `json:"enabled"`
	HSTSEnabled           bool                   `json:"hsts_enabled"`
	HSTSMaxAge            int                    `json:"hsts_max_age"`
	HSTSIncludeSubdomains bool                   `json:"hsts_include_subdomains"`
	HSTSPreload           bool                   `json:"hsts_preload"`
	XFrameOptions         string                 `json:"x_frame_options"`
	XContentTypeOptions   bool                   `json:"x_content_type_options"`
	XXSSProtection        bool                   `json:"x_xss_protection"`
	ReferrerPolicy        string                 `json:"referrer_policy"`
	ContentSecurityPolicy string                 `json:"content_security_policy,omitempty"`
	PermissionsPolicy     string                 `json:"permissions_policy,omitempty"`
	CustomHeaders         map[string]interface{} `json:"custom_headers,omitempty"`
	DisableGlobal         bool                   `json:"disable_global"`
}

// GlobalSecurityHeadersExport represents the singleton global security-headers default (#198).
type GlobalSecurityHeadersExport struct {
	Enabled               bool                   `json:"enabled"`
	HSTSEnabled           bool                   `json:"hsts_enabled"`
	HSTSMaxAge            int                    `json:"hsts_max_age"`
	HSTSIncludeSubdomains bool                   `json:"hsts_include_subdomains"`
	HSTSPreload           bool                   `json:"hsts_preload"`
	XFrameOptions         string                 `json:"x_frame_options"`
	XContentTypeOptions   bool                   `json:"x_content_type_options"`
	XXSSProtection        bool                   `json:"x_xss_protection"`
	ReferrerPolicy        string                 `json:"referrer_policy"`
	ContentSecurityPolicy string                 `json:"content_security_policy,omitempty"`
	PermissionsPolicy     string                 `json:"permissions_policy,omitempty"`
	CustomHeaders         map[string]interface{} `json:"custom_headers,omitempty"`
}

// GeoRestrictionExport represents geo restriction config for export
type GeoRestrictionExport struct {
	Mode                          string   `json:"mode"`
	Countries                     []string `json:"countries"`
	Enabled                       bool     `json:"enabled"`
	ChallengeMode                 bool     `json:"challenge_mode"`
	AllowPrivateIPs               bool     `json:"allow_private_ips"`
	AllowSearchBots               bool     `json:"allow_search_bots"`
	AllowedIPs                    []string `json:"allowed_ips"`
	BlockedCloudProviders         []string `json:"blocked_cloud_providers"`
	ChallengeCloudProviders       bool     `json:"challenge_cloud_providers"`
	AllowSearchBotsCloudProviders bool     `json:"allow_search_bots_cloud_providers"`
	DisableGlobal                 bool     `json:"disable_global"`
	CloudDisableGlobal            bool     `json:"cloud_disable_global"`

	// AllowedHostnames are the domain names of the priority allow list
	// (#320). A backup without them restores the list without names.
	AllowedHostnames []string `json:"allowed_hostnames,omitempty"`
}

// GlobalCloudProvidersExport represents the singleton global cloud-provider default (#198).
type GlobalCloudProvidersExport struct {
	BlockedProviders []string `json:"blocked_providers"`
	ChallengeMode    bool     `json:"challenge_mode"`
	AllowSearchBots  bool     `json:"allow_search_bots"`
}

// GlobalFail2banExport represents the singleton global jail (#275).
//
// Restoring a backup taken BEFORE this feature existed leaves the field nil,
// and the importer then leaves the live row alone — so a restore does not
// disarm a jail the operator armed. Worth knowing for a feature that bans
// people; it is called out in the release notes.
type GlobalFail2banExport struct {
	Enabled    bool   `json:"enabled"`
	MaxRetries int    `json:"max_retries"`
	FindTime   int    `json:"find_time"`
	BanTime    int    `json:"ban_time"`
	FailCodes  string `json:"fail_codes"`
	Action     string `json:"action"`

	IgnorePrivateIPs    bool `json:"ignore_private_ips"`    // absent in older backups: false, the default
	NoProxyConfirmed    bool `json:"no_proxy_confirmed"`    // absent in older backups: false, the default
	CountBinaryRequests bool `json:"count_binary_requests"` // absent in older backups: false, the default
}

// GlobalRateLimitExport represents the singleton global rate-limit default (#198 slice 5).
type GlobalRateLimitExport struct {
	Enabled           bool   `json:"enabled"`
	RequestsPerSecond int    `json:"requests_per_second"`
	BurstSize         int    `json:"burst_size"`
	ZoneSize          string `json:"zone_size"`
	LimitBy           string `json:"limit_by"`
	LimitResponse     int    `json:"limit_response"`
	WhitelistIPs      string `json:"whitelist_ips,omitempty"`

	// WhitelistHostnames: as RateLimitExport's (#320).
	WhitelistHostnames []string `json:"whitelist_hostnames,omitempty"`
}

// GlobalWAFExport represents the singleton global WAF default (#198 slice 6).
type GlobalWAFExport struct {
	Enabled          bool   `json:"enabled"`
	Mode             string `json:"mode"`
	ParanoiaLevel    int    `json:"paranoia_level"`
	AnomalyThreshold int    `json:"anomaly_threshold"`
}

// CloudflareTunnelExport represents the singleton Cloudflare Tunnel setting
// (Phase 1 token mode). Contains the connector token — backups hold secrets
// at the same trust level as dns_providers credentials.
type CloudflareTunnelExport struct {
	Enabled bool   `json:"enabled"`
	Token   string `json:"token"`
	Mode    string `json:"mode"`
	// Managed mode (#267). Plaintext like the connector token above — the
	// backup's whole point is full restore, and secrets are stored plaintext
	// project-wide (at-rest encryption is a tracked follow-up).
	APIToken               string `json:"api_token,omitempty"`
	CatchallEnabled        bool   `json:"catchall_enabled,omitempty"`
	CatchallAppliedService string `json:"catchall_applied_service,omitempty"`
}

// RoleExport represents one RBAC role and its permission strings (#222).
//
// User accounts and their role assignments are NOT part of a backup: user rows
// carry bcrypt hashes plus totp_secret and backup_codes, and a backup file is
// plaintext. Restoring roles alone also keeps the FK direction safe — import
// clears and re-inserts inside one transaction, and users.role_id references
// roles, so wiping roles while users still point at them would violate the
// constraint. After a restore an administrator re-assigns roles.
//
// Built-in roles are matched by name on import rather than duplicated.
type RoleExport struct {
	Name        string   `json:"name"`
	Description string   `json:"description"`
	IsSuperuser bool     `json:"is_superuser"`
	IsBuiltin   bool     `json:"is_builtin"`
	Permissions []string `json:"permissions"`
}

// SSOProviderExport carries an OIDC provider's configuration (#227).
//
// default_role and the mapped roles travel by NAME, not id: a restore into a
// different install has different role uuids, and a dangling uuid would make the
// provider provision accounts with no role at all.
type SSOProviderExport struct {
	Slug            string `json:"slug"`
	Name            string `json:"name"`
	IssuerURL       string `json:"issuer_url"`
	ClientID        string `json:"client_id"`
	ClientSecret    string `json:"client_secret"`
	Scopes          string `json:"scopes"`
	CallbackBaseURL string `json:"callback_base_url"`
	Enabled         bool   `json:"enabled"`
	AllowJIT        bool   `json:"allow_jit"`
	// Restored as-is. It is a security decision the operator made about a
	// specific provider, so silently dropping it on restore would either
	// re-break their SSO or silently re-enable trust. Absent in backups taken
	// before v2.41.0, where it decodes to false — the safe value. (#248)
	TrustProviderEmail  bool                     `json:"trust_provider_email"`
	AllowedEmailDomains []string                 `json:"allowed_email_domains"`
	AllowedEmails       []string                 `json:"allowed_emails"`
	GroupClaim          string                   `json:"group_claim"`
	RequiredGroup       string                   `json:"required_group"`
	DefaultRoleName     string                   `json:"default_role_name"`
	GroupRoleMappings   []GroupRoleMappingExport `json:"group_role_mappings"`
}

// GroupRoleMappingExport is one IdP-group-to-role rule, by role name.
type GroupRoleMappingExport struct {
	Group    string `json:"group"`
	RoleName string `json:"role_name"`
}

// GlobalGeoRestrictionExport represents the singleton global geo default (#198).
type GlobalGeoRestrictionExport struct {
	Enabled         bool     `json:"enabled"`
	Mode            string   `json:"mode"`
	Countries       []string `json:"countries"`
	AllowedIPs      []string `json:"allowed_ips"`
	AllowPrivateIPs bool     `json:"allow_private_ips"`
	AllowSearchBots bool     `json:"allow_search_bots"`
	ChallengeMode   bool     `json:"challenge_mode"`

	// AllowedHostnames: as GeoRestrictionExport's (#320).
	AllowedHostnames []string `json:"allowed_hostnames,omitempty"`
}

// UpstreamExport represents upstream config for export
type UpstreamExport struct {
	Name                      string        `json:"name"`
	Scheme                    string        `json:"scheme,omitempty"` // "http" (default) or "https"
	Servers                   []interface{} `json:"servers"`
	LoadBalance               string        `json:"load_balance"`
	HealthCheckEnabled        bool          `json:"health_check_enabled"`
	HealthCheckInterval       int           `json:"health_check_interval"`
	HealthCheckTimeout        int           `json:"health_check_timeout"`
	HealthCheckPath           string        `json:"health_check_path"`
	HealthCheckExpectedStatus int           `json:"health_check_expected_status"`
	Keepalive                 int           `json:"keepalive"`
}

// DNSProviderExport represents a DNS provider for export
type DNSProviderExport struct {
	ID          string                 `json:"id"`
	Name        string                 `json:"name"`
	Type        string                 `json:"type"`
	Credentials map[string]interface{} `json:"credentials,omitempty"`
	IsDefault   bool                   `json:"is_default"`
}

// AccessListData represents access list data for export
type AccessListData struct {
	ID          string               `json:"id"`
	Name        string               `json:"name"`
	Description string               `json:"description,omitempty"`
	SatisfyAny  bool                 `json:"satisfy_any"`
	PassAuth    bool                 `json:"pass_auth"`
	Items       []AccessListItemData `json:"items,omitempty"`

	// AuthUsers are the basic auth accounts with their SHA-512 crypt hashes
	// (#387). A backup without them restores a list with none.
	AuthUsers []AccessListAuthUserData `json:"auth_users,omitempty"`
}

// AccessListAuthUserData is a basic auth account of an access list for export.
type AccessListAuthUserData struct {
	Username     string `json:"username"`
	PasswordHash string `json:"password_hash"`
}

// AccessListItemData represents access list item for export
type AccessListItemData struct {
	Directive   string `json:"directive"`
	Address     string `json:"address"`
	Description string `json:"description,omitempty"`
	SortOrder   int    `json:"sort_order"`

	// Hostname is set on a domain row (#320). The row is exported as it is
	// stored, (deny, all, hostname), never as the API's allow row: a version
	// without domain rows then restores it as "deny all" (closed) instead of
	// skipping an allow it cannot read, which would empty a domain-only list
	// and open its hosts.
	Hostname string `json:"hostname,omitempty"`
}

// AccessListExport represents an access list for export
type AccessListExport struct {
	AccessList AccessListData `json:"access_list"`
}

// DNSEntryStateExport is the part of a dns_entry_states row a backup carries
// (#320). The import merges it into the live row and never publishes from it:
// a restored name starts empty and closed, and comes back only on its own
// answers.
type DNSEntryStateExport struct {
	Hostname      string   `json:"hostname"`
	NeedsReview   bool     `json:"needs_review"`
	ReviewReason  string   `json:"review_reason,omitempty"`
	CanonicalName string   `json:"canonical_name,omitempty"`
	LastApplied   []string `json:"last_applied,omitempty"`
}

// DNSRestoreSummary lists, after a restore, the domain names the restored
// lists use (Names) and those of them in needs_review (NeedsReview).
type DNSRestoreSummary struct {
	Names       []string
	NeedsReview []string
}

// AuthProviderExport represents a ForwardAuth provider for export (#179)
type AuthProviderExport struct {
	AuthProvider AuthProviderData `json:"auth_provider"`
}

// AuthProviderData is the exported shape of an auth provider (#179)
type AuthProviderData struct {
	ID          string             `json:"id"`
	Name        string             `json:"name"`
	Type        string             `json:"type"`
	ProviderURL string             `json:"provider_url"`
	Config      AuthProviderConfig `json:"config"`
	TimeoutMs   int                `json:"timeout_ms"`
	Enabled     bool               `json:"enabled"`
	// Docker-container target for the verify endpoint (#181). Nil for manual-URL providers.
	ContainerName    *string `json:"container_name,omitempty"`
	ContainerNetwork *string `json:"container_network,omitempty"`
	ContainerPort    *int    `json:"container_port,omitempty"`
	ContainerScheme  *string `json:"container_scheme,omitempty"`
}

// RedirectHostData represents redirect host data for export
type RedirectHostData struct {
	ID                string                 `json:"id"`
	DomainNames       []string               `json:"domain_names"`
	ForwardScheme     string                 `json:"forward_scheme"`
	ForwardDomainName string                 `json:"forward_domain_name"`
	ForwardPath       string                 `json:"forward_path,omitempty"`
	PreservePath      bool                   `json:"preserve_path"`
	RedirectCode      int                    `json:"redirect_code"`
	SSLEnabled        bool                   `json:"ssl_enabled"`
	CertificateID     string                 `json:"certificate_id,omitempty"`
	SSLForceHTTPS     bool                   `json:"ssl_force_https"`
	Enabled           bool                   `json:"enabled"`
	BlockExploits     bool                   `json:"block_exploits"`
	Meta              map[string]interface{} `json:"meta,omitempty"`
}

// RedirectHostExport represents a redirect host for export
type RedirectHostExport struct {
	RedirectHost RedirectHostData `json:"redirect_host"`
}

// CertificateExport represents a certificate for export
type CertificateExport struct {
	ID                   string     `json:"id"`
	DomainNames          []string   `json:"domain_names"`
	ExpiresAt            *time.Time `json:"expires_at,omitempty"`
	CertificatePath      string     `json:"certificate_path,omitempty"`
	PrivateKeyPath       string     `json:"private_key_path,omitempty"`
	Provider             string     `json:"provider,omitempty"`
	DNSProviderID        string     `json:"dns_provider_id,omitempty"`
	Status               string     `json:"status"`
	AutoRenew            bool       `json:"auto_renew"`
	KeyType              string     `json:"key_type,omitempty"` // absent before 2.67.0: RSA 2048
	CertificatePEM       string     `json:"certificate_pem,omitempty"`
	PrivateKeyPEM        string     `json:"private_key_pem,omitempty"`
	IssuerCertificatePEM string     `json:"issuer_certificate_pem,omitempty"`
}

// WAFExclusionExport represents a WAF rule exclusion for export
type WAFExclusionExport struct {
	ProxyHostID     string `json:"proxy_host_id"`
	RuleID          int    `json:"rule_id"`
	RuleCategory    string `json:"rule_category,omitempty"`
	RuleDescription string `json:"rule_description,omitempty"`
	Reason          string `json:"reason,omitempty"`
	DisabledBy      string `json:"disabled_by,omitempty"`
	// Absent in backups taken before v2.37.0; import defaults it to host,
	// which is what those exclusions were. (#231)
	ScopeType  string `json:"scope_type,omitempty"`
	ScopeValue string `json:"scope_value,omitempty"`
}

// BannedIPExport represents a banned IP for export
type BannedIPExport struct {
	ProxyHostID  string     `json:"proxy_host_id,omitempty"`
	IPAddress    string     `json:"ip_address"`
	Reason       string     `json:"reason,omitempty"`
	FailCount    int        `json:"fail_count"`
	BannedAt     time.Time  `json:"banned_at"`
	ExpiresAt    *time.Time `json:"expires_at,omitempty"`
	IsPermanent  bool       `json:"is_permanent"`
	IsAutoBanned bool       `json:"is_auto_banned"`
}

// URIBlockExport represents URI blocking settings for a proxy host
type URIBlockExport struct {
	ProxyHostID     string        `json:"proxy_host_id"`
	Enabled         bool          `json:"enabled"`
	Rules           []interface{} `json:"rules"`
	ExceptionIPs    []string      `json:"exception_ips"`
	AllowPrivateIPs bool          `json:"allow_private_ips"`

	// ExceptionHostnames are the domain names of the exceptions (#320). A
	// backup without them restores the list without names.
	ExceptionHostnames []string `json:"exception_hostnames,omitempty"`
}

// GlobalURIBlockExport represents global URI blocking settings
type GlobalURIBlockExport struct {
	Enabled         bool          `json:"enabled"`
	Rules           []interface{} `json:"rules"`
	ExceptionIPs    []string      `json:"exception_ips"`
	AllowPrivateIPs bool          `json:"allow_private_ips"`

	// ExceptionHostnames: as URIBlockExport's (#320).
	ExceptionHostnames []string `json:"exception_hostnames,omitempty"`
}

// ChallengeConfigExport represents challenge/CAPTCHA config for export
type ChallengeConfigExport struct {
	Enabled       bool    `json:"enabled"`
	ChallengeType string  `json:"challenge_type"`
	SiteKey       string  `json:"site_key,omitempty"`
	SecretKey     string  `json:"secret_key,omitempty"`
	TokenValidity int     `json:"token_validity"`
	MinScore      float64 `json:"min_score"`
	ApplyTo       string  `json:"apply_to"`
	PageTitle     string  `json:"page_title"`
	PageMessage   string  `json:"page_message"`
	Theme         string  `json:"theme"`
}

// CloudProviderExport represents cloud provider for export
type CloudProviderExport struct {
	ID          string `json:"id"`
	Name        string `json:"name"`
	Slug        string `json:"slug"`
	Description string `json:"description,omitempty"`
	Region      string `json:"region,omitempty"`
	IPRangesURL string `json:"ip_ranges_url,omitempty"`
	Enabled     bool   `json:"enabled"`
}

// ExploitBlockRuleExport represents exploit block rule for export
type ExploitBlockRuleExport struct {
	ID          string `json:"id"`
	Name        string `json:"name"`
	Category    string `json:"category"`
	Pattern     string `json:"pattern"`
	PatternType string `json:"pattern_type"`
	Description string `json:"description,omitempty"`
	Severity    string `json:"severity"`
	Enabled     bool   `json:"enabled"`
	IsBuiltin   bool   `json:"is_builtin"`
}

// GlobalWAFExclusionExport represents global WAF rule exclusion for export
type GlobalWAFExclusionExport struct {
	RuleID          int    `json:"rule_id"`
	RuleCategory    string `json:"rule_category,omitempty"`
	RuleDescription string `json:"rule_description,omitempty"`
	Reason          string `json:"reason,omitempty"`
	DisabledBy      string `json:"disabled_by,omitempty"`
}

// GlobalExploitExclusionExport represents global exploit rule exclusion for export
type GlobalExploitExclusionExport struct {
	RuleID     string  `json:"rule_id"`
	URIPattern *string `json:"uri_pattern,omitempty"`
	Reason     string  `json:"reason,omitempty"`
	DisabledBy string  `json:"disabled_by,omitempty"`
}

// HostExploitExclusionExport represents host-level exploit rule exclusion for export
type HostExploitExclusionExport struct {
	ProxyHostID string  `json:"proxy_host_id"`
	RuleID      string  `json:"rule_id"`
	URIPattern  *string `json:"uri_pattern,omitempty"`
	Reason      string  `json:"reason,omitempty"`
	DisabledBy  string  `json:"disabled_by,omitempty"`
}

// FilterSubscriptionExport represents a filter subscription for export
type FilterSubscriptionExport struct {
	Name              string                                   `json:"name"`
	Description       string                                   `json:"description,omitempty"`
	URL               string                                   `json:"url"`
	Format            string                                   `json:"format"`
	Type              string                                   `json:"type"`
	Enabled           bool                                     `json:"enabled"`
	ExcludePrivateIPs bool                                     `json:"exclude_private_ips"`
	RefreshType       string                                   `json:"refresh_type"`
	RefreshValue      string                                   `json:"refresh_value"`
	Entries           []FilterSubscriptionEntryExport          `json:"entries,omitempty"`
	Exclusions        []string                                 `json:"exclusion_host_ids,omitempty"`
	EntryExclusions   []FilterSubscriptionEntryExclusionExport `json:"entry_exclusions,omitempty"`
}

// FilterSubscriptionEntryExclusionExport represents a filter subscription entry exclusion for export
type FilterSubscriptionEntryExclusionExport struct {
	Value string `json:"value"`
}

// FilterSubscriptionEntryExport represents a filter subscription entry for export
type FilterSubscriptionEntryExport struct {
	Value  string `json:"value"`
	Reason string `json:"reason,omitempty"`
}

// SystemSettingsExport represents system settings for export
type SystemSettingsExport struct {
	// GeoIP Settings
	GeoIPEnabled        bool   `json:"geoip_enabled"`
	GeoIPAutoUpdate     bool   `json:"geoip_auto_update"`
	GeoIPUpdateInterval string `json:"geoip_update_interval"`
	MaxmindAccountID    string `json:"maxmind_account_id,omitempty"`
	MaxmindLicenseKey   string `json:"maxmind_license_key,omitempty"`

	// ACME Settings
	ACMEEnabled         bool   `json:"acme_enabled"`
	ACMEEmail           string `json:"acme_email,omitempty"`
	ACMEStaging         bool   `json:"acme_staging"`
	ACMEAutoRenew       bool   `json:"acme_auto_renew"`
	ACMERenewDaysBefore int    `json:"acme_renew_days_before"`

	// Notification Settings
	NotificationEmail    string `json:"notification_email,omitempty"`
	NotifyCertExpiry     bool   `json:"notify_cert_expiry"`
	NotifyCertExpiryDays int    `json:"notify_cert_expiry_days"`
	NotifySecurityEvents bool   `json:"notify_security_events"`
	NotifyBackupComplete bool   `json:"notify_backup_complete"`

	// Retention Settings
	LogRetentionDays       int    `json:"log_retention_days"`
	StatsRetentionDays     int    `json:"stats_retention_days"`
	BackupRetentionCount   int    `json:"backup_retention_count"`
	AutoBackupEnabled      bool   `json:"auto_backup_enabled"`
	AutoBackupSchedule     string `json:"auto_backup_schedule"`
	AccessLogRetentionDays int    `json:"access_log_retention_days"`
	WAFLogRetentionDays    int    `json:"waf_log_retention_days"`
	ErrorLogRetentionDays  int    `json:"error_log_retention_days"`
	SystemLogRetentionDays int    `json:"system_log_retention_days"`
	AuditLogRetentionDays  int    `json:"audit_log_retention_days"`

	// Raw Log Settings
	RawLogEnabled         bool `json:"raw_log_enabled"`
	RawLogRetentionDays   int  `json:"raw_log_retention_days"`
	RawLogMaxSizeMB       int  `json:"raw_log_max_size_mb"`
	RawLogRotateCount     int  `json:"raw_log_rotate_count"`
	RawLogCompressRotated bool `json:"raw_log_compress_rotated"`

	// Raw log archive. Pointers: a backup made before these columns existed
	// leaves them nil, the import keeps the live values, and nil also marks
	// a backup from before retention-by-days (model.CoerceRawLogImport).
	RawLogArchiveEnabled       *bool `json:"raw_log_archive_enabled,omitempty"`
	RawLogArchiveRetentionDays *int  `json:"raw_log_archive_retention_days,omitempty"`

	// Bot Filter Defaults
	BotFilterDefaultEnabled                bool   `json:"bot_filter_default_enabled"`
	BotFilterDefaultBlockBadBots           bool   `json:"bot_filter_default_block_bad_bots"`
	BotFilterDefaultBlockAIBots            bool   `json:"bot_filter_default_block_ai_bots"`
	BotFilterDefaultAllowSearchEngines     bool   `json:"bot_filter_default_allow_search_engines"`
	BotFilterDefaultBlockSuspiciousClients bool   `json:"bot_filter_default_block_suspicious_clients"`
	BotFilterDefaultChallengeSuspicious    bool   `json:"bot_filter_default_challenge_suspicious"`
	BotFilterDefaultCustomBlockedAgents    string `json:"bot_filter_default_custom_blocked_agents,omitempty"`

	// Bot Lists
	BotListBadBots           string `json:"bot_list_bad_bots,omitempty"`
	BotListAIBots            string `json:"bot_list_ai_bots,omitempty"`
	BotListSearchEngines     string `json:"bot_list_search_engines,omitempty"`
	BotListSuspiciousClients string `json:"bot_list_suspicious_clients,omitempty"`

	// WAF Auto-Ban Settings
	WAFAutoBanEnabled   bool `json:"waf_auto_ban_enabled"`
	WAFAutoBanThreshold int  `json:"waf_auto_ban_threshold"`
	WAFAutoBanWindow    int  `json:"waf_auto_ban_window"`
	WAFAutoBanDuration  int  `json:"waf_auto_ban_duration"`

	// Direct IP Access
	DirectIPAccessAction string `json:"direct_ip_access_action"`

	// System Log Settings
	SystemLogsEnabled bool `json:"system_logs_enabled"`

	// DDNS Settings
	DDNSCheckIntervalMinutes int `json:"ddns_check_interval_minutes"`

	// Security (global trusted IPs / exploit exceptions) and UI/system-log
	// columns. Pointer (or nil-able) types for old backup compatibility:
	// backups created before these fields existed unmarshal to nil, and the
	// import keeps the existing DB values (fresh-install defaults) instead of
	// overwriting them with empty values — overwriting would silently revoke
	// trusted IPs and wipe the default exploit-block exceptions.
	GlobalTrustedIPs              *string `json:"global_trusted_ips,omitempty"`
	GlobalTrustedIPsBypassWAF     *bool   `json:"global_trusted_ips_bypass_waf,omitempty"`
	GlobalBlockExploitsExceptions *string `json:"global_block_exploits_exceptions,omitempty"`

	// Trusted proxies (#278). Pointers for the same reason as the fields
	// above: an older backup leaves them nil and the import must keep the
	// live values rather than resetting who nginx trusts.
	TrustedProxyCIDRs  *string `json:"trusted_proxy_cidrs,omitempty"`
	TrustedProxyPreset *string `json:"trusted_proxy_preset,omitempty"`
	RealIPHeader       *string `json:"real_ip_header,omitempty"`

	// UI Settings
	UIFontFamily        *string `json:"ui_font_family,omitempty"`
	UIErrorPageLanguage *string `json:"ui_error_page_language,omitempty"`

	// The header's instance name (#369); nil in older backups
	InstanceName *string `json:"instance_name,omitempty"`

	// System Log Filters (no omitempty on the arrays: an explicitly empty
	// list is meaningful and must survive the round-trip; nil = old backup)
	SystemLogsLevels          json.RawMessage `json:"system_logs_levels,omitempty"`
	SystemLogsExcludePatterns []string        `json:"system_logs_exclude_patterns"`
	SystemLogsStdoutExcluded  []string        `json:"system_logs_stdout_excluded"`

	// Domain entry tunables (#320), the stored jsonb object. The import keeps
	// the live value when this is nil (a backup made before the column
	// existed) or a JSON null (the 4 bytes "null"). Any other value is read
	// through ParseDNSEntrySettings, so "{}" restores the defaults.
	DNSEntrySettings json.RawMessage `json:"dns_entry_settings,omitempty"`

	// Domain names of the global trusted IPs (#320). Unlike the fields
	// above, a backup without them (nil) restores none: they grant trust,
	// and the backup's global_trusted_ips replace the live ones, so keeping
	// the live names would pair them with addresses they were never saved
	// with. The export always writes the list, [] when empty.
	GlobalTrustedHostnames *[]string `json:"global_trusted_hostnames,omitempty"`
}

// LogSettingsExport represents the log_settings table for export. Only the
// columns the application reads back (LogRepository.GetSettings) are
// round-tripped; system_log_retention_days / enable_docker_logs /
// filter_health_checks exist in the schema but are write-only defaults.
type LogSettingsExport struct {
	RetentionDays      int    `json:"retention_days"`
	MaxLogsPerType     *int64 `json:"max_logs_per_type,omitempty"`
	AutoCleanupEnabled bool   `json:"auto_cleanup_enabled"`
}

// CustomErrorPageExport is a custom error page for export (#335).
type CustomErrorPageExport struct {
	StatusCode int    `json:"status_code"`
	HTML       string `json:"html"`
}

// NotificationChannelExport is a notification channel without its delivery
// record. Config holds the channel's secrets, like the keys and tokens
// elsewhere in the backup.
type NotificationChannelExport struct {
	Name               string            `json:"name"`
	Type               string            `json:"type"`
	Enabled            bool              `json:"enabled"`
	Config             map[string]string `json:"config"`
	Events             []string          `json:"events"`
	DigestEvents       []string          `json:"digest_events"`
	RichFormat         bool              `json:"rich_format"`
	Language           string            `json:"language"`
	DashboardURL       string            `json:"dashboard_url,omitempty"`
	DigestEnabled      bool              `json:"digest_enabled"`
	DigestHour         int               `json:"digest_hour"`
	AllowPrivateTarget bool              `json:"allow_private_target"`
	Template           string            `json:"template,omitempty"`
}
