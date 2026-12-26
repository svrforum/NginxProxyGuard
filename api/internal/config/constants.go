package config

import "time"

// Application version
const AppVersion = "2.79.1"

// Health status constants
const (
	StatusOK         = "ok"
	StatusError      = "error"
	StatusHealthy    = "healthy"
	StatusUnhealthy  = "unhealthy"
	StatusPending    = "pending"
	StatusDisabled   = "disabled"
	StatusDegraded   = "degraded"
	StatusConnecting = "connecting"
	StatusUnknown    = "unknown"
	// StatusLocal is the /health cache status when no REDIS_URL is set and the
	// in-process cache serves instead.
	StatusLocal = "local"
)

// File permission constants
const (
	DefaultDirPermissions  = 0755
	DefaultFilePermissions = 0644
)

// Timeout constants
const (
	HTTPClientTimeout       = 30 * time.Second
	StatsCollectionInterval = 30 * time.Second
	Fail2banTickerInterval  = 30 * time.Second
)

// Certificate constants
const (
	CertDefaultValidityDays    = 365
	CertRenewalThresholdDays   = 30
	CertRenewalCheckInterval   = 24 * time.Hour
)

// WAF and security constants
const (
	WAFAutoBanWindowSeconds  = 300
	WAFRuleCategoryDivisor   = 1000
	MaxWAFRulesLimit         = 10000
	MaxLogLinesDisplay       = 1000
)

// Rate limiting defaults
const (
	DefaultRPS           = 10
	DefaultBurstSize     = 20
	DefaultZoneSize      = "10m"
	DefaultLimitResponse = 429
)

// Proxy host validation constants
const (
	MinParanoiaLevel        = 1
	MaxParanoiaLevel        = 4
	DefaultAnomalyThreshold = 5
)

// Log collection constants
const (
	LogBatchSize         = 100
	LogListMaxLimit      = 1000
	DefaultLogBufferSize = 64 * 1024
	MaxLogBufferSize     = 1024 * 1024
)

// Pagination defaults
const (
	DefaultPageSize = 20
	MaxPageSize     = 100
)

// Handler-specific limits
const (
	DefaultAuditLogLimit   = 50
	DefaultWAFRuleLimit    = 100
	DefaultDashboardLimit  = 100
	MaxDashboardLimit      = 1000
	MaxFilterArraySize     = 100
)

// Security constants
const (
	HSTSMaxAge = 31536000 // 1 year in seconds
)

// Service-specific timeouts
const (
	CPUSamplingDuration     = 500 * time.Millisecond
	NginxReloaderDebounce   = 2 * time.Second
	ContextTimeout          = 30 * time.Second
	NginxTestTimeout        = 60 * time.Second
	NginxReloadTimeout      = NginxTestTimeout // nginx -s reload reads the whole config first, as nginx -t does
)

// Raw log rotation (nginx.Manager.RotateLogs and RotateLogsScheduled). A
// timeout kills the docker CLI, not logrotate inside the nginx container: it
// keeps running there, and the next run reports busy.
const (
	// The hourly and midnight runs wait for the rotation lock, and the first
	// run after an upgrade may compress one large file that predates size
	// cuts (about 35 s for 2.7 GB, longer on slow home hardware).
	NginxLogrotateScheduledTimeout = 10 * time.Minute
	// "Rotate now" answers busy at once instead of queueing behind a run.
	NginxLogrotateManualTimeout = 2 * time.Minute
)

// Reload retry behavior — governs testAndReloadNginxWithRetry.
// Transient errors (docker/network/IO glitches) retry with exponential backoff.
// Non-transient errors (nginx syntax, reload rejection) return immediately.
const (
	ReloadMaxRetries     = 2                      // additional retries after first attempt (total 3 tries)
	ReloadRetryBaseDelay = 500 * time.Millisecond // 500ms, 1s, 2s doubling
)

// Post-reload health verification — runs after a successful nginx reload.
// Failure triggers the Phase 1 rollback mechanism.
const (
	WorkerReadyTimeout = 2 * time.Second
	HealthProbeTimeout = 500 * time.Millisecond
)

// Reload confirmation — governs nginx.Manager.confirmReload.
const (
	// ReloadConfirmTimeout bounds how long a reload waits for nginx to show
	// that it took the new configuration (new workers) or refused it (an
	// [emerg] line). A reload that shows neither is reported as applied.
	ReloadConfirmTimeout = 10 * time.Second
	// ReloadConfirmPoll is how often nginx's processes are read meanwhile.
	ReloadConfirmPoll = 100 * time.Millisecond
)

// GeoIP constants
const (
	MinGeoIPDatabaseSize = 1000000 // 1MB minimum for valid GeoIP database
)

// Redis/cache constants
const (
	RedisMaxRetries       = 5
	RedisRetryBaseSeconds = 1
)

// Log collector constants
const (
	LogCollectorMaxRetries = 3
	LogBufferMultiplier    = 10
)

// Filter subscription constants. One list may use the whole entry total
// (#361): every IP entry goes into one shared nginx geo tree, so the total is
// what costs memory, about 100 MB of nginx memory per 100,000 entries and
// twice that while a reload runs.
const (
	FilterFetchTimeout         = 30 * time.Second
	FilterFetchConnectTimeout  = 5 * time.Second
	FilterMaxResponseSize      = 10 * 1024 * 1024 // 10MB
	FilterMaxTotalEntries      = 100000
	FilterMaxEntriesPerFile    = 100000
	FilterMaxRedirects         = 3
	FilterRefreshCheckInterval = 10 * time.Minute
	FilterCatalogBaseURL       = "https://raw.githubusercontent.com/svrforum/npg-filters/main/"
	FilterCatalogIndexURL      = "https://raw.githubusercontent.com/svrforum/npg-filters/main/index.json"
)

// DDNS constants
const (
	// DDNSCheckInterval is how often the DDNS scheduler re-checks the public IP. (#154)
	DDNSCheckInterval = 5 * time.Minute
	// DDNSProviderDeleteTimeout bounds the provider-side record cleanup that runs
	// while deleting a proxy host. Each record costs a zone lookup + list + delete,
	// so an unreachable provider API must not hold the delete request open for
	// HTTPClientTimeout per domain. (#219)
	DDNSProviderDeleteTimeout = 15 * time.Second
)

// Session/login-attempt housekeeping (#222). AuthService.CleanupSessions had no
// caller before this, so auth_sessions and login_attempts grew without bound.
const (
	SessionCleanupInterval = 6 * time.Hour

	// NotificationDispatchInterval is how often the outbox is drained. Short
	// enough that an alert is not stale, long enough that an idle install is
	// not querying constantly. (#221)
	NotificationDispatchInterval = 30 * time.Second
	// NotificationBatchWindow bounds how long a burst of request-scoped events
	// is held before being summarised into one message.
	NotificationBatchWindow = 5 * time.Minute
)

// Update-check constants (#190). Display + guidance only — NPG never updates itself.
const (
	GitHubLatestReleaseURL = "https://api.github.com/repos/svrforum/NginxProxyGuard/releases/latest"
	UpdateCheckTimeout     = 10 * time.Second
	UpdateCheckCacheTTL    = 1 * time.Hour
	// UpdateForceMinInterval throttles forced re-checks so a settings:read caller
	// can't loop ?force=true and exhaust GitHub's 60/h unauthenticated limit.
	UpdateForceMinInterval = 60 * time.Second
)
