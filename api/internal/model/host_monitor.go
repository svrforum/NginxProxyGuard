package model

import "time"

// What the host monitor found wrong with a backend.
const (
	HostDownConnect = "backend_connect" // nothing accepts a connection
	HostDownGateway = "backend_gateway" // it does, but every answer lately was a 502 or 504
)

// HostMonitor is what the monitor knows about one host, and whether its
// failures are announced.
type HostMonitor struct {
	ProxyHostID string `json:"proxy_host_id"`
	// Alerts off: the host is not watched, for a machine that is often off.
	Alerts bool `json:"alerts"`
	// Watched: the monitor has settled on a state. UDP hosts, hosts in
	// maintenance and disabled ones are not watched.
	Watched bool       `json:"watched"`
	Down    bool       `json:"down"`
	Reason  string     `json:"reason,omitempty"`
	Since   *time.Time `json:"since,omitempty"` // when the failure was first seen
}

// HostAnswers is what the proxied answers of the last minutes say about a host.
type HostAnswers struct {
	Failing     bool // at least five, every one a 502 or 504
	Good        bool // one was something else
	GoodJustNow bool // and that recently
}

// UpdateHostMonitorRequest switches a host's alerts.
type UpdateHostMonitorRequest struct {
	Alerts *bool `json:"alerts"`
}

// DownHost is a host whose backend does not answer, for the dashboard.
type DownHost struct {
	ProxyHostID string    `json:"proxy_host_id"`
	Domain      string    `json:"domain"`
	Backend     string    `json:"backend,omitempty"` // left out for a role that may not see hosts
	Reason      string    `json:"reason"`
	Since       time.Time `json:"since"`
}

// AttentionCert is a certificate that needs a look: it expires soon, has
// expired, or its last renewal failed.
type AttentionCert struct {
	ID        string     `json:"id"`
	Domain    string     `json:"domain"`
	ExpiresAt *time.Time `json:"expires_at,omitempty"`
	Failed    bool       `json:"failed"` // the last renewal failed
}

// BlockSurge is a last hour with far more blocked requests than usual.
type BlockSurge struct {
	LastHour int64 `json:"last_hour"`
	Usual    int64 `json:"usual"` // the hourly average of the day before
}

// Attention is what the dashboard shows first. All empty means nothing to do.
type Attention struct {
	DownHosts    []DownHost      `json:"down_hosts"`
	Certificates []AttentionCert `json:"certificates"`
	Blocks       *BlockSurge     `json:"blocks,omitempty"`
	BackupFailed *time.Time      `json:"backup_failed,omitempty"`
	// Monitoring: false while the monitor is switched off or has not finished
	// its first round, so "nothing down" is not claimed.
	Monitoring bool `json:"monitoring"`
}
