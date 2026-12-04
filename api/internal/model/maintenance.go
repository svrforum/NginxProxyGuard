package model

import "time"

// HostMaintenance is a host's maintenance mode (#419). While it is on, nginx
// answers every request with 503 and a maintenance page instead of passing it
// to the backend. ACME HTTP-01 challenges still get through, so a certificate
// can renew during a long maintenance, and so do the global trusted IPs and
// domains, so the operator can check the site before switching it back.
type HostMaintenance struct {
	ProxyHostID string `json:"proxy_host_id"`
	Enabled     bool   `json:"enabled"`
	// HTML is this host's own page; empty uses the shared maintenance page,
	// or the built-in one when there is none.
	HTML      string     `json:"html"`
	UpdatedAt *time.Time `json:"updated_at,omitempty"`
}

// UpdateHostMaintenanceRequest is a partial update: an absent field keeps
// the stored value, and html "" goes back to the shared page.
type UpdateHostMaintenanceRequest struct {
	Enabled *bool   `json:"enabled,omitempty"`
	HTML    *string `json:"html,omitempty"`
}

// MaintenancePage is the operator's page for every host in maintenance that
// has none of its own.
type MaintenancePage struct {
	HTML      string    `json:"html"`
	UpdatedAt time.Time `json:"updated_at"`
}

// MaintenanceRetryAfterSeconds is sent as Retry-After with the page.
const MaintenanceRetryAfterSeconds = 3600

// ValidateHostMaintenanceHTML checks a host's own page. Empty is allowed: it
// means the shared page. Otherwise the rules are the custom error pages'.
func ValidateHostMaintenanceHTML(html string) error {
	if html == "" {
		return nil
	}
	return ValidateCustomErrorPageHTML(html)
}
