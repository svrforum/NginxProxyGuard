package repository

import (
	"context"
	"fmt"

	"github.com/lib/pq"

	"nginx-proxy-guard/internal/model"
)

// The queries below read, for every proxy host at once, the fields the
// service's 3-state rules (service/global_default_mode.go) decide on, in the
// shape the config path reads them one host at a time: a host without a row
// in a per-host table is a nil entry, as GetByProxyHostID returns nil. They
// decide nothing; the service counts. One query per feature, one row per
// proxy host (the per-host tables are unique on proxy_host_id).

// webHost leaves out TCP/UDP hosts: none of these settings reaches them.
const webHost = `COALESCE(h.proxy_type, 'http') <> 'stream'`

// ListHostWAFFlags returns each proxy host's waf_use_global and waf_enabled.
func (r *ProxyHostRepository) ListHostWAFFlags(ctx context.Context) ([]model.ProxyHost, error) {
	rows, err := r.db.QueryContext(ctx, `SELECT waf_use_global, waf_enabled FROM proxy_hosts h WHERE `+webHost)
	if err != nil {
		return nil, fmt.Errorf("failed to read host WAF flags: %w", err)
	}
	defer rows.Close()
	var out []model.ProxyHost
	for rows.Next() {
		var h model.ProxyHost
		if err := rows.Scan(&h.WAFUseGlobal, &h.WAFEnabled); err != nil {
			return nil, err
		}
		out = append(out, h)
	}
	return out, rows.Err()
}

// hostToggleTables are the per-host tables with enabled + disable_global.
// Only these literals reach the query text.
var hostToggleTables = map[string]bool{
	"geo_restrictions": true,
	"bot_filters":      true,
	"rate_limits":      true,
	"security_headers": true,
}

// HostToggle is one proxy host's row in a per-host settings table, or nil
// when it has none.
type HostToggle struct {
	Enabled       bool
	DisableGlobal bool
}

// ListHostToggles returns, for every proxy host, its enabled/disable_global
// pair in table, or nil where the host has no row there.
func (r *ProxyHostRepository) ListHostToggles(ctx context.Context, table string) ([]*HostToggle, error) {
	if !hostToggleTables[table] {
		return nil, fmt.Errorf("no per-host settings table %q", table)
	}
	rows, err := r.db.QueryContext(ctx, `
		SELECT t.proxy_host_id IS NOT NULL, COALESCE(t.enabled, false), COALESCE(t.disable_global, false)
		FROM proxy_hosts h LEFT JOIN `+table+` t ON t.proxy_host_id = h.id
		WHERE `+webHost)
	if err != nil {
		return nil, fmt.Errorf("failed to read host %s: %w", table, err)
	}
	defer rows.Close()
	var out []*HostToggle
	for rows.Next() {
		var hasRow bool
		var t HostToggle
		if err := rows.Scan(&hasRow, &t.Enabled, &t.DisableGlobal); err != nil {
			return nil, err
		}
		if hasRow {
			out = append(out, &t)
		} else {
			out = append(out, nil)
		}
	}
	return out, rows.Err()
}

// ListHostCloudProviderSettings returns each proxy host's cloud blocking
// fields as GetCloudProviderBlockingSettings reads them: a host without a
// geo_restrictions row blocks nothing and has not opted out.
func (r *ProxyHostRepository) ListHostCloudProviderSettings(ctx context.Context) ([]*CloudProviderBlockingSettings, error) {
	rows, err := r.db.QueryContext(ctx, `
		SELECT COALESCE(g.blocked_cloud_providers, '{}'), COALESCE(g.cloud_disable_global, false)
		FROM proxy_hosts h LEFT JOIN geo_restrictions g ON g.proxy_host_id = h.id
		WHERE `+webHost)
	if err != nil {
		return nil, fmt.Errorf("failed to read host cloud provider settings: %w", err)
	}
	defer rows.Close()
	var out []*CloudProviderBlockingSettings
	for rows.Next() {
		s := &CloudProviderBlockingSettings{}
		if err := rows.Scan(pq.Array(&s.BlockedProviders), &s.CloudDisableGlobal); err != nil {
			return nil, err
		}
		out = append(out, s)
	}
	return out, rows.Err()
}
