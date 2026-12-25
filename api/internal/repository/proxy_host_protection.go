package repository

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"

	"github.com/lib/pq"

	"nginx-proxy-guard/internal/model"
)

// WAFSince returns, by host id, since when the WAF of a host runs with the
// values it has now. For a host that follows the default for all hosts that is
// the later of two days: when it began to follow, and when the default last
// changed.
func (r *ProxyHostRepository) WAFSince(ctx context.Context, ids []string) (map[string]time.Time, error) {
	rows, err := r.db.QueryContext(ctx, `
		SELECT id, GREATEST(waf_since, CASE WHEN waf_use_global THEN (SELECT waf_since FROM global_waf LIMIT 1) END)
		FROM proxy_hosts WHERE id = ANY($1::uuid[])`, pq.Array(ids))
	if err != nil {
		return nil, fmt.Errorf("failed to read since when the WAF runs: %w", err)
	}
	defer rows.Close()
	out := make(map[string]time.Time, len(ids))
	for rows.Next() {
		var id string
		var t time.Time
		if err := rows.Scan(&id, &t); err != nil {
			return nil, err
		}
		out[id] = t
	}
	return out, rows.Err()
}

// RecordedForAWeek returns which of ids have run with the values they have now
// for one week to two, the longest first. A host that ran with them already when
// waf_since was added (waf_since_v1) has done so for longer, by its owner's
// choice, and is left out. The default a new install begins with counts.
func (r *ProxyHostRepository) RecordedForAWeek(ctx context.Context, ids []string) ([]string, error) {
	rows, err := r.db.QueryContext(ctx, `
		SELECT h.id FROM proxy_hosts h LEFT JOIN (SELECT id, waf_since FROM global_waf LIMIT 1) g ON h.waf_use_global
			CROSS JOIN (SELECT COALESCE((SELECT applied_at FROM schema_migrations WHERE version = 'waf_since_v1'), 'infinity') AS at) added,
			LATERAL (SELECT GREATEST(h.waf_since, g.waf_since) AS since) s
		WHERE h.id = ANY($1::uuid[]) AND h.enabled
			AND (h.waf_since > added.at OR g.waf_since > added.at OR g.id = $2::uuid)
			AND s.since BETWEEN now() - interval '14 days' AND now() - interval '7 days'
		ORDER BY s.since, h.id`, pq.Array(ids), model.SeededGlobalWAFID)
	if err != nil {
		return nil, fmt.Errorf("failed to read which hosts have logged for a week: %w", err)
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		out = append(out, id)
	}
	return out, rows.Err()
}

// ListProtectionValues returns every host with only the fields its protection
// is computed from, so the list can be filtered by it without a second copy of
// the rule in SQL.
func (r *ProxyHostRepository) ListProtectionValues(ctx context.Context) ([]model.ProxyHost, error) {
	rows, err := r.db.QueryContext(ctx, `
		SELECT id, proxy_type, block_exploits, waf_use_global, waf_enabled, waf_mode, waf_paranoia_level, waf_anomaly_threshold
		FROM proxy_hosts`)
	if err != nil {
		return nil, fmt.Errorf("failed to read the protection of the hosts: %w", err)
	}
	defer rows.Close()
	var out []model.ProxyHost
	for rows.Next() {
		var h model.ProxyHost
		if err := rows.Scan(&h.ID, &h.ProxyType, &h.BlockExploits, &h.WAFUseGlobal, &h.WAFEnabled, &h.WAFMode, &h.WAFParanoiaLevel, &h.WAFAnomalyThreshold); err != nil {
			return nil, err
		}
		out = append(out, h)
	}
	return out, rows.Err()
}

// ProtectionWrite sets the values of one host, if it still has the ones in From.
type ProtectionWrite struct {
	ID       string
	From, To model.StoredProtection
	// Since is when the WAF began to run with To, if that was not just now.
	Since *time.Time
}

// WriteProtection writes only the values a level stands for, all hosts or none,
// and returns the ids it changed and the waf_since each had: a host that was
// changed in the meantime keeps what it has.
func (r *ProxyHostRepository) WriteProtection(ctx context.Context, writes []ProtectionWrite) (changed []string, since map[string]time.Time, err error) {
	tx, err := r.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, nil, fmt.Errorf("failed to begin: %w", err)
	}
	defer tx.Rollback()
	since = map[string]time.Time{}
	for _, w := range writes {
		var had time.Time
		err := tx.QueryRowContext(ctx, `
			WITH old AS (SELECT id AS old_id, waf_since AS had FROM proxy_hosts WHERE id = $1 FOR UPDATE)
			UPDATE proxy_hosts SET
				block_exploits = $2, waf_use_global = $3, waf_enabled = $4, waf_mode = $5,
				waf_paranoia_level = $6, waf_anomaly_threshold = $7, updated_at = now(),
				waf_since = CASE WHEN $14::timestamptz IS NOT NULL THEN $14 WHEN (waf_use_global, waf_enabled, waf_mode, waf_paranoia_level, waf_anomaly_threshold)
					IS DISTINCT FROM ($3::boolean, $4::boolean, $5::varchar, $6::integer, $7::integer) THEN now() ELSE waf_since END
			FROM old WHERE id = old_id AND (block_exploits, waf_use_global, waf_enabled, waf_mode, waf_paranoia_level, waf_anomaly_threshold)
				IS NOT DISTINCT FROM ($8::boolean, $9::boolean, $10::boolean, $11::varchar, $12::integer, $13::integer)
			RETURNING had`,
			w.ID, w.To.BlockExploits, w.To.WAFUseGlobal, w.To.WAFEnabled, w.To.WAFMode, w.To.WAFParanoiaLevel, w.To.WAFAnomalyThreshold,
			w.From.BlockExploits, w.From.WAFUseGlobal, w.From.WAFEnabled, w.From.WAFMode, w.From.WAFParanoiaLevel, w.From.WAFAnomalyThreshold, w.Since).Scan(&had)
		if errors.Is(err, sql.ErrNoRows) {
			continue
		}
		if err != nil {
			return nil, nil, fmt.Errorf("failed to change the protection of host %s: %w", w.ID, err)
		}
		changed, since[w.ID] = append(changed, w.ID), had
	}
	if err := tx.Commit(); err != nil {
		return nil, nil, fmt.Errorf("failed to commit: %w", err)
	}
	for _, id := range changed {
		r.invalidateHostCache(ctx, id)
	}
	return changed, since, nil
}

// ProtectionRow is one host with what decides about its protection.
type ProtectionRow struct {
	Host  model.ProxyHost // only the fields named in ProtectionRows
	Geo   *HostToggle
	Bots  *HostToggle
	Rate  *HostToggle
	Heads *HostToggle
	Cloud *CloudProviderBlockingSettings
	Jail  bool
}

// ProtectionRows returns every host with its own switches of each protection,
// in the order of the host list. The service says what they amount to.
func (r *ProxyHostRepository) ProtectionRows(ctx context.Context) ([]ProtectionRow, error) {
	rows, err := r.db.QueryContext(ctx, `
		SELECT h.id, COALESCE(h.proxy_type, 'http'), h.domain_names, h.enabled, h.config_status, h.tags,
		       h.block_exploits, h.waf_use_global, h.waf_enabled, h.waf_mode, h.waf_paranoia_level, h.waf_anomaly_threshold,
		       h.access_list_id, h.auth_provider_id,
		       g.proxy_host_id IS NOT NULL, COALESCE(g.enabled, false), COALESCE(g.disable_global, false),
		       COALESCE(g.blocked_cloud_providers, '{}'), COALESCE(g.cloud_disable_global, false),
		       b.proxy_host_id IS NOT NULL, COALESCE(b.enabled, false), COALESCE(b.disable_global, false),
		       l.proxy_host_id IS NOT NULL, COALESCE(l.enabled, false), COALESCE(l.disable_global, false),
		       s.proxy_host_id IS NOT NULL, COALESCE(s.enabled, false), COALESCE(s.disable_global, false),
		       COALESCE(f.enabled, false)
		FROM proxy_hosts h
		LEFT JOIN geo_restrictions g ON g.proxy_host_id = h.id
		LEFT JOIN bot_filters b ON b.proxy_host_id = h.id
		LEFT JOIN rate_limits l ON l.proxy_host_id = h.id
		LEFT JOIN security_headers s ON s.proxy_host_id = h.id
		LEFT JOIN fail2ban_configs f ON f.proxy_host_id = h.id
		ORDER BY lower(h.domain_names[1]), h.id`)
	if err != nil {
		return nil, fmt.Errorf("failed to read the protection of the hosts: %w", err)
	}
	defer rows.Close()
	var out []ProtectionRow
	for rows.Next() {
		var p ProtectionRow
		var status sql.NullString
		var cloud CloudProviderBlockingSettings
		var has [4]bool
		var t [4]HostToggle
		h := &p.Host
		if err := rows.Scan(&h.ID, &h.ProxyType, &h.DomainNames, &h.Enabled, &status, &h.Tags,
			&h.BlockExploits, &h.WAFUseGlobal, &h.WAFEnabled, &h.WAFMode, &h.WAFParanoiaLevel, &h.WAFAnomalyThreshold,
			&h.AccessListID, &h.AuthProviderID,
			&has[0], &t[0].Enabled, &t[0].DisableGlobal, pq.Array(&cloud.BlockedProviders), &cloud.CloudDisableGlobal,
			&has[1], &t[1].Enabled, &t[1].DisableGlobal, &has[2], &t[2].Enabled, &t[2].DisableGlobal, &has[3], &t[3].Enabled, &t[3].DisableGlobal,
			&p.Jail); err != nil {
			return nil, err
		}
		h.ConfigStatus = status.String
		if has[0] {
			p.Cloud = &cloud
		}
		for i, dst := range []**HostToggle{&p.Geo, &p.Bots, &p.Rate, &p.Heads} {
			if has[i] {
				*dst = &t[i]
			}
		}
		out = append(out, p)
	}
	return out, rows.Err()
}
