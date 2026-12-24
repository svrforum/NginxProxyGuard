package repository

import (
	"context"
	"database/sql"
	"fmt"
	"time"

	"nginx-proxy-guard/internal/model"
)

// HostMonitorRepository stores which hosts are not watched and reads what the
// logs and tables say needs attention.
type HostMonitorRepository struct {
	db *sql.DB
}

func NewHostMonitorRepository(db *sql.DB) *HostMonitorRepository {
	return &HostMonitorRepository{db: db}
}

// MutedHostIDs returns the hosts whose alerts are off.
func (r *HostMonitorRepository) MutedHostIDs(ctx context.Context) (map[string]bool, error) {
	rows, err := r.db.QueryContext(ctx, `SELECT proxy_host_id FROM proxy_host_monitor WHERE NOT alerts`)
	if err != nil {
		return nil, fmt.Errorf("failed to list muted hosts: %w", err)
	}
	defer rows.Close()
	ids := map[string]bool{}
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		ids[id] = true
	}
	return ids, rows.Err()
}

// SetAlerts switches a host's alerts.
func (r *HostMonitorRepository) SetAlerts(ctx context.Context, hostID string, alerts bool) error {
	_, err := r.db.ExecContext(ctx, `
		INSERT INTO proxy_host_monitor (proxy_host_id, alerts) VALUES ($1, $2)
		ON CONFLICT (proxy_host_id) DO UPDATE SET alerts = EXCLUDED.alerts, updated_at = NOW()`, hostID, alerts)
	return err
}

// RecentAnswers says what visitors' proxied answers of the last five minutes
// tell about each host. A host nobody visited is absent.
func (r *HostMonitorRepository) RecentAnswers(ctx context.Context) (map[string]model.HostAnswers, error) {
	rows, err := r.db.QueryContext(ctx, `
		SELECT proxy_host_id,
		       count(*) >= 5 AND bool_and(status_code IN (502, 504)),
		       bool_or(status_code NOT IN (502, 504)),
		       bool_or(status_code NOT IN (502, 504) AND created_at > now() - interval '90 seconds')
		FROM logs_partitioned
		WHERE created_at > now() - interval '5 minutes'
		  AND log_type = 'access' AND proxy_host_id IS NOT NULL
		  AND COALESCE(upstream_addr, '') <> '' AND status_code IS NOT NULL
		GROUP BY proxy_host_id`)
	if err != nil {
		return nil, fmt.Errorf("failed to read recent answers: %w", err)
	}
	defer rows.Close()
	answers := map[string]model.HostAnswers{}
	for rows.Next() {
		var id string
		var a model.HostAnswers
		if err := rows.Scan(&id, &a.Failing, &a.Good, &a.GoodJustNow); err != nil {
			return nil, err
		}
		answers[id] = a
	}
	return answers, rows.Err()
}

// Outages returns the hosts last announced as down, and since when.
func (r *HostMonitorRepository) Outages(ctx context.Context) (map[string]time.Time, error) {
	rows, err := r.db.QueryContext(ctx, `SELECT subject, since FROM notification_state WHERE event_key = 'host.down' AND state = 'failing'`)
	if err != nil {
		return nil, fmt.Errorf("failed to list announced outages: %w", err)
	}
	defer rows.Close()
	out := map[string]time.Time{}
	for rows.Next() {
		var id string
		var since time.Time
		if err := rows.Scan(&id, &since); err != nil {
			return nil, err
		}
		out[id] = since
	}
	return out, rows.Err()
}

// AttentionCertificates returns certificates that expire within two weeks,
// have expired, or failed their last renewal, the most urgent first. One of no
// use to any host is left out: it is not what keeps a site from working.
func (r *HostMonitorRepository) AttentionCertificates(ctx context.Context) ([]model.AttentionCert, error) {
	rows, err := r.db.QueryContext(ctx, `
		SELECT c.id, COALESCE(c.domain_names[1], ''), c.expires_at, COALESCE(c.error_message, '') <> ''
		FROM certificates c
		WHERE (c.expires_at < now() + interval '14 days' OR COALESCE(c.error_message, '') <> '')
		  AND (EXISTS (SELECT 1 FROM proxy_hosts p WHERE p.certificate_id = c.id AND p.enabled AND p.ssl_enabled)
		    OR EXISTS (SELECT 1 FROM redirect_hosts d WHERE d.certificate_id = c.id AND d.enabled AND d.ssl_enabled))
		ORDER BY c.expires_at NULLS LAST
		LIMIT 10`)
	if err != nil {
		return nil, fmt.Errorf("failed to list certificates that need attention: %w", err)
	}
	defer rows.Close()
	certs := []model.AttentionCert{}
	for rows.Next() {
		var c model.AttentionCert
		var expires sql.NullTime
		if err := rows.Scan(&c.ID, &c.Domain, &expires, &c.Failed); err != nil {
			return nil, err
		}
		if expires.Valid {
			c.ExpiresAt = &expires.Time
		}
		certs = append(certs, c)
	}
	return certs, rows.Err()
}

// BlockCounts returns the blocked requests of the last hour and the hourly
// average of the 24 hours before it, counted as dashboardBlocked24hSQL does:
// most WAF blocks are a 403 nginx answered itself without naming a reason.
func (r *HostMonitorRepository) BlockCounts(ctx context.Context) (lastHour, usual int64, err error) {
	err = r.db.QueryRowContext(ctx, `
		WITH blocked AS (
			SELECT created_at FROM logs_partitioned
			WHERE created_at > now() - interval '25 hours' AND log_type = 'access' AND block_reason != 'none'
			UNION ALL
			SELECT created_at FROM logs_partitioned
			WHERE created_at > now() - interval '25 hours' AND log_type = 'access' AND block_reason = 'none'
			  AND status_code = 403 AND (upstream_addr IS NULL OR upstream_addr IN ('', '-'))
		)
		SELECT count(*) FILTER (WHERE created_at > now() - interval '1 hour'),
		       count(*) FILTER (WHERE created_at <= now() - interval '1 hour') / 24
		FROM blocked`,
	).Scan(&lastHour, &usual)
	return lastHour, usual, err
}

// CopyAlerts gives a cloned host the switch of its source: both usually point
// at the same machine.
func (r *HostMonitorRepository) CopyAlerts(ctx context.Context, sourceID, targetID string) error {
	_, err := r.db.ExecContext(ctx, `
		INSERT INTO proxy_host_monitor (proxy_host_id, alerts)
		SELECT $2, alerts FROM proxy_host_monitor WHERE proxy_host_id = $1
		ON CONFLICT (proxy_host_id) DO NOTHING`, sourceID, targetID)
	return err
}

// FailedBackup returns when the latest automatic backup failed, nil when it did not.
func (r *HostMonitorRepository) FailedBackup(ctx context.Context) (*time.Time, error) {
	var status string
	var at time.Time
	err := r.db.QueryRowContext(ctx, `
		SELECT status, created_at FROM backups WHERE backup_type IN ('auto', 'scheduled') ORDER BY created_at DESC LIMIT 1`).Scan(&status, &at)
	if err == sql.ErrNoRows {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if status != "failed" {
		return nil, nil
	}
	return &at, nil
}
