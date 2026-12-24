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

// watchedHostSQL is true for a proxy host p the monitor checks. TCP hosts have
// to be switched on: a connection that is opened and dropped every minute makes
// some servers (MySQL, SSH guards) refuse the address it comes from.
const watchedHostSQL = `p.enabled
	AND COALESCE((SELECT m.alerts FROM proxy_host_monitor m WHERE m.proxy_host_id = p.id), COALESCE(p.proxy_type, 'http') <> 'stream')
	AND NOT EXISTS (SELECT 1 FROM proxy_host_maintenance x WHERE x.proxy_host_id = p.id AND x.enabled)`

// WatchedHostIDs returns the hosts to check: enabled, not in maintenance and
// not switched off.
func (r *HostMonitorRepository) WatchedHostIDs(ctx context.Context) (map[string]bool, error) {
	rows, err := r.db.QueryContext(ctx, `SELECT p.id FROM proxy_hosts p WHERE `+watchedHostSQL)
	if err != nil {
		return nil, fmt.Errorf("failed to list the hosts to check: %w", err)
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

// Alerts returns the switches that were set, by host. A host without one has
// the default of its kind.
func (r *HostMonitorRepository) Alerts(ctx context.Context) ([]model.HostMonitorExport, error) {
	rows, err := r.db.QueryContext(ctx, `SELECT proxy_host_id, alerts FROM proxy_host_monitor ORDER BY proxy_host_id`)
	if err != nil {
		return nil, fmt.Errorf("failed to list outage alert switches: %w", err)
	}
	defer rows.Close()
	var out []model.HostMonitorExport
	for rows.Next() {
		var e model.HostMonitorExport
		if err := rows.Scan(&e.ProxyHostID, &e.Alerts); err != nil {
			return nil, err
		}
		out = append(out, e)
	}
	return out, rows.Err()
}

// SetAlerts switches a host's alerts.
func (r *HostMonitorRepository) SetAlerts(ctx context.Context, hostID string, alerts bool) error {
	_, err := r.db.ExecContext(ctx, `
		INSERT INTO proxy_host_monitor (proxy_host_id, alerts) VALUES ($1, $2)
		ON CONFLICT (proxy_host_id) DO UPDATE SET alerts = EXCLUDED.alerts, updated_at = NOW()`, hostID, alerts)
	return err
}

// RecentAnswers says what visitors' requests of the last five minutes tell
// about each host's backend: whether nginx got an answer from it, the last one
// when it asked more than one server. Requests whose visitor gave up, answers
// from the cache and nginx's own say nothing and are left out, and so are the
// sign-in and CAPTCHA pages, which another server answers under the host's name.
func (r *HostMonitorRepository) RecentAnswers(ctx context.Context) (map[string]model.HostAnswers, error) {
	rows, err := r.db.QueryContext(ctx, `
		WITH answers AS (
			SELECT proxy_host_id, created_at > now() - interval '90 seconds' AS just_now,
			       substring(upstream_status from '([0-9]{3})[^0-9]*$') IN ('502', '504') AS failed
			FROM logs_partitioned
			WHERE created_at > now() - interval '5 minutes'
			  AND log_type = 'access' AND proxy_host_id IS NOT NULL AND upstream_status ~ '[0-9]{3}'
			  AND COALESCE(request_uri, '') NOT LIKE '/outpost.goauthentik.io%'
			  AND COALESCE(request_uri, '') NOT LIKE '/api/v1/challenge/%'
		)
		SELECT a.proxy_host_id, count(*) >= 5 AND bool_and(failed), bool_or(failed AND just_now),
		       bool_or(NOT failed), bool_or(NOT failed AND just_now),
		       EXISTS (SELECT 1 FROM proxy_host_log_rules l WHERE l.proxy_host_id = a.proxy_host_id)
		FROM answers a
		GROUP BY a.proxy_host_id`)
	if err != nil {
		return nil, fmt.Errorf("failed to read recent answers: %w", err)
	}
	defer rows.Close()
	answers := map[string]model.HostAnswers{}
	for rows.Next() {
		var id string
		var a model.HostAnswers
		if err := rows.Scan(&id, &a.Failing, &a.FailingJustNow, &a.Good, &a.GoodJustNow, &a.Partial); err != nil {
			return nil, err
		}
		answers[id] = a
	}
	return answers, rows.Err()
}

// Outages returns what was last announced as down, and since when: hosts by ID,
// and nginx itself.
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
// have expired, or failed their last renewal, the most urgent first. One that
// renews itself later than that by the operator's setting is given until then.
// One of no use to any host is left out: it is not what keeps a site from
// working.
func (r *HostMonitorRepository) AttentionCertificates(ctx context.Context) ([]model.AttentionCert, error) {
	rows, err := r.db.QueryContext(ctx, `
		SELECT c.id, COALESCE(c.domain_names[1], ''), c.expires_at, COALESCE(c.error_message, '') <> ''
		FROM certificates c
		WHERE (c.expires_at < now() + interval '1 day' * CASE
		         WHEN c.auto_renew AND c.provider = 'letsencrypt'
		         THEN LEAST(14, GREATEST(7, COALESCE((SELECT acme_renew_days_before FROM system_settings LIMIT 1), 30)) - 1)
		         ELSE 14 END
		       OR COALESCE(c.error_message, '') <> '')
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
// most WAF blocks are a 403 nginx answered itself without naming a reason. The
// average is over the hours NPG saw requests in; known is false when those are
// too few to call anything usual.
func (r *HostMonitorRepository) BlockCounts(ctx context.Context) (lastHour, usual int64, known bool, err error) {
	var before, hours int64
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
		       count(*) FILTER (WHERE created_at <= now() - interval '1 hour'),
		       (SELECT count(DISTINCT hour_bucket) FROM dashboard_stats_hourly
		        WHERE hour_bucket > now() - interval '26 hours' AND hour_bucket <= now() - interval '2 hours' AND total_requests > 0)
		FROM blocked`,
	).Scan(&lastHour, &before, &hours)
	if err != nil || hours < 12 {
		return lastHour, 0, false, err
	}
	return lastHour, before / hours, true, nil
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

// FailedBackup returns when the latest automatic backup failed, nil when it did
// not or automatic backups are off.
func (r *HostMonitorRepository) FailedBackup(ctx context.Context) (*time.Time, error) {
	var status string
	var at time.Time
	err := r.db.QueryRowContext(ctx, `
		SELECT status, created_at FROM backups
		WHERE backup_type IN ('auto', 'scheduled') AND EXISTS (SELECT 1 FROM system_settings WHERE auto_backup_enabled)
		ORDER BY created_at DESC LIMIT 1`).Scan(&status, &at)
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
