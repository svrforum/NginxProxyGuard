package repository

import (
	"context"
	"testing"

	"nginx-proxy-guard/internal/database"
	"nginx-proxy-guard/internal/model"
)

// The queries behind the host monitor and the dashboard's "needs attention"
// card, on the schema of a fresh install.
func TestHostMonitorQueries(t *testing.T) {
	db := openBackupTestDB(t)
	ctx := context.Background()
	repo := NewHostMonitorRepository(db)
	exec := func(query string, args ...any) {
		t.Helper()
		if _, err := db.Exec(query, args...); err != nil {
			t.Fatalf("%s: %v", query, err)
		}
	}
	host := func(domain string, cert any, enabled bool) (id string) {
		t.Helper()
		if err := db.QueryRow(`INSERT INTO proxy_hosts (domain_names, forward_host, certificate_id, ssl_enabled, enabled)
			VALUES (ARRAY[$1], '192.0.2.10', $2, true, $3) RETURNING id::text`, domain, cert, enabled).Scan(&id); err != nil {
			t.Fatal(err)
		}
		return id
	}
	access := func(hostID any, ago string, status int, reason, upstream string, n int) {
		t.Helper()
		exec(`INSERT INTO logs_partitioned (log_type, timestamp, created_at, proxy_host_id, host, client_ip, status_code, block_reason, upstream_addr)
			SELECT 'access', now() - $2::interval, now() - $2::interval, $1::uuid, 'x', '192.0.2.1', $3, $4::block_reason, NULLIF($5, '') FROM generate_series(1, $6)`,
			hostID, ago, status, reason, upstream, n)
	}
	// visit stores requests as nginx logs them: the visitor's status, and what
	// each backend tried answered.
	visit := func(hostID, ago, uri string, status int, upstream string, n int) {
		t.Helper()
		exec(`INSERT INTO logs_partitioned (log_type, timestamp, created_at, proxy_host_id, host, client_ip, request_uri, status_code, upstream_addr, upstream_status)
			SELECT 'access', now() - $2::interval, now() - $2::interval, $1::uuid, 'x', '192.0.2.1', $3, $4, '192.0.2.10:80', NULLIF($5, '') FROM generate_series(1, $6)`,
			hostID, ago, uri, status, upstream, n)
	}

	exec(`INSERT INTO system_settings DEFAULT VALUES ON CONFLICT DO NOTHING`)

	t.Run("answers", func(t *testing.T) {
		h := map[string]string{}
		for _, name := range []string{"bad", "few", "good", "old", "over", "gaveup", "cached", "signin", "second", "partial"} {
			h[name] = host(name+".example.com", nil, true)
		}
		visit(h["bad"], "10 seconds", "/", 502, "502", 3)
		visit(h["bad"], "3 minutes", "/", 504, "504", 2)
		visit(h["few"], "10 seconds", "/", 502, "502", 4)
		visit(h["good"], "10 seconds", "/", 502, "502", 20)
		visit(h["good"], "4 minutes", "/", 404, "404", 1) // the app answered
		visit(h["old"], "9 minutes", "/", 502, "502", 20)
		visit(h["over"], "3 minutes", "/", 502, "502", 5)
		visit(h["gaveup"], "10 seconds", "/", 499, "-", 9)
		visit(h["cached"], "10 seconds", "/", 200, "502", 5) // a stale page instead of the error
		visit(h["signin"], "10 seconds", "/outpost.goauthentik.io/start?rd=x", 302, "302", 5)
		visit(h["signin"], "10 seconds", "/api/v1/challenge/verify", 200, "200", 5)
		visit(h["second"], "10 seconds", "/", 200, "502, 200", 5)
		visit(h["partial"], "10 seconds", "/", 502, "502", 5)
		exec(`INSERT INTO proxy_host_log_rules (proxy_host_id, skip_statuses) VALUES ($1, '{2xx}')`, h["partial"])
		access(h["old"], "1 minute", 403, "none", "", 20) // nginx's own answer
		got, err := repo.RecentAnswers(ctx)
		if err != nil {
			t.Fatal(err)
		}
		want := map[string]model.HostAnswers{
			"bad":     {Failing: true, FailingJustNow: true},
			"few":     {FailingJustNow: true},
			"good":    {FailingJustNow: true, Good: true},
			"over":    {Failing: true},
			"cached":  {Failing: true, FailingJustNow: true},
			"second":  {Good: true, GoodJustNow: true},
			"partial": {Failing: true, FailingJustNow: true, Partial: true},
		}
		if len(got) != len(want) {
			t.Errorf("answers for %d hosts, want %d: %+v", len(got), len(want), got)
		}
		for name, w := range want {
			if got[h[name]] != w {
				t.Errorf("%s: %+v, want %+v", name, got[h[name]], w)
			}
		}
		exec(`DELETE FROM logs_partitioned`)
	})

	t.Run("blocks", func(t *testing.T) {
		access(nil, "10 minutes", 403, "geo_block", "", 30)
		access(nil, "10 minutes", 403, "none", "", 7)               // the WAF's
		access(nil, "10 minutes", 403, "none", "192.0.2.10:80", 50) // the app's own
		access(nil, "5 hours", 403, "bot_filter", "", 48)
		access(nil, "30 hours", 403, "bot_filter", "", 1000)
		if _, _, known, err := repo.BlockCounts(ctx); known || err != nil {
			t.Errorf("a new install has nothing usual yet: %v, %v", known, err)
		}
		exec(`INSERT INTO dashboard_stats_hourly (hour_bucket, total_requests) SELECT date_trunc('hour', now()) - n * interval '1 hour', 10 FROM generate_series(3, 18) n`)
		last, usual, known, err := repo.BlockCounts(ctx)
		if err != nil || !known || last != 37 || usual != 3 {
			t.Errorf("last hour %d, usually %d (%v, %v), want 37 and 48 in 16 hours", last, usual, known, err)
		}
	})

	t.Run("certificates", func(t *testing.T) {
		cert := func(name, status string, days any, message string) (id string) {
			t.Helper()
			if err := db.QueryRow(`INSERT INTO certificates (domain_names, status, expires_at, error_message)
				VALUES (ARRAY[$1], $2, now() + $3::int * interval '1 day', NULLIF($4, '')) RETURNING id::text`, name, status, days, message).Scan(&id); err != nil {
				t.Fatal(err)
			}
			return id
		}
		soon, failed, never := cert("soon.example.com", "issued", 5, ""), cert("failed.example.com", "issued", 25, "no answer"), cert("never.example.com", "error", nil, "refused")
		host("soon.example.com", soon, true)
		host("failed.example.com", failed, true)
		host("never.example.com", never, true)
		host("off.example.com", cert("off.example.com", "issued", 1, ""), false)
		host("fine.example.com", cert("fine.example.com", "issued", 60, ""), true)
		cert("unused.example.com", "issued", 1, "")
		// Renewed by itself a week before it expires, as the operator set it.
		exec(`UPDATE system_settings SET acme_renew_days_before = 7`)
		waits := cert("waits.example.com", "issued", 9, "")
		exec(`UPDATE certificates SET auto_renew = true, provider = 'letsencrypt' WHERE id = $1`, waits)
		host("waits.example.com", waits, true)
		got, err := repo.AttentionCertificates(ctx)
		if err != nil || len(got) != 3 || got[0].ID != soon || got[0].Failed || got[1].ID != failed || !got[1].Failed || got[2].ID != never || got[2].ExpiresAt != nil {
			t.Errorf("certificates: %+v, %v", got, err)
		}
	})

	t.Run("backup", func(t *testing.T) {
		if at, err := repo.FailedBackup(ctx); at != nil || err != nil {
			t.Errorf("without backups: %v, %v", at, err)
		}
		add := func(kind, status, ago string) {
			exec(`INSERT INTO backups (filename, file_path, backup_type, status, created_at) VALUES ('f', '/f', $1, $2, now() - $3::interval)`, kind, status, ago)
		}
		exec(`UPDATE system_settings SET auto_backup_enabled = true`)
		add("auto", "failed", "2 days")
		add("manual", "failed", "1 hour")
		if at, err := repo.FailedBackup(ctx); at == nil || err != nil {
			t.Errorf("the last automatic backup failed: %v, %v", at, err)
		}
		exec(`UPDATE system_settings SET auto_backup_enabled = false`)
		if at, _ := repo.FailedBackup(ctx); at != nil {
			t.Error("automatic backups are off: an old failure is no news")
		}
		exec(`UPDATE system_settings SET auto_backup_enabled = true`)
		add("auto", "completed", "1 day")
		if at, _ := repo.FailedBackup(ctx); at != nil {
			t.Error("a later automatic backup worked")
		}
	})

	t.Run("outages", func(t *testing.T) {
		notes := NewNotificationRepository(&database.DB{DB: db})
		watched, muted, disabled, maintenance := host("w.example.com", nil, true), host("m.example.com", nil, true), host("d.example.com", nil, false), host("mt.example.com", nil, true)
		tcp, tcpOn := host("tcp", nil, true), host("tcp-on", nil, true)
		exec(`UPDATE proxy_hosts SET proxy_type = 'stream' WHERE id IN ($1, $2)`, tcp, tcpOn)
		if err := repo.SetAlerts(ctx, tcpOn, true); err != nil {
			t.Fatal(err)
		}
		if err := repo.SetAlerts(ctx, muted, false); err != nil {
			t.Fatal(err)
		}
		exec(`INSERT INTO proxy_host_maintenance (proxy_host_id, enabled) VALUES ($1, true)`, maintenance)
		ids, err := repo.WatchedHostIDs(ctx)
		if err != nil || !ids[watched] || ids[muted] || ids[disabled] || ids[maintenance] || ids[tcp] || !ids[tcpOn] {
			t.Errorf("hosts to check: %v, %v", ids, err)
		}
		for _, id := range []string{watched, muted, disabled, maintenance, tcp, "nginx", "00000000-0000-0000-0000-00000000c0de"} {
			if err := notes.SetState(ctx, "host.down", id, "", "failing", "x"); err != nil {
				t.Fatal(err)
			}
		}
		// Only a host that is still checked can be "still failing".
		left, err := notes.OutstandingFailures(ctx)
		if err != nil || len(left) != 2 || left[0].Subject != watched && left[1].Subject != watched {
			t.Errorf("still failing: %+v, %v", left, err)
		}
		if n, err := notes.PruneOrphanStates(ctx); err != nil || n != 5 {
			t.Errorf("pruned %d, %v, want 5", n, err)
		}
		if out, err := repo.Outages(ctx); err != nil || len(out) != 2 || out[watched].IsZero() || out["nginx"].IsZero() {
			t.Errorf("outages to resume: %v, %v", out, err)
		}
		if err := notes.ForgetEvent(ctx, "host.down"); err != nil {
			t.Fatal(err)
		}
		if out, _ := repo.Outages(ctx); len(out) != 0 {
			t.Errorf("after switching the monitor off: %v", out)
		}
	})
}
