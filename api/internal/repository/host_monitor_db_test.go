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

	t.Run("answers", func(t *testing.T) {
		bad, few, good, old := host("bad.example.com", nil, true), host("few.example.com", nil, true), host("good.example.com", nil, true), host("old.example.com", nil, true)
		blocked := host("blocked.example.com", nil, true)
		access(bad, "1 minute", 502, "none", "192.0.2.10:80", 3)
		access(bad, "2 minutes", 504, "none", "192.0.2.10:80", 2)
		access(few, "1 minute", 502, "none", "192.0.2.10:80", 4)
		access(good, "1 minute", 502, "none", "192.0.2.10:80", 20)
		access(good, "4 minutes", 200, "none", "192.0.2.10:80", 1)
		access(old, "9 minutes", 502, "none", "192.0.2.10:80", 20)
		access(blocked, "1 minute", 403, "none", "", 20) // nginx's own answer says nothing about the backend
		got, err := repo.RecentAnswers(ctx)
		if err != nil {
			t.Fatal(err)
		}
		want := map[string]model.HostAnswers{bad: {Failing: true}, few: {}, good: {Good: true}}
		if len(got) != len(want) {
			t.Errorf("answers for %d hosts, want %d: %+v", len(got), len(want), got)
		}
		for id, w := range want {
			if got[id] != w {
				t.Errorf("host %s: %+v, want %+v", id, got[id], w)
			}
		}
		access(good, "10 seconds", 404, "none", "192.0.2.10:80", 1)
		if got, _ := repo.RecentAnswers(ctx); !got[good].GoodJustNow {
			t.Errorf("a 404 from the backend a moment ago: %+v", got[good])
		}
		exec(`DELETE FROM logs_partitioned`)
	})

	t.Run("blocks", func(t *testing.T) {
		access(nil, "10 minutes", 403, "geo_block", "", 30)
		access(nil, "10 minutes", 403, "none", "", 7)               // the WAF's
		access(nil, "10 minutes", 403, "none", "192.0.2.10:80", 50) // the app's own
		access(nil, "5 hours", 403, "bot_filter", "", 48)
		access(nil, "30 hours", 403, "bot_filter", "", 1000)
		last, usual, err := repo.BlockCounts(ctx)
		if err != nil || last != 37 || usual != 2 {
			t.Errorf("last hour %d, usually %d (%v), want 37 and 2", last, usual, err)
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
		add("auto", "failed", "2 days")
		add("manual", "failed", "1 hour")
		if at, err := repo.FailedBackup(ctx); at == nil || err != nil {
			t.Errorf("the last automatic backup failed: %v, %v", at, err)
		}
		add("auto", "completed", "1 day")
		if at, _ := repo.FailedBackup(ctx); at != nil {
			t.Error("a later automatic backup worked")
		}
	})

	t.Run("outages", func(t *testing.T) {
		notes := NewNotificationRepository(&database.DB{DB: db})
		watched, muted, disabled, maintenance := host("w.example.com", nil, true), host("m.example.com", nil, true), host("d.example.com", nil, false), host("mt.example.com", nil, true)
		if err := repo.SetAlerts(ctx, muted, false); err != nil {
			t.Fatal(err)
		}
		exec(`INSERT INTO proxy_host_maintenance (proxy_host_id, enabled) VALUES ($1, true)`, maintenance)
		for _, id := range []string{watched, muted, disabled, maintenance, "00000000-0000-0000-0000-00000000c0de"} {
			if err := notes.SetState(ctx, "host.down", id, "", "failing", "x"); err != nil {
				t.Fatal(err)
			}
		}
		// Only a host that is still checked can be "still failing".
		left, err := notes.OutstandingFailures(ctx)
		if err != nil || len(left) != 1 || left[0].Subject != watched {
			t.Errorf("still failing: %+v, %v", left, err)
		}
		if n, err := notes.PruneOrphanStates(ctx); err != nil || n != 4 {
			t.Errorf("pruned %d, %v, want 4", n, err)
		}
		if out, err := repo.Outages(ctx); err != nil || len(out) != 1 || out[watched].IsZero() {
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
