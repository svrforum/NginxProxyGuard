package repository

import (
	"context"
	"testing"
	"time"

	"nginx-proxy-guard/internal/database"
	"nginx-proxy-guard/internal/model"
)

// GET /logs/stats promises the filters of GET /logs. Five of them were not
// read by the stats query, which then counted every row (#429), and it also
// counted the internal requests the access list hides. For each filter, and
// for a host id that is not a uuid, the stats total must be the number of
// rows the list returns. Runs against the Postgres NPG_TEST_DATABASE_URL
// names, on logs_partitioned as a fresh install creates it.
func TestStatsCountsWhatTheListReturns(t *testing.T) {
	sqlDB, schema := openSchemaTestDB(t)
	createLogsTable(t, sqlDB, schema)
	ctx := context.Background()

	const hostA, hostB = "aaaaaaaa-0000-4000-8000-000000000001", "bbbbbbbb-0000-4000-8000-000000000002"
	ts := time.Now().UTC().Add(-10 * time.Minute)
	rows := []struct {
		logType, host, addr, status string
		severity                    any
		ruleID                      any
		uri, vhost                  string
	}{
		{"access", hostA, "192.0.2.10:8080", "200", nil, nil, "/", "app.example.com"},
		{"access", hostA, "192.0.2.10:8080", "502", nil, nil, "/", "app.example.com"},
		{"access", hostA, "192.0.2.11:8080", "502", nil, nil, "/", "app.example.com"},
		{"access", hostB, "192.0.2.11:8080", "200", nil, nil, "/", "api.example.com"},
		{"access", hostB, "192.0.2.12:9000", "504", nil, nil, "/", "api.example.com"},
		{"error", hostA, "", "", "error", nil, "/", "app.example.com"},
		{"error", hostB, "", "", "warn", nil, "/", "api.example.com"},
		{"modsec", hostA, "", "", nil, 942100, "/", "app.example.com"},
		{"modsec", hostB, "", "", nil, 941100, "/", "api.example.com"},
		// Internal requests: the access list hides these three.
		{"access", hostB, "", "", nil, nil, "/health", "api.example.com"},
		{"access", hostB, "", "", nil, nil, "/.well-known/acme-challenge/token", "api.example.com"},
		{"access", hostB, "", "", nil, nil, "/", "localhost"},
	}
	for i, r := range rows {
		if _, err := sqlDB.ExecContext(ctx, `INSERT INTO logs_partitioned
			(log_type, timestamp, request_uri, host, proxy_host_id, upstream_addr, upstream_status, severity, rule_id, created_at)
			VALUES ($1::log_type, $2, $8, $9, $3::uuid, NULLIF($4, ''), NULLIF($5, ''), $6::log_severity, $7, $2)`,
			r.logType, ts.Add(time.Duration(i)*time.Second), r.host, r.addr, r.status, r.severity, r.ruleID, r.uri, r.vhost); err != nil {
			t.Fatalf("insert row %d: %v", i, err)
		}
	}

	// A request the WAF blocked, over an hour before the others: its event and its access row.
	if _, err := sqlDB.ExecContext(ctx, `INSERT INTO logs_partitioned (log_type, timestamp, request_uri, host, block_reason, rule_id, created_at) VALUES
		('modsec', $1, '/', 'waf.example.com', 'waf', 930130, $1), ('access', $1, '/', 'waf.example.com', 'waf', 930130, $1)`, ts.Add(-90*time.Minute)); err != nil {
		t.Fatal(err)
	}

	str := func(s string) *string { return &s }
	lt := func(s model.LogType) *model.LogType { return &s }
	sev := model.LogSeverity("error")
	rule := int64(942100)
	start, dayAgo, waf := ts.Add(-time.Hour), ts.Add(-24*time.Hour), model.BlockReasonWAF
	cases := []struct {
		name   string
		filter model.LogFilter
		want   int
	}{
		{"no filter", model.LogFilter{}, 12},
		{"access, without the internal requests", model.LogFilter{LogType: lt("access")}, 5},
		{"proxy_host_id", model.LogFilter{ProxyHostID: str(hostA)}, 5},
		{"proxy_host_id that is not a uuid", model.LogFilter{ProxyHostID: str("1000")}, 0},
		{"upstream_addr", model.LogFilter{LogType: lt("access"), UpstreamAddr: str("192.0.2.11")}, 2},
		{"upstream_status", model.LogFilter{LogType: lt("access"), UpstreamStatus: str("502")}, 2},
		{"severity", model.LogFilter{LogType: lt("error"), Severity: &sev}, 1},
		{"rule_id", model.LogFilter{LogType: lt("modsec"), RuleID: &rule}, 1},
		{"block_reason waf", model.LogFilter{StartTime: &dayAgo, BlockReason: &waf}, 1},
		{"block_reason waf, access", model.LogFilter{StartTime: &dayAgo, LogType: lt("access"), BlockReason: &waf}, 1},
	}
	repo := &LogRepository{db: &database.DB{DB: sqlDB}}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			f := c.filter
			if f.StartTime == nil {
				f.StartTime = &start
			}
			listed, err := repo.List(ctx, &f, 1, 50)
			if err != nil {
				t.Fatalf("List: %v", err)
			}
			if listed.Total != c.want {
				t.Fatalf("the list returns %d rows, the fixture expects %d", listed.Total, c.want)
			}
			stats, err := repo.GetStatsWithFilter(ctx, &f)
			if err != nil {
				t.Fatalf("GetStatsWithFilter: %v", err)
			}
			if stats.TotalLogs != int64(listed.Total) {
				t.Errorf("stats count %d rows, the list returns %d", stats.TotalLogs, listed.Total)
			}
		})
	}
}
