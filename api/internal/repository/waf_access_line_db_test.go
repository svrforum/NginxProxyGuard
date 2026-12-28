package repository

import (
	"context"
	"testing"
	"time"
)

// A request the WAF refuses is two rows with the same reason since v3.0.1, its
// event and its access line. What counts blocked requests counts it once, also
// next to the requests of before, whose access line has no reason.
func TestRefusedRequestCountsOnce(t *testing.T) {
	db, _ := openSchemaTestDB(t)
	mustExec(t, db,
		`CREATE TABLE logs_partitioned (
			id uuid DEFAULT gen_random_uuid(), log_type text, client_ip inet, host text, request_uri text, block_reason text DEFAULT 'none',
			status_code int, upstream_addr text, action_taken text, rule_id bigint, rule_message text, rule_data text, http_user_agent text,
			geo_country text, geo_country_code text, "timestamp" timestamptz DEFAULT now(), created_at timestamptz DEFAULT now())`,
		`INSERT INTO logs_partitioned (log_type, client_ip, host, request_uri, block_reason, status_code, action_taken, rule_id, rule_message) VALUES
			('modsec', '192.0.2.10', 'a.example.com', '/?id=1', 'waf', 403, 'blocked', 942100, 'SQL Injection'),
			('access', '192.0.2.10', 'a.example.com', '/?id=1', 'waf', 403, NULL, 942100, NULL),
			('modsec', '192.0.2.10', 'a.example.com', '/?id=0', 'waf', 403, 'blocked', 942100, 'SQL Injection'),
			('access', '192.0.2.10', 'a.example.com', '/?id=0', 'none', 403, NULL, NULL, NULL),
			('access', '192.0.2.10', 'a.example.com', '/', 'geo_block', 403, NULL, NULL, NULL),
			('access', '192.0.2.10', 'a.example.com', '/', 'none', 200, NULL, NULL, NULL)`,
	)
	ctx, since := context.Background(), time.Now().Add(-time.Hour)
	dash := NewDashboardRepository(db)

	byReason, total, err := dash.GetBlockBreakdown(ctx, since)
	if err != nil || byReason["waf"] != 2 || byReason["geo_block"] != 1 || total != 3 {
		t.Errorf("daily summary: %v, %d in all, %v; want 2 by the WAF and 1 by country", byReason, total, err)
	}
	if ips, err := dash.GetTopBlockedIPs(ctx, since, 5); err != nil || len(ips) != 1 || ips[0].Count != 3 {
		t.Errorf("most blocked addresses: %+v, %v; want one with 3", ips, err)
	}

	var all, ips, waf, rate, bot int
	if err := db.QueryRow(dashboardBlocked24hSQL, since).Scan(&all, &ips, &waf, &rate, &bot); err != nil || all != 3 || waf != 2 {
		t.Errorf("dashboard: %d blocked, %d by the WAF, %v; want 3 and 2", all, waf, err)
	}

	var requests, blocked int
	var skip [6]interface{}
	if err := db.QueryRow(bannedIPTrafficQuery, "192.0.2.10", 7).Scan(&requests, &blocked, &skip[0], &skip[1], &skip[2], &skip[3], &skip[4], &skip[5]); err != nil || blocked != 3 {
		t.Errorf("a banned address: %d blocked, %v; want 3", blocked, err)
	}

	check := NewBlockCheckRepository(db)
	records, err := check.Recent(ctx, "a.example.com", "192.0.2.10", 24)
	if err != nil {
		t.Fatal(err)
	}
	counts := map[string]int64{}
	for _, r := range records {
		counts[r.Kind] += int64(r.Count)
		if r.Kind == "waf" && r.RuleID != 942100 {
			t.Errorf("a WAF block without its rule: %+v", r)
		}
	}
	if counts["waf"] != 2 || counts["geo_block"] != 1 || counts["unrecorded"] != 2 || len(records) != 3 {
		t.Errorf("why blocked: %v in %d records, want 2 by the WAF, 1 by country, 2 access lines as one record", counts, len(records))
	}
	if clients, err := check.Clients(ctx, "a.example.com", 24); err != nil || len(clients) != 1 || clients[0].Count != 3 {
		t.Errorf("addresses blocked at the host: %+v, %v; want one with 3", clients, err)
	}
}
