package repository

import (
	"context"
	"testing"

	"nginx-proxy-guard/internal/database"
)

// What a host has of its own beyond the settings Clone copies one by one, and
// the row its country and cloud provider rules share.
func TestHostOwnRows(t *testing.T) {
	db := openBackupTestDB(t)
	wrapped := &database.DB{DB: db}
	ctx := context.Background()
	exec := func(query string, args ...any) {
		t.Helper()
		if _, err := db.Exec(query, args...); err != nil {
			t.Fatalf("%s: %v", query, err)
		}
	}
	host := func(domain string) (id string) {
		t.Helper()
		if err := db.QueryRow(`INSERT INTO proxy_hosts (domain_names, forward_host) VALUES (ARRAY[$1], '192.0.2.10') RETURNING id::text`, domain).Scan(&id); err != nil {
			t.Fatal(err)
		}
		return id
	}
	count := func(query string, args ...any) (n int) {
		t.Helper()
		if err := db.QueryRow(query, args...).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}

	source, clone := host("source.example.com"), host("clone.example.com")
	exec(`INSERT INTO host_exploit_rule_exclusions (proxy_host_id, rule_id, uri_pattern) SELECT $1, id, '^/api/' FROM exploit_block_rules LIMIT 1`, source)
	exec(`INSERT INTO filter_subscriptions (id, name, url, type) VALUES ('00000000-0000-0000-0000-0000000000f1', 'list', 'https://lists.example.com/a.txt', 'ip')`)
	exec(`INSERT INTO filter_subscription_host_exclusions (subscription_id, proxy_host_id) VALUES ('00000000-0000-0000-0000-0000000000f1', $1)`, source)
	exec(`INSERT INTO proxy_host_log_rules (proxy_host_id, skip_all, skip_paths) VALUES ($1, false, '{/health}')`, source)
	exec(`INSERT INTO challenge_configs (proxy_host_id, enabled, challenge_type, site_key, secret_key) VALUES ($1, true, 'turnstile', 'site', 'secret')`, source)
	exec(`INSERT INTO proxy_host_monitor (proxy_host_id, alerts) VALUES ($1, false)`, source)

	hosts := NewProxyHostRepository(wrapped)
	if err := hosts.CopyOwnRows(ctx, source, clone); err != nil {
		t.Fatal(err)
	}
	for table, where := range map[string]string{
		"host_exploit_rule_exclusions":        "uri_pattern = '^/api/'",
		"filter_subscription_host_exclusions": "true",
		"proxy_host_log_rules":                "skip_paths = '{/health}'",
		"challenge_configs":                   "challenge_type = 'turnstile' AND secret_key = 'secret'",
		"proxy_host_monitor":                  "NOT alerts",
	} {
		if n := count(`SELECT count(*) FROM `+table+` WHERE proxy_host_id = $1 AND `+where, clone); n != 1 {
			t.Errorf("%s: the clone has %d rows, want 1", table, n)
		}
	}
	// A source without any of it copies nothing.
	if err := hosts.CopyOwnRows(ctx, host("plain.example.com"), host("plain2.example.com")); err != nil {
		t.Fatal(err)
	}

	geo := NewGeoRepository(wrapped)
	exec(`INSERT INTO geo_restrictions (proxy_host_id, enabled, mode, countries, allowed_ips, blocked_cloud_providers) VALUES ($1, true, 'whitelist', '{KR}', '{192.0.2.5}', '{aws}')`, source)
	exec(`INSERT INTO geo_restrictions (proxy_host_id, enabled, mode, countries) VALUES ($1, true, 'whitelist', '{KR}')`, clone)
	for _, id := range []string{source, clone} {
		if err := geo.Delete(ctx, id); err != nil {
			t.Fatal(err)
		}
	}
	if n := count(`SELECT count(*) FROM geo_restrictions WHERE proxy_host_id = $1 AND NOT enabled AND countries = '{}' AND allowed_ips = '{}' AND blocked_cloud_providers = '{aws}'`, source); n != 1 {
		t.Error("removing the country rules took the cloud provider rules with them")
	}
	if n := count(`SELECT count(*) FROM geo_restrictions WHERE proxy_host_id = $1`, clone); n != 0 {
		t.Error("a row that held only country rules is still there")
	}

	certs := NewCertificateRepository(wrapped)
	cert := func(status, provider, pem, account string) (id string) {
		t.Helper()
		if err := db.QueryRow(`INSERT INTO certificates (domain_names, status, provider, certificate_pem, acme_account) VALUES ('{x.example.com}', $1, $2, NULLIF($3, ''), $4) RETURNING id::text`,
			status, provider, pem, account).Scan(&id); err != nil {
			t.Fatal(err)
		}
		return id
	}
	waiting := cert("error", "letsencrypt", "", `{"email":"a@example.com","registration":{"uri":"https://ca.example.com/acct/1"}}`)
	unused := cert("error", "letsencrypt", "", `{}`)
	expired := cert("error", "letsencrypt", "PEM", `{}`)
	for _, id := range []string{waiting, expired} {
		exec(`UPDATE proxy_hosts SET certificate_id = $1, ssl_enabled = true, enabled = true WHERE id = $2`, id, host(id[:8]+".example.com"))
	}
	failed, err := certs.FailedInUse(ctx)
	if err != nil || len(failed) != 1 || failed[0].ID != waiting {
		t.Errorf("certificates to order again: %+v, %v (unused %s)", failed, err, unused)
	}
	if accounts, err := certs.RecentACMEAccounts(ctx); err != nil || len(accounts) != 1 {
		t.Errorf("ACME accounts: %d, %v, want 1", len(accounts), err)
	}
}
