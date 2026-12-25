package repository

import (
	"context"
	"testing"

	"nginx-proxy-guard/internal/database"
	"nginx-proxy-guard/internal/model"
)

func TestWriteProtection(t *testing.T) {
	db := openBackupTestDB(t)
	repo := NewProxyHostRepository(&database.DB{DB: db})
	ctx := context.Background()
	add := func(name string) (id string) {
		t.Helper()
		if err := db.QueryRow(`INSERT INTO proxy_hosts (domain_names, forward_host, waf_since) VALUES (ARRAY[$1], '192.0.2.10', now() - interval '9 days') RETURNING id::text`, name).Scan(&id); err != nil {
			t.Fatal(err)
		}
		return id
	}
	a, b := add("a.example.com"), add("b.example.com")
	stored := func(id string) model.StoredProtection {
		t.Helper()
		hosts, err := repo.ListProtectionValues(ctx)
		if err != nil {
			t.Fatal(err)
		}
		for i := range hosts {
			if hosts[i].ID == id {
				return model.StoredProtectionOf(&hosts[i])
			}
		}
		t.Fatalf("host %s is gone", id)
		return model.StoredProtection{}
	}
	from := stored(a)
	to, _ := model.ValuesOfProtection(model.ProtectionStrong, model.WAFStateBlocking)

	// b was changed by somebody else after it was read: it keeps what it has.
	stale := from
	stale.WAFAnomalyThreshold = 77
	written, since, err := repo.WriteProtection(ctx, []ProtectionWrite{{ID: a, From: from, To: to}, {ID: b, From: stale, To: to}})
	if err != nil || len(written) != 1 || written[0] != a {
		t.Fatalf("written %v, %v", written, err)
	}
	if stored(a) != to || stored(b) != from {
		t.Errorf("a %+v, b %+v", stored(a), stored(b))
	}
	fresh := func(id string) (recent bool) {
		if err := db.QueryRow(`SELECT waf_since > now() - interval '1 minute' FROM proxy_hosts WHERE id = $1`, id).Scan(&recent); err != nil {
			t.Fatal(err)
		}
		return recent
	}
	if !fresh(a) || fresh(b) {
		t.Error("the WAF runs with these values since now on a, and since before on b")
	}

	// nginx refused it: the host has its values back, running since the same day.
	had := since[a]
	if _, _, err := repo.WriteProtection(ctx, []ProtectionWrite{{ID: a, From: to, To: from, Since: &had}}); err != nil || stored(a) != from || fresh(a) {
		t.Errorf("taken back: %+v, fresh %v, %v", stored(a), fresh(a), err)
	}
	if back, err := repo.WAFSince(ctx, []string{a}); err != nil || !back[a].Equal(had) {
		t.Errorf("since %v, want %v, %v", back[a], had, err)
	}
	if _, _, err := repo.WriteProtection(ctx, []ProtectionWrite{{ID: a, From: from, To: to}}); err != nil {
		t.Fatal(err)
	}

	// Exploit blocking alone does not start the clock of the WAF again.
	if _, err := db.Exec(`UPDATE proxy_hosts SET waf_since = now() - interval '9 days' WHERE id = $1`, a); err != nil {
		t.Fatal(err)
	}
	only := to
	only.BlockExploits = false
	if _, _, err := repo.WriteProtection(ctx, []ProtectionWrite{{ID: a, From: to, To: only}}); err != nil || fresh(a) {
		t.Errorf("clock restarted: %v", err)
	}

	// All or none: a value the column refuses takes the others back too.
	bad := to
	bad.WAFParanoiaLevel = 9
	if _, _, err := repo.WriteProtection(ctx, []ProtectionWrite{{ID: b, From: from, To: to}, {ID: a, From: only, To: bad}}); err == nil {
		t.Error("a value out of range was written")
	}
	if stored(b) != from {
		t.Errorf("b kept a change of a write that failed: %+v", stored(b))
	}

	// A host that follows runs with these values since the later of both days.
	if _, err := db.Exec(`DELETE FROM global_waf`); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`UPDATE proxy_hosts SET waf_use_global = true WHERE id = $1`, b); err != nil {
		t.Fatal(err)
	}
	old, err := repo.WAFSince(ctx, []string{a, b})
	if err != nil || len(old) != 2 {
		t.Fatalf("%v, %v", old, err)
	}
	if _, err := db.Exec(`INSERT INTO global_waf (enabled, mode, waf_since) VALUES (true, 'detection', now())`); err != nil {
		t.Fatal(err)
	}
	now, err := repo.WAFSince(ctx, []string{a, b})
	if err != nil || !now[a].Equal(old[a]) || !now[b].After(old[b]) {
		t.Errorf("before %v, after %v, %v", old, now, err)
	}
}

// The reminder is for a host that began to log by a change, not for one that
// has logged for longer than anybody has counted.
func TestRecordedForAWeekAgainstTheDatabase(t *testing.T) {
	db := openBackupTestDB(t)
	ctx := context.Background()
	repo := NewProxyHostRepository(&database.DB{DB: db})
	exec := func(query string, args ...any) {
		t.Helper()
		if _, err := db.Exec(query, args...); err != nil {
			t.Fatal(err)
		}
	}
	exec(`CREATE TABLE IF NOT EXISTS schema_migrations (version VARCHAR(255) PRIMARY KEY, applied_at TIMESTAMPTZ DEFAULT now())`)
	var id string
	if err := db.QueryRow(`INSERT INTO proxy_hosts (domain_names, forward_host) VALUES ('{recorded.example.com}', '192.0.2.1') RETURNING id::text`).Scan(&id); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name                  string
		host, forAll, upgrade int // days ago
		follows, seeded       bool
		want                  bool
	}{
		{name: "new today", host: 0, upgrade: 30},
		{name: "changed eight days ago", host: 8, upgrade: 30, want: true},
		{name: "changed three weeks ago", host: 21, upgrade: 30},
		{name: "like this since before the upgrade", host: 8, upgrade: 8},
		{name: "follows a default changed eight days ago", host: 60, forAll: 8, upgrade: 60, follows: true, want: true},
		{name: "follows a default older than the upgrade", host: 8, forAll: 8, upgrade: 8, follows: true},
		{name: "a new install, eight days old", host: 8, forAll: 8, upgrade: 8, follows: true, seeded: true, want: true},
	} {
		global := "6e706700-0000-4000-8000-0000000000ff"
		if tc.seeded {
			global = model.SeededGlobalWAFID
		}
		exec(`DELETE FROM global_waf`)
		exec(`INSERT INTO global_waf (id, enabled, mode, waf_since) VALUES ($1, true, 'detection', now() - make_interval(days => $2))`, global, tc.forAll)
		exec(`INSERT INTO schema_migrations (version, applied_at) VALUES ('waf_since_v1', now() - make_interval(days => $1) + interval '1 minute')
			ON CONFLICT (version) DO UPDATE SET applied_at = EXCLUDED.applied_at`, tc.upgrade)
		exec(`UPDATE proxy_hosts SET waf_since = now() - make_interval(days => $2), waf_use_global = $3 WHERE id = $1`, id, tc.host, tc.follows)
		got, err := repo.RecordedForAWeek(ctx, []string{id})
		if err != nil || (len(got) == 1) != tc.want {
			t.Errorf("%s: %v, %v; want %v", tc.name, got, err, tc.want)
		}
	}
}

// The default for all hosts can be put back as it was, or away again.
func TestGlobalWAFSnapshot(t *testing.T) {
	db, _ := openSchemaTestDB(t)
	repo, ctx := NewGlobalWAFRepository(db), context.Background()
	on := true
	for _, start := range []string{``, `INSERT INTO global_waf (enabled, mode, paranoia_level, waf_since, updated_at) VALUES (true, 'detection', 2, now() - interval '6 days', now() - interval '6 days')`} {
		if _, err := db.Exec(`DELETE FROM global_waf`); err != nil {
			t.Fatal(err)
		}
		if start != "" {
			if _, err := db.Exec(start); err != nil {
				t.Fatal(err)
			}
		}
		read := func() (row string) {
			if err := db.QueryRow(`SELECT COALESCE((SELECT row_to_json(g)::text FROM global_waf g), 'none')`).Scan(&row); err != nil {
				t.Fatal(err)
			}
			return row
		}
		before := read()
		putBack, err := repo.Snapshot(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := repo.Upsert(ctx, &model.UpdateGlobalWAFRequest{Enabled: &on, Mode: "blocking"}); err != nil || read() == before {
			t.Fatalf("not changed: %v", err)
		}
		if err := putBack(ctx); err != nil || read() != before {
			t.Errorf("%s\nwant %s, %v", read(), before, err)
		}
	}
}

// Several rules go into one exception, all or none.
func TestAddExclusions(t *testing.T) {
	db, _ := openSchemaTestDB(t)
	repo, ctx := NewWAFRepository(&database.DB{DB: db}), context.Background()
	var host string
	if err := db.QueryRow(`INSERT INTO proxy_hosts (domain_names, forward_host) VALUES (ARRAY['x.example.com'], '192.0.2.10') RETURNING id::text`).Scan(&host); err != nil {
		t.Fatal(err)
	}
	scope := model.WAFRuleExclusion{ScopeType: model.WAFScopeParam, ScopeValue: "content"}
	if added, err := repo.AddExclusions(ctx, host, []int{941100, 941160, 941100}, scope, "ordinary use", "demo"); err != nil || len(added) != 2 {
		t.Fatalf("added %v, %v", added, err)
	}
	added, err := repo.AddExclusions(ctx, host, []int{941160, 942100}, scope, "", "")
	if err != nil || len(added) != 1 || added[0] != 942100 {
		t.Fatalf("added %v, %v: a rule that is there is not added again", added, err)
	}
	if err := repo.RemoveExclusions(ctx, host, added, scope); err != nil {
		t.Fatal(err)
	}
	if left, err := repo.GetExclusionsByProxyHost(ctx, host); err != nil || len(left) != 2 {
		t.Errorf("left %v, %v", left, err)
	}
}
