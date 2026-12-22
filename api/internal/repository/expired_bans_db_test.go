package repository

import (
	"context"
	"sort"
	"testing"
)

// Every ban whose time is up goes, manual ones on one host included, and the
// cached list of each host it was on goes with it.
func TestDeleteExpiredBansAgainstTheDatabase(t *testing.T) {
	db, _ := openSchemaTestDB(t)
	cache := &fakeActiveBanCache{}
	repo := &RateLimitRepository{db: db, cache: cache}
	const hostA = "00000000-0000-4000-8000-00000000c001"
	mustExec(t, db,
		`CREATE TABLE banned_ips (
			id uuid DEFAULT gen_random_uuid() PRIMARY KEY, proxy_host_id uuid,
			ip_address varchar(45) NOT NULL, reason varchar(255), fail_count int DEFAULT 0,
			banned_at timestamptz DEFAULT now(), expires_at timestamptz,
			is_permanent boolean DEFAULT false, created_at timestamptz DEFAULT now(),
			is_auto_banned boolean DEFAULT false)`,
		`INSERT INTO banned_ips (proxy_host_id, ip_address, is_permanent, expires_at, is_auto_banned) VALUES
			('`+hostA+`', '192.0.2.1', false, now() - interval '1 minute', false),
			('`+hostA+`', '192.0.2.2', false, now() - interval '1 minute', true),
			(NULL, '192.0.2.3', false, now() - interval '1 minute', false),
			('`+hostA+`', '192.0.2.4', false, now() + interval '1 hour', false),
			(NULL, '192.0.2.5', true, NULL, false)`,
	)
	bans, err := repo.DeleteExpiredBans(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, b := range bans {
		got = append(got, b.IPAddress)
		if global := b.IPAddress == "192.0.2.3"; global != (b.ProxyHostID == nil) {
			t.Errorf("%s: host = %v", b.IPAddress, b.ProxyHostID)
		}
	}
	sort.Strings(got)
	assertDeletedKeys(t, got, []string{"192.0.2.1", "192.0.2.2", "192.0.2.3"})
	assertDeletedKeys(t, cache.deleted, []string{"banned_ips:active:global", "banned_ips:active:host:" + hostA})
	var left int
	if err := db.QueryRow(`SELECT count(*) FROM banned_ips`).Scan(&left); err != nil || left != 2 {
		t.Errorf("%d bans left (err %v), want the 2 that still hold", left, err)
	}
}
