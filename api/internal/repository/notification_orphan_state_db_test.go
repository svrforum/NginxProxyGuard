package repository

import (
	"context"
	"testing"

	"nginx-proxy-guard/internal/database"
)

// A deleted certificate or DDNS record can never be checked again, so its
// 'failing' state row must not stay in the daily summary forever (#436).
func TestNotificationOrphanStates(t *testing.T) {
	db := openBackupTestDB(t)
	ctx := context.Background()
	repo := NewNotificationRepository(&database.DB{DB: db})

	var certID, provID, ddnsID string
	if err := db.QueryRow(`INSERT INTO certificates (domain_names) VALUES ('{a.example.com}') RETURNING id::text`).Scan(&certID); err != nil {
		t.Fatal(err)
	}
	if err := db.QueryRow(`INSERT INTO dns_providers (name, provider_type) VALUES ('p', 'dynu') RETURNING id::text`).Scan(&provID); err != nil {
		t.Fatal(err)
	}
	if err := db.QueryRow(`INSERT INTO ddns_records (hostname, dns_provider_id) VALUES ('h.example.com', $1) RETURNING id::text`, provID).Scan(&ddnsID); err != nil {
		t.Fatal(err)
	}
	const goneCert = "00000000-0000-0000-0000-00000000c0de"
	const goneDDNS = "00000000-0000-0000-0000-00000000dd05"
	for _, s := range [][2]string{
		{"cert.renewal_failed", certID},
		{"cert.renewal_failed", goneCert},
		{"ddns.sync_failed", ddnsID},
		{"ddns.sync_failed", goneDDNS},
		{"backup.failed", "scheduled"}, // not tied to a row: always kept
	} {
		if err := repo.SetState(ctx, s[0], s[1], "", "failing", "x"); err != nil {
			t.Fatal(err)
		}
	}

	subjects := func() map[string]bool {
		t.Helper()
		got, err := repo.OutstandingFailures(ctx)
		if err != nil {
			t.Fatal(err)
		}
		m := map[string]bool{}
		for _, f := range got {
			m[f.Subject] = true
		}
		return m
	}
	want := map[string]bool{certID: true, ddnsID: true, "scheduled": true}
	if got := subjects(); len(got) != len(want) || !got[certID] || !got[ddnsID] || !got["scheduled"] {
		t.Fatalf("outstanding before prune = %v, want %v", got, want)
	}

	n, err := repo.PruneOrphanStates(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if n != 2 {
		t.Fatalf("pruned %d rows, want 2", n)
	}
	var left int
	if err := db.QueryRow(`SELECT count(*) FROM notification_state`).Scan(&left); err != nil {
		t.Fatal(err)
	}
	if left != 3 {
		t.Fatalf("%d state rows left, want 3", left)
	}
}
