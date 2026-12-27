package database

import (
	"database/sql"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// Rows older versions stored: a list without a name was named by its whole
// address, and a download error quoted it. Both lose the key, nothing else
// changes, and the next boot leaves them alone.
func TestUpgradeTakesKeysOutOfBlocklistRows(t *testing.T) {
	entries := append(upgradeEntriesContaining(t, "split_part(name, '?', 1)"), upgradeEntriesContaining(t, `WHERE last_error ~ '"https?://`)...)
	if len(entries) != 2 {
		t.Fatalf("found %d upgrade entries for the keys of blocklists, want 2", len(entries))
	}
	initSQL := mustReadFile(t, filepath.Join("migrations", "001_init.sql"))
	for _, e := range entries {
		if documented := "--   " + strings.ReplaceAll(e, "\n", "\n--   ") + ";"; !strings.Contains(initSQL, documented) {
			t.Errorf("001_init.sql does not document the upgrade as it runs; want it to contain\n%s", documented)
		}
	}

	dsn := os.Getenv("NPG_TEST_DATABASE_URL")
	if dsn == "" {
		t.Skip("NPG_TEST_DATABASE_URL not set — skipping DB-backed test")
	}
	db, err := sql.Open("postgres", dsn)
	if err != nil {
		t.Fatalf("open test database: %v", err)
	}
	t.Cleanup(func() { db.Close() })
	schema := fmt.Sprintf("npg_test_blocklist_keys_%d", time.Now().UnixNano())
	if _, err := db.Exec(`CREATE SCHEMA ` + schema + `; CREATE TABLE ` + schema + `.filter_subscriptions (url text NOT NULL, name varchar(255) NOT NULL, last_error text)`); err != nil {
		t.Fatalf("set up: %v", err)
	}
	t.Cleanup(func() {
		if _, err := db.Exec(`DROP SCHEMA ` + schema + ` CASCADE`); err != nil {
			t.Logf("drop schema %s: %v", schema, err)
		}
	})

	type row struct{ url, name, lastError, wantName, wantError string }
	const get = "invalid input: could not fetch the list URL: Get "
	rows := []row{
		{"https://a.example.com/l.txt?apikey=DEMOKEY", "https://a.example.com/l.txt?apikey=DEMOKEY", get + `"https://a.example.com/l.txt?apikey=DEMOKEY": EOF`,
			"https://a.example.com/l.txt", get + `"https://a.example.com/l.txt?[redacted]": EOF`},
		{"https://me:DEMOKEY@b.example.com/l.txt", "https://me:DEMOKEY@b.example.com/l.txt", get + `"https://me:***@b.example.com/l.txt": EOF`,
			"https://b.example.com/l.txt", get + `"https://b.example.com/l.txt": EOF`},
		{"https://c.example.com/l.txt?DEMOKEY", "My list?", "the list URL returned HTTP 403",
			"My list?", "the list URL returned HTTP 403"},
		{"https://d.example.com/a@b/l.txt", "https://d.example.com/a@b/l.txt", get + `"https://d.example.com/a@b/l.txt": EOF`,
			"https://d.example.com/a@b/l.txt", get + `"https://d.example.com/a@b/l.txt": EOF`},
		{"https://e.example.com?m=a@DEMOKEY", "https://e.example.com?m=a@DEMOKEY", get + `"https://e.example.com?m=a@DEMOKEY": EOF`,
			"https://e.example.com", get + `"https://e.example.com?[redacted]": EOF`},
	}
	for _, r := range rows {
		if _, err := db.Exec(`INSERT INTO `+schema+`.filter_subscriptions VALUES ($1, $2, $3)`, r.url, r.name, r.lastError); err != nil {
			t.Fatalf("insert: %v", err)
		}
	}
	for boot := 1; boot <= 2; boot++ {
		for _, e := range entries {
			if _, err := db.Exec(strings.ReplaceAll(e, "public.", schema+".")); err != nil {
				t.Fatalf("boot %d: %v", boot, err)
			}
		}
		for _, r := range rows {
			var name, lastError string
			if err := db.QueryRow(`SELECT name, last_error FROM `+schema+`.filter_subscriptions WHERE url = $1`, r.url).Scan(&name, &lastError); err != nil {
				t.Fatalf("read %s: %v", r.url, err)
			}
			if name != r.wantName || lastError != r.wantError {
				t.Errorf("boot %d, %s:\n name %q, want %q\n error %q\n want  %q", boot, r.url, name, r.wantName, lastError, r.wantError)
			}
		}
	}
}
