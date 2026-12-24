package repository

import (
	"context"
	"sort"
	"testing"

	"nginx-proxy-guard/internal/database"
)

// The redirect host search matches a source domain or the target as the list
// shows it (scheme://domain/path, "auto" as http(s)), case-insensitively, with
// LIKE wildcards taken literally; the total counts the matches and paging
// applies to them.
func TestRedirectHostSearchAgainstTheDatabase(t *testing.T) {
	db := openBackupTestDB(t)
	repo := NewRedirectHostRepository(&database.DB{DB: db})
	ctx := context.Background()
	mustExec(t, db, `INSERT INTO redirect_hosts (domain_names, forward_scheme, forward_domain_name, forward_path, created_at) VALUES
		('{old.example.com,www.old.example.com}', 'auto',  'new.example.com',  '',         now() - interval '4 minutes'),
		('{shop.example.net}',                     'http',  'store.example.org', '/sale',    now() - interval '3 minutes'),
		('{Blog.Example.com}',                     'https', 'medium.example.com', '/@me',    now() - interval '2 minutes'),
		('{promo.example.com}',                    'https', 'example.com',       '/50%_off', now() - interval '1 minute')`)

	tests := []struct {
		search string
		want   []string // first source domain of each match
	}{
		{"", []string{"Blog.Example.com", "old.example.com", "promo.example.com", "shop.example.net"}},
		{"old.example", []string{"old.example.com"}},
		{"www.old", []string{"old.example.com"}},            // a second source domain
		{"store.example.org", []string{"shop.example.net"}}, // the target domain
		{"https://new.example.com", []string{"old.example.com"}},
		{"http(s)://new.example.com", []string{"old.example.com"}}, // as the list shows "auto"
		{"http(s)://store", nil},                                   // a fixed protocol is shown as it is
		{"http://store", []string{"shop.example.net"}},
		{"/sale", []string{"shop.example.net"}}, // the target path
		{"BLOG.example", []string{"Blog.Example.com"}},
		{"50%_off", []string{"promo.example.com"}},
		{"%", []string{"promo.example.com"}}, // literal, not "anything"
		{"_", []string{"promo.example.com"}},
		{`\`, nil},
		{"nothing.example", nil},
	}
	for _, tt := range tests {
		t.Run(tt.search, func(t *testing.T) {
			hosts, total, err := repo.Search(ctx, 1, 50, tt.search)
			if err != nil {
				t.Fatal(err)
			}
			var got []string
			for _, h := range hosts {
				got = append(got, h.DomainNames[0])
			}
			sort.Strings(got)
			if !equalStrings(got, tt.want) {
				t.Errorf("search %q = %v, want %v", tt.search, got, tt.want)
			}
			if total != len(tt.want) {
				t.Errorf("total = %d, want %d: it must count the matches", total, len(tt.want))
			}
		})
	}

	t.Run("paging applies to the matches, newest first", func(t *testing.T) {
		hosts, total, err := repo.Search(ctx, 2, 1, "example.com")
		if err != nil {
			t.Fatal(err)
		}
		if total != 3 || len(hosts) != 1 || hosts[0].DomainNames[0] != "Blog.Example.com" {
			t.Fatalf("page 2 of 1: total=%d %v", total, hosts)
		}
	})
	t.Run("List still lists every redirect", func(t *testing.T) {
		hosts, total, err := repo.List(ctx, 1, 50)
		if err != nil || total != 4 || len(hosts) != 4 {
			t.Fatalf("List: total=%d rows=%d err=%v", total, len(hosts), err)
		}
	})
}
