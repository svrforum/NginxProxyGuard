package repository

import (
	"context"
	"sort"
	"testing"

	"nginx-proxy-guard/internal/model"
)

// The banned-IP search matches the address as text: a full address or any
// part of one, IPv6 hex in either case, combined with the tab, host and type
// filters, with the total following the search. Expired bans stay out.
func TestBannedIPSearchAgainstTheDatabase(t *testing.T) {
	db, _ := openSchemaTestDB(t)
	repo := &RateLimitRepository{db: db}
	ctx := context.Background()
	const hostA = "00000000-0000-4000-8000-00000000c001"
	mustExec(t, db,
		`CREATE TABLE banned_ips (
			id uuid DEFAULT gen_random_uuid() PRIMARY KEY, proxy_host_id uuid,
			ip_address varchar(45) NOT NULL, reason varchar(255), fail_count int DEFAULT 0,
			banned_at timestamptz DEFAULT now(), expires_at timestamptz,
			is_permanent boolean DEFAULT false, created_at timestamptz DEFAULT now(),
			is_auto_banned boolean DEFAULT false)`,
		`INSERT INTO banned_ips (proxy_host_id, ip_address, reason, is_permanent, expires_at, is_auto_banned) VALUES
			(NULL, '192.0.2.10', '', true, NULL, false),
			(NULL, '192.0.2.200', 'WAF rule 942100', false, now() + interval '1 hour', true),
			(NULL, '192.0.2.99', '', false, now() - interval '1 hour', false),
			(NULL, '198.51.100.7', '', true, NULL, false),
			(NULL, '2001:DB8::1', '', true, NULL, false),
			(NULL, '10.0.0.0/8', '', true, NULL, false),
			('`+hostA+`', '192.0.2.10', 'fail2ban', true, NULL, true),
			('`+hostA+`', '203.0.113.5', '', true, NULL, false)`,
	)
	host := hostA
	tests := []struct {
		name   string
		list   func(search string) ([]string, int, error)
		search string
		want   []string
	}{
		{"global: a prefix", globalList(repo, ctx, ""), "192.0.2.", []string{"192.0.2.10", "192.0.2.200"}},
		{"global: a whole address", globalList(repo, ctx, ""), "192.0.2.10", []string{"192.0.2.10"}},
		{"global: a middle part", globalList(repo, ctx, ""), "51.100", []string{"198.51.100.7"}},
		{"global: IPv6 typed in lower case", globalList(repo, ctx, ""), "2001:db8::", []string{"2001:DB8::1"}},
		{"global: a CIDR suffix", globalList(repo, ctx, ""), "/8", []string{"10.0.0.0/8"}},
		{"global: no match", globalList(repo, ctx, ""), "203.0.113.", nil},
		{"global: with the type filter", globalList(repo, ctx, "auto"), "192.0.2.", []string{"192.0.2.200"}},
		{"global: no search lists every active ban", globalList(repo, ctx, ""), "", []string{"10.0.0.0/8", "192.0.2.10", "192.0.2.200", "198.51.100.7", "2001:DB8::1"}},
		{"per-host tab", func(s string) ([]string, int, error) {
			return ips(repo.ListHostBannedIPs(ctx, "", s, 1, 50))
		}, "203.", []string{"203.0.113.5"}},
		{"one host", func(s string) ([]string, int, error) {
			return ips(repo.ListBannedIPs(ctx, &host, "", s, 1, 50))
		}, "192.0.2.", []string{"192.0.2.10"}},
		{"every ban", func(s string) ([]string, int, error) {
			return ips(repo.ListBannedIPs(ctx, nil, "", s, 1, 50))
		}, "192.0.2.1", []string{"192.0.2.10", "192.0.2.10"}},
		// The handler refuses these; the repository still treats them as text.
		{"a LIKE wildcard is literal", globalList(repo, ctx, ""), "%", nil},
		{"an underscore is literal", globalList(repo, ctx, ""), "192_0", nil},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, total, err := tt.list(tt.search)
			if err != nil {
				t.Fatal(err)
			}
			if !equalStrings(got, tt.want) {
				t.Errorf("search %q = %v, want %v", tt.search, got, tt.want)
			}
			if total != len(tt.want) {
				t.Errorf("total = %d, want %d: it must follow the search", total, len(tt.want))
			}
		})
	}
}

func globalList(repo *RateLimitRepository, ctx context.Context, banType string) func(string) ([]string, int, error) {
	return func(search string) ([]string, int, error) {
		return ips(repo.ListGlobalBannedIPs(ctx, banType, search, 1, 50))
	}
}

// ips returns the addresses of a list, sorted, and its total.
func ips(res *model.BannedIPListResponse, err error) ([]string, int, error) {
	if err != nil {
		return nil, 0, err
	}
	var got []string
	for _, b := range res.Data {
		got = append(got, b.IPAddress)
	}
	sort.Strings(got)
	return got, res.Total, nil
}

func equalStrings(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}
