package repository

import (
	"context"
	"fmt"
	"strings"

	"github.com/lib/pq"

	"nginx-proxy-guard/internal/database"
	"nginx-proxy-guard/internal/model"
)

// domainOwners returns the web and redirect hosts that answer to these names,
// by lower-cased name: nginx does not tell upper from lower case, and of two
// hosts with one name it serves only the first. A web host wins, as its file is
// read first. One that is off answers to nothing: a redirect may take its names
// over. Between two web hosts the older rule holds, a name belongs to one of
// them whether it is on or off (webHostsOff).
func domainOwners(ctx context.Context, db *database.DB, names []string, webHostsOff bool) (map[string]model.DomainOwner, error) {
	owners := map[string]model.DomainOwner{}
	if len(names) == 0 {
		return owners, nil
	}
	lower := make([]string, len(names))
	for i, n := range names {
		lower[i] = strings.ToLower(n)
	}
	rows, err := db.QueryContext(ctx, `
		SELECT lower(d), 'redirect', r.id::text FROM redirect_hosts r, unnest(r.domain_names) d
		WHERE lower(d) = ANY($1::text[]) AND r.enabled
		UNION ALL
		SELECT lower(d), 'proxy', p.id::text FROM proxy_hosts p, unnest(p.domain_names) d
		WHERE lower(d) = ANY($1::text[]) AND COALESCE(p.proxy_type, 'http') = 'http' AND (p.enabled OR $2)`, pq.Array(lower), webHostsOff)
	if err != nil {
		return nil, fmt.Errorf("failed to look up domains: %w", err)
	}
	defer rows.Close()
	for rows.Next() {
		var name string
		var o model.DomainOwner
		if err := rows.Scan(&name, &o.Kind, &o.ID); err != nil {
			return nil, fmt.Errorf("failed to look up domains: %w", err)
		}
		if owners[name].Kind != model.DomainOwnerProxy {
			owners[name] = o
		}
	}
	return owners, rows.Err()
}

// DomainOwners returns the hosts that keep a web host from having these names.
func (r *ProxyHostRepository) DomainOwners(ctx context.Context, names []string) (map[string]model.DomainOwner, error) {
	return domainOwners(ctx, r.db, names, true)
}

// DomainOwners returns the hosts that keep a redirect host from having these names.
func (r *RedirectHostRepository) DomainOwners(ctx context.Context, names []string) (map[string]model.DomainOwner, error) {
	return domainOwners(ctx, r.db, names, false)
}
