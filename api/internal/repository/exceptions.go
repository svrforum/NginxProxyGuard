package repository

import (
	"context"
	"database/sql"
	"fmt"

	"nginx-proxy-guard/internal/model"
)

// ExceptionRow is a stored exception, and whether what it is an exception from
// is switched on where it is stored (On; true where there is no such switch).
type ExceptionRow struct {
	model.Exception
	On bool
}

type ExceptionRepository struct{ db *sql.DB }

func NewExceptionRepository(db *sql.DB) *ExceptionRepository { return &ExceptionRepository{db: db} }

// List returns every stored exception but those in the system settings. Texts
// that hold several entries (rate limits, bots, exploit paths) come as they are.
// A domain name in an access list is stored as "deny all" with the name beside
// it, so that an older version refuses rather than lets everybody in.
func (r *ExceptionRepository) List(ctx context.Context) ([]ExceptionRow, error) {
	rows, err := r.db.QueryContext(ctx, `
		SELECT kind, host_id, value, is_name, ref_id, ref_name, rule_id, scope_type, scope_value, reason, by_whom, at, is_on, hosts FROM (
			SELECT 'priority' AS kind, g.proxy_host_id::text AS host_id, v AS value, false AS is_name, '' AS ref_id, '' AS ref_name,
			       '' AS rule_id, '' AS scope_type, '' AS scope_value, '' AS reason, '' AS by_whom, NULL::timestamptz AS at, true AS is_on, 0 AS hosts
			FROM geo_restrictions g, unnest(g.allowed_ips) v
			UNION ALL
			SELECT 'priority', g.proxy_host_id::text, v, true, '', '', '', '', '', '', '', NULL, true, 0 FROM geo_restrictions g, unnest(g.allowed_hostnames) v
			UNION ALL
			SELECT 'country', '', v, false, '', '', '', '', '', '', '', NULL, COALESCE(g.enabled, false), 0 FROM global_geo_restrictions g, unnest(g.allowed_ips) v
			UNION ALL
			SELECT 'country', '', v, true, '', '', '', '', '', '', '', NULL, COALESCE(g.enabled, false), 0 FROM global_geo_restrictions g, unnest(g.allowed_hostnames) v
			UNION ALL
			SELECT 'access_list', '', COALESCE(i.hostname, i.address), i.hostname IS NOT NULL, l.id::text, l.name, '', '', '', COALESCE(i.description, ''), '', NULL, true
		, (SELECT count(*) FROM proxy_hosts h WHERE h.access_list_id = l.id)	FROM access_list_items i JOIN access_lists l ON l.id = i.access_list_id WHERE i.directive = 'allow' OR i.hostname IS NOT NULL
			UNION ALL
			SELECT 'rate_limit', l.proxy_host_id::text, l.whitelist_ips, false, '', '', '', '', '', '', '', NULL, COALESCE(l.enabled, false), 0 FROM rate_limits l WHERE l.whitelist_ips <> ''
			UNION ALL
			SELECT 'rate_limit', l.proxy_host_id::text, v, true, '', '', '', '', '', '', '', NULL, COALESCE(l.enabled, false), 0 FROM rate_limits l, unnest(l.whitelist_hostnames) v
			UNION ALL
			SELECT 'rate_limit', '', l.whitelist_ips, false, '', '', '', '', '', '', '', NULL, COALESCE(l.enabled, false), 0 FROM global_rate_limits l WHERE l.whitelist_ips <> ''
			UNION ALL
			SELECT 'rate_limit', '', v, true, '', '', '', '', '', '', '', NULL, COALESCE(l.enabled, false), 0 FROM global_rate_limits l, unnest(l.whitelist_hostnames) v
			UNION ALL
			SELECT 'paths', u.proxy_host_id::text, v, false, '', '', '', '', '', '', '', NULL, COALESCE(u.enabled, false), 0 FROM uri_blocks u, unnest(u.exception_ips) v
			UNION ALL
			SELECT 'paths', u.proxy_host_id::text, v, true, '', '', '', '', '', '', '', NULL, COALESCE(u.enabled, false), 0 FROM uri_blocks u, unnest(u.exception_hostnames) v
			UNION ALL
			SELECT 'paths', '', v, false, '', '', '', '', '', '', '', NULL, COALESCE(u.enabled, false), 0 FROM global_uri_blocks u, unnest(u.exception_ips) v
			UNION ALL
			SELECT 'paths', '', v, true, '', '', '', '', '', '', '', NULL, COALESCE(u.enabled, false), 0 FROM global_uri_blocks u, unnest(u.exception_hostnames) v
			UNION ALL
			SELECT 'waf_rule', e.proxy_host_id::text, COALESCE(e.rule_description, ''), false, '', '', e.rule_id::text, e.scope_type, e.scope_value,
			       COALESCE(e.reason, ''), COALESCE(e.disabled_by, ''), e.created_at, true, 0 FROM waf_rule_exclusions e
			UNION ALL
			SELECT 'waf_rule', '', COALESCE(e.rule_description, ''), false, '', '', e.rule_id, 'host', '', COALESCE(e.reason, ''), COALESCE(e.disabled_by, ''), e.created_at, true
		, 0	FROM global_waf_rule_exclusions e
			UNION ALL
			SELECT 'exploit_rule', e.proxy_host_id::text, COALESCE(e.uri_pattern, ''), false, b.id::text, b.name, '', '', '', COALESCE(e.reason, ''), COALESCE(e.disabled_by, ''), e.created_at, b.enabled
		, 0	FROM host_exploit_rule_exclusions e JOIN exploit_block_rules b ON b.id = e.rule_id
			UNION ALL
			SELECT 'exploit_rule', '', COALESCE(e.uri_pattern, ''), false, b.id::text, b.name, '', '', '', COALESCE(e.reason, ''), COALESCE(e.disabled_by, ''), e.created_at, b.enabled
		, 0	FROM global_exploit_rule_exclusions e JOIN exploit_block_rules b ON b.id = e.rule_id
			UNION ALL
			SELECT 'exploit_paths', h.id::text, h.block_exploits_exceptions, false, '', '', '', '', '', '', '', NULL, true, 0 FROM proxy_hosts h WHERE h.block_exploits_exceptions <> ''
			UNION ALL
			SELECT 'bot', b.proxy_host_id::text, b.custom_allowed_agents, false, '', '', '', '', '', '', '', NULL, COALESCE(b.enabled, false), 0 FROM bot_filters b WHERE b.custom_allowed_agents <> ''
			UNION ALL
			SELECT 'bot', '', b.custom_allowed_agents, false, '', '', '', '', '', '', '', NULL, COALESCE(b.enabled, false), 0 FROM global_bot_filters b WHERE b.custom_allowed_agents <> ''
			UNION ALL
			SELECT 'sign_in', h.id::text, v, false, '', '', '', '', '', '', '', NULL, h.auth_provider_id IS NOT NULL, 0 FROM proxy_hosts h, unnest(h.auth_bypass_paths) v
			UNION ALL
			SELECT 'blocklist', '', e.value, false, s.id::text, s.name, '', '', '', '', '', e.created_at, s.enabled
		, 0	FROM filter_subscription_entry_exclusions e JOIN filter_subscriptions s ON s.id = e.subscription_id
		) x ORDER BY kind, host_id, ref_name, rule_id, value`)
	if err != nil {
		return nil, fmt.Errorf("failed to read the exceptions: %w", err)
	}
	defer rows.Close()
	var out []ExceptionRow
	for rows.Next() {
		var e ExceptionRow
		if err := rows.Scan(&e.Kind, &e.HostID, &e.Value, &e.IsName, &e.RefID, &e.RefName, &e.RuleID, &e.ScopeType, &e.ScopeValue,
			&e.Reason, &e.By, &e.At, &e.On, &e.Hosts); err != nil {
			return nil, fmt.Errorf("failed to read an exception: %w", err)
		}
		out = append(out, e)
	}
	return out, rows.Err()
}
