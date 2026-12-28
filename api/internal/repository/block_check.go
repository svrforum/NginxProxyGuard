package repository

import (
	"context"
	"database/sql"
	"errors"
	"fmt"

	"nginx-proxy-guard/internal/model"
)

// BlockCheckRepository reads what the block check needs from the logs and the
// subscribed lists.
type BlockCheckRepository struct {
	db *sql.DB
}

func NewBlockCheckRepository(db *sql.DB) *BlockCheckRepository {
	return &BlockCheckRepository{db: db}
}

// blockKind sorts a log row into what stopped it, NULL when nothing did. A
// request the WAF blocks has two rows: its audit event, which knows the rule,
// and its access line, a 403 without an upstream that adds nothing to it.
const blockKind = `CASE
	WHEN log_type = 'modsec' AND action_taken = 'blocked' THEN 'waf'
	WHEN ` + wafAccessLine + ` THEN 'unrecorded'
	WHEN log_type = 'access' AND block_reason <> 'none' THEN block_reason::text
	WHEN log_type = 'access' AND status_code = 403 AND COALESCE(upstream_addr, '') = '' THEN 'unrecorded'
END`

// blockWindow closes the window on created_at as well, the column the chunks
// are cut by; an address cannot use an index in compressed ones (#242). The
// hours are written into the query: TimescaleDB leaves chunks out while
// planning only for a constant interval, not for a parameter, and planning the
// hundreds of a long retention took far longer than the query.
func blockWindow(hours int) string {
	return fmt.Sprintf("timestamp > now() - interval '%d hours' AND created_at > now() - interval '%d hours'", hours, hours+1)
}

// Recent returns what blocked the address at the host within the window, the most frequent first.
func (r *BlockCheckRepository) Recent(ctx context.Context, host, ip string, hours int) ([]model.BlockRecord, error) {
	rows, err := r.db.QueryContext(ctx, `
		WITH scoped AS MATERIALIZED (
			SELECT `+blockKind+` AS kind, CASE WHEN log_type = 'modsec' THEN rule_id END AS rule_id, rule_message, timestamp, request_uri, id, created_at, http_user_agent,
			       CASE WHEN log_type = 'modsec' THEN substring(rule_data from 'within ([A-Z_]+(:[][A-Za-z0-9_.-]+)?)') END AS target
			FROM logs_partitioned
			WHERE client_ip = $2::inet AND host = $1 AND `+blockWindow(hours)+`
		)
		SELECT kind, COALESCE(rule_id, 0), COALESCE(max(rule_message), ''), COALESCE(target, ''), count(*), max(timestamp),
		       COALESCE(split_part((array_agg(request_uri ORDER BY timestamp DESC))[1], '?', 1), ''),
		       (array_agg(id::text ORDER BY timestamp DESC))[1], (array_agg(created_at ORDER BY timestamp DESC))[1],
		       COALESCE((array_agg(http_user_agent ORDER BY timestamp DESC))[1], '')
		FROM scoped
		WHERE kind IS NOT NULL
		GROUP BY kind, rule_id, target
		ORDER BY count(*) DESC, max(timestamp) DESC
		LIMIT 20`, host, ip)
	if err != nil {
		return nil, fmt.Errorf("failed to read recent blocks: %w", err)
	}
	defer rows.Close()

	records := []model.BlockRecord{}
	for rows.Next() {
		var b model.BlockRecord
		if err := rows.Scan(&b.Kind, &b.RuleID, &b.RuleMessage, &b.Target, &b.Count, &b.LastSeen, &b.LastURI, &b.LogID, &b.LogCreatedAt, &b.UserAgent); err != nil {
			return nil, fmt.Errorf("failed to scan recent block: %w", err)
		}
		records = append(records, b)
	}
	return records, rows.Err()
}

// Clients returns the addresses blocked at the host within the window, the
// latest first. A request the WAF blocks has two rows and counts once.
func (r *BlockCheckRepository) Clients(ctx context.Context, host string, hours int) ([]model.BlockedClient, error) {
	rows, err := r.db.QueryContext(ctx, `
		SELECT host(client_ip),
		       GREATEST(count(*) FILTER (WHERE log_type = 'modsec'), count(*) FILTER (WHERE log_type <> 'modsec')),
		       max(timestamp)
		FROM logs_partitioned
		WHERE host = $1 AND client_ip IS NOT NULL AND `+blockWindow(hours)+` AND `+blockKind+` IS NOT NULL
		GROUP BY client_ip
		ORDER BY max(timestamp) DESC
		LIMIT 20`, host)
	if err != nil {
		return nil, fmt.Errorf("failed to read blocked addresses: %w", err)
	}
	defer rows.Close()

	clients := []model.BlockedClient{}
	for rows.Next() {
		var c model.BlockedClient
		if err := rows.Scan(&c.IP, &c.Count, &c.LastSeen); err != nil {
			return nil, fmt.Errorf("failed to scan blocked address: %w", err)
		}
		clients = append(clients, c)
	}
	return clients, rows.Err()
}

// Hosts returns the domains the address was blocked at within the window, the latest first.
func (r *BlockCheckRepository) Hosts(ctx context.Context, ip string, hours int) ([]model.BlockedHost, error) {
	rows, err := r.db.QueryContext(ctx, `
		SELECT host,
		       GREATEST(count(*) FILTER (WHERE log_type = 'modsec'), count(*) FILTER (WHERE log_type <> 'modsec')),
		       max(timestamp)
		FROM logs_partitioned
		WHERE client_ip = $1::inet AND COALESCE(host, '') <> '' AND `+blockWindow(hours)+` AND `+blockKind+` IS NOT NULL
		GROUP BY host
		ORDER BY max(timestamp) DESC
		LIMIT 20`, ip)
	if err != nil {
		return nil, fmt.Errorf("failed to read the hosts an address was blocked at: %w", err)
	}
	defer rows.Close()

	hosts := []model.BlockedHost{}
	for rows.Next() {
		var h model.BlockedHost
		if err := rows.Scan(&h.Host, &h.Count, &h.LastSeen); err != nil {
			return nil, fmt.Errorf("failed to scan blocked host: %w", err)
		}
		hosts = append(hosts, h)
	}
	return hosts, rows.Err()
}

// SubscriptionMatch returns the entry of a subscribed list that blocks the
// address at the host, or nil. It leaves out what the generated lists leave
// out: disabled subscriptions, those the host is excluded from and entries the
// operator took out.
func (r *BlockCheckRepository) SubscriptionMatch(ctx context.Context, hostID, ip string) (*FilterMatch, error) {
	var m FilterMatch
	err := r.db.QueryRowContext(ctx, `
		SELECT s.id, s.name, s.type, e.value
		FROM filter_subscription_entries e
		JOIN filter_subscriptions s ON s.id = e.subscription_id
		LEFT JOIN filter_subscription_entry_exclusions ex
			ON ex.subscription_id = s.id AND ex.value = e.value
		LEFT JOIN filter_subscription_host_exclusions x
			ON x.subscription_id = s.id AND x.proxy_host_id = $2
		WHERE s.enabled AND s.type IN ('ip', 'cidr') AND ex.id IS NULL AND x.id IS NULL
		  AND CASE WHEN pg_input_is_valid(e.value, 'inet') THEN $1::inet <<= e.value::inet ELSE false END
		ORDER BY s.name
		LIMIT 1`, ip, hostID).Scan(&m.SubscriptionID, &m.SubscriptionName, &m.Type, &m.MatchedValue)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("failed to match subscriptions: %w", err)
	}
	return &m, nil
}
