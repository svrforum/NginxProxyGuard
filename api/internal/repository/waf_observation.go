package repository

import (
	"context"
	"fmt"
	"time"

	"github.com/lib/pq"

	"nginx-proxy-guard/internal/model"
)

// observationHours is the window of the recorded view. The rows of a WAF event
// have no host id: they are read by the name the request asked for, which is
// also what the compressed chunks are cut by.
const observationHours = 7 * 24

const privateRanges = `'{10.0.0.0/8,172.16.0.0/12,192.168.0.0/16,100.64.0.0/10,127.0.0.0/8,fc00::/7,::1}'::cidr[]`

// ObservedNames returns, by the name asked for, what the WAF met.
func (r *BlockCheckRepository) ObservedNames(ctx context.Context) (map[string]model.WAFObservation, error) {
	rows, err := r.db.QueryContext(ctx, `
		SELECT lower(host), count(*) FILTER (WHERE action_taken = 'would_block'), count(*), max(timestamp) FILTER (WHERE action_taken = 'would_block')
		FROM logs_partitioned
		WHERE log_type = 'modsec' AND host IS NOT NULL AND `+blockWindow(observationHours)+`
		GROUP BY 1`)
	if err != nil {
		return nil, fmt.Errorf("failed to count recorded requests: %w", err)
	}
	defer rows.Close()
	out := map[string]model.WAFObservation{}
	for rows.Next() {
		var name string
		var o model.WAFObservation
		if err := rows.Scan(&name, &o.WouldBlock, &o.Matched, &o.LastSeen); err != nil {
			return nil, err
		}
		out[name] = o
	}
	return out, rows.Err()
}

// ObservedTotals are the sums over all groups, also the ones not returned.
type ObservedTotals struct{ Groups, Requests, Refused int }

// ObservedGroups sorts the requests that would have been blocked under these
// names since a time, the largest group first, with an example of each. It
// returns the hundred largest groups, and the sums over all of them.
func (r *BlockCheckRepository) ObservedGroups(ctx context.Context, names []string, since time.Time) (out []model.WAFObservationGroup, all ObservedTotals, err error) {
	rows, err := r.db.QueryContext(ctx, `
		WITH scoped AS MATERIALIZED (
			SELECT id, created_at, timestamp, client_ip, status_code, request_method, split_part(COALESCE(request_uri, ''), '?', 1) AS path,
			       COALESCE(rule_id, 0) AS rule_id, COALESCE(rule_message, '') AS rule_message, COALESCE(attack_type, '') AS attack_type,
			       COALESCE(substring(rule_data from 'within ([A-Z_]+(:[][A-Za-z0-9_.-]+)?)'), '') AS target
			FROM logs_partitioned
			WHERE host = ANY($1) AND log_type = 'modsec' AND action_taken = 'would_block' AND `+blockWindow(observationHours)+` AND timestamp >= $2
		)
		SELECT rule_id, max(rule_message), max(attack_type), target, split_part(path, '/', 2), mode() WITHIN GROUP (ORDER BY path), count(DISTINCT path),
		       array_agg(DISTINCT request_method) FILTER (WHERE request_method IS NOT NULL), count(*), count(DISTINCT client_ip), count(DISTINCT timestamp::date),
		       count(*) FILTER (WHERE status_code BETWEEN 200 AND 399), count(*) FILTER (WHERE status_code IN (400, 404, 405, 410)),
		       count(*) FILTER (WHERE status_code IN (401, 403, 429)), count(*) FILTER (WHERE client_ip <<= ANY (`+privateRanges+`)),
		       (array_agg(id::text ORDER BY timestamp DESC))[1], (array_agg(created_at ORDER BY timestamp DESC))[1],
		       count(*) OVER (), sum(count(*)) OVER (), sum(count(*) FILTER (WHERE status_code IN (401, 403, 429))) OVER ()
		FROM scoped
		GROUP BY rule_id, target, split_part(path, '/', 2)
		ORDER BY count(*) DESC
		LIMIT 100`, pq.Array(names), since)
	if err != nil {
		return nil, all, fmt.Errorf("failed to sort recorded requests: %w", err)
	}
	defer rows.Close()
	out = []model.WAFObservationGroup{}
	for rows.Next() {
		var g model.WAFObservationGroup
		var rule model.WAFObservedRule
		if err := rows.Scan(&rule.RuleID, &rule.Message, &g.Attack, &g.Target, &g.Segment, &g.Path, &g.Paths, pq.Array(&g.Methods), &g.Requests, &g.Clients, &g.Days,
			&g.Accepted, &g.Unknown, &g.Refused, &g.FromHome, &g.LogID, &g.LogAt,
			&all.Groups, &all.Requests, &all.Refused); err != nil {
			return nil, all, err
		}
		g.Rules = []model.WAFObservedRule{rule}
		if g.Methods == nil {
			g.Methods = []string{}
		}
		out = append(out, g)
	}
	return out, all, rows.Err()
}

// ObservedSpread returns how many different groups of rule and first part of the
// address the busiest visitor of each group is in: a scanner is in many.
func (r *BlockCheckRepository) ObservedSpread(ctx context.Context, names []string, since time.Time) (map[string]int, error) {
	rows, err := r.db.QueryContext(ctx, `
		WITH scoped AS MATERIALIZED (
			SELECT DISTINCT client_ip, COALESCE(rule_id, 0) AS rule_id, split_part(split_part(COALESCE(request_uri, ''), '?', 1), '/', 2) AS segment
			FROM logs_partitioned
			WHERE host = ANY($1) AND log_type = 'modsec' AND action_taken = 'would_block' AND `+blockWindow(observationHours)+` AND timestamp >= $2
		), busy AS (SELECT client_ip, count(*) AS n FROM scoped GROUP BY client_ip)
		SELECT rule_id, segment, min(n) FROM scoped JOIN busy USING (client_ip) GROUP BY rule_id, segment`, pq.Array(names), since)
	if err != nil {
		return nil, fmt.Errorf("failed to read the visitors of recorded requests: %w", err)
	}
	defer rows.Close()
	out := map[string]int{}
	for rows.Next() {
		var rule int64
		var segment string
		var n int
		if err := rows.Scan(&rule, &segment, &n); err != nil {
			return nil, err
		}
		out[fmt.Sprint(rule, " ", segment)] = n
	}
	return out, rows.Err()
}

// WouldBan returns how many addresses had at least threshold WAF matches within
// one window, and whether one of them is private. Matches count here as they do
// for automatic bans: also those below the blocking score, but not those of
// addresses that are never banned (exempt), nor of rules that are switched off.
func (r *BlockCheckRepository) WouldBan(ctx context.Context, names []string, since time.Time, window, threshold int, exempt []string) (addresses int, private bool, err error) {
	err = r.db.QueryRowContext(ctx, `
		SELECT count(DISTINCT client_ip), COALESCE(bool_or(client_ip <<= ANY (`+privateRanges+`)), false) FROM (
			SELECT client_ip FROM logs_partitioned
			WHERE host = ANY($1) AND log_type = 'modsec' AND client_ip IS NOT NULL AND `+blockWindow(observationHours)+` AND timestamp >= $2
				AND action_taken IS DISTINCT FROM 'excluded' AND NOT client_ip <<= ANY ($5::inet[])
			GROUP BY client_ip, floor(extract(epoch FROM timestamp) / $3) HAVING count(*) >= $4
		) x`, pq.Array(names), since, max(window, 1), max(threshold, 1), pq.Array(exempt)).Scan(&addresses, &private)
	if err != nil {
		return 0, false, fmt.Errorf("failed to count the addresses that would be banned: %w", err)
	}
	return addresses, private, nil
}

// MainVisitor returns the address most of the latest requests of a day came
// from and its share, and whether all of them came from private addresses.
func (r *BlockCheckRepository) MainVisitor(ctx context.Context, names []string) (ip string, share float64, allPrivate bool, err error) {
	rows, err := r.db.QueryContext(ctx, `
		SELECT host(client_ip), count(*), bool_and(client_ip <<= ANY (`+privateRanges+`)) FROM (
			SELECT client_ip FROM logs_partitioned
			WHERE host = ANY($1) AND log_type = 'access' AND client_ip IS NOT NULL AND `+blockWindow(24)+`
			ORDER BY created_at DESC LIMIT 2000
		) latest GROUP BY client_ip ORDER BY 2 DESC`, pq.Array(names))
	if err != nil {
		return "", 0, false, fmt.Errorf("failed to read the visitors of a host: %w", err)
	}
	defer rows.Close()
	total, most := 0, 0
	allPrivate = true
	for rows.Next() {
		var address string
		var n int
		var private bool
		if err := rows.Scan(&address, &n, &private); err != nil {
			return "", 0, false, err
		}
		if most == 0 {
			ip, most = address, n
		}
		total += n
		allPrivate = allPrivate && private
	}
	if total < 50 { // too few to tell a proxy from a quiet site
		return "", 0, allPrivate && total > 0, rows.Err()
	}
	return ip, float64(most) / float64(total), allPrivate, rows.Err()
}
