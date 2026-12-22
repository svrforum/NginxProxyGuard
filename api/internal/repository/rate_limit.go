package repository

import (
	"context"
	"database/sql"
	"fmt"
	"log"
	"strings"
	"time"

	"github.com/lib/pq"
	"nginx-proxy-guard/internal/model"
	"nginx-proxy-guard/pkg/cache"
)

type activeBanCache interface {
	Delete(ctx context.Context, key string) error
	Get(ctx context.Context, key string, dest interface{}) error
	Set(ctx context.Context, key string, value interface{}, ttl time.Duration) error
}

type RateLimitRepository struct {
	db    *sql.DB
	cache activeBanCache
}

func NewRateLimitRepository(db *sql.DB) *RateLimitRepository {
	return &RateLimitRepository{db: db}
}

// SetCache wires Valkey caching for active-ban hot paths called during
// nginx config generation. See GetActiveBansForHost / GetActiveGlobalBans.
func (r *RateLimitRepository) SetCache(c *cache.RedisClient) {
	r.cache = c
}

// activeBansTTL is the cache TTL for active banned-IP lookups used during
// config generation. Kept short so newly-added bans propagate quickly on
// the next host sync; writes also invalidate explicitly via invalidateBans.
const activeBansTTL = 60 * time.Second

// activeBansLimit caps the in-memory result set per host / globally. Matches
// the previous hardcoded 1000 used in proxy_host_config.go but raises it
// modestly for headroom; truly pathological ban counts are still bounded.
const activeBansLimit = 5000

func (r *RateLimitRepository) bansCacheKeyHost(hostID string) string {
	return "banned_ips:active:host:" + hostID
}

func (r *RateLimitRepository) bansCacheKeyGlobal() string {
	return "banned_ips:active:global"
}

func (r *RateLimitRepository) invalidateBans(ctx context.Context, proxyHostID *string) {
	if r.cache == nil {
		return
	}
	// Always invalidate global — a host-scoped ban write could shadow a
	// global one (or vice versa) and a config-gen run consumes both.
	_ = r.cache.Delete(ctx, r.bansCacheKeyGlobal())
	if proxyHostID != nil {
		_ = r.cache.Delete(ctx, r.bansCacheKeyHost(*proxyHostID))
	}
}

func (r *RateLimitRepository) invalidateBansForHosts(ctx context.Context, hostIDs map[string]struct{}) {
	if r.cache == nil {
		return
	}
	_ = r.cache.Delete(ctx, r.bansCacheKeyGlobal())
	for hostID := range hostIDs {
		if hostID == "" {
			continue
		}
		_ = r.cache.Delete(ctx, r.bansCacheKeyHost(hostID))
	}
}

// RateLimit operations

func (r *RateLimitRepository) GetByProxyHostID(ctx context.Context, proxyHostID string) (*model.RateLimit, error) {
	query := `
		SELECT id, proxy_host_id, enabled, requests_per_second, burst_size,
		       zone_size, limit_by, limit_response, whitelist_ips, COALESCE(disable_global, false), created_at, updated_at,
		       whitelist_hostnames
		FROM rate_limits
		WHERE proxy_host_id = $1
	`

	var rl model.RateLimit
	var whitelistIPs sql.NullString
	var whitelistHostnames pq.StringArray

	err := r.db.QueryRowContext(ctx, query, proxyHostID).Scan(
		&rl.ID, &rl.ProxyHostID, &rl.Enabled, &rl.RequestsPerSecond, &rl.BurstSize,
		&rl.ZoneSize, &rl.LimitBy, &rl.LimitResponse, &whitelistIPs, &rl.DisableGlobal, &rl.CreatedAt, &rl.UpdatedAt,
		&whitelistHostnames,
	)
	if err == sql.ErrNoRows {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}

	rl.WhitelistIPs = whitelistIPs.String
	rl.WhitelistHostnames = model.DNSNamesOrEmpty(whitelistHostnames)
	return &rl, nil
}

// whitelistParam maps the request's tri-state exception list onto the SQL
// parameter the COALESCE in Upsert expects: NULL keeps whatever is stored, any
// non-NULL value — the empty string included — replaces it. Mapping "" to NULL
// is what made the list impossible to clear (#263).
func whitelistParam(v *string) interface{} {
	if v == nil {
		return nil
	}
	return *v
}

func (r *RateLimitRepository) Upsert(ctx context.Context, proxyHostID string, req *model.CreateRateLimitRequest) (*model.RateLimit, error) {
	args := []interface{}{
		proxyHostID, req.Enabled, req.RequestsPerSecond, req.BurstSize,
		req.ZoneSize, req.LimitBy, req.LimitResponse, whitelistParam(req.WhitelistIPs),
		req.DisableGlobal,
	}
	// The names are written only when the request has the field: nil keeps
	// the stored ones (a new row takes the column default, '{}').
	namesColumn, namesValue, namesSet := "", "", ""
	if req.WhitelistHostnames != nil {
		args = append(args, dnsTextArray(*req.WhitelistHostnames))
		namesColumn, namesValue, namesSet = ", whitelist_hostnames", ", $10", "whitelist_hostnames = EXCLUDED.whitelist_hostnames,"
	}
	query := `
		INSERT INTO rate_limits (proxy_host_id, enabled, requests_per_second, burst_size,
		                         zone_size, limit_by, limit_response, whitelist_ips, disable_global` + namesColumn + `)
		VALUES ($1, COALESCE($2, TRUE), COALESCE(NULLIF($3, 0), 50), COALESCE(NULLIF($4, 0), 100),
		        COALESCE(NULLIF($5, ''), '10m'), COALESCE(NULLIF($6, ''), 'ip'), COALESCE(NULLIF($7, 0), 429), $8, COALESCE($9, FALSE)` + namesValue + `)
		ON CONFLICT (proxy_host_id) DO UPDATE SET
			enabled = COALESCE($2, rate_limits.enabled),
			requests_per_second = CASE WHEN $3 > 0 THEN $3 ELSE rate_limits.requests_per_second END,
			burst_size = CASE WHEN $4 > 0 THEN $4 ELSE rate_limits.burst_size END,
			zone_size = CASE WHEN $5 != '' THEN $5 ELSE rate_limits.zone_size END,
			limit_by = CASE WHEN $6 != '' THEN $6 ELSE rate_limits.limit_by END,
			limit_response = CASE WHEN $7 > 0 THEN $7 ELSE rate_limits.limit_response END,
			whitelist_ips = COALESCE($8, rate_limits.whitelist_ips),
			disable_global = COALESCE($9, rate_limits.disable_global),
			` + namesSet + `
			updated_at = NOW()
		RETURNING id, proxy_host_id, enabled, requests_per_second, burst_size,
		          zone_size, limit_by, limit_response, whitelist_ips, disable_global, created_at, updated_at,
		          whitelist_hostnames
	`

	var rl model.RateLimit
	var whitelistIPs sql.NullString
	var whitelistHostnames pq.StringArray

	err := r.db.QueryRowContext(ctx, query, args...).Scan(
		&rl.ID, &rl.ProxyHostID, &rl.Enabled, &rl.RequestsPerSecond, &rl.BurstSize,
		&rl.ZoneSize, &rl.LimitBy, &rl.LimitResponse, &whitelistIPs, &rl.DisableGlobal, &rl.CreatedAt, &rl.UpdatedAt,
		&whitelistHostnames,
	)
	if err != nil {
		return nil, err
	}

	rl.WhitelistIPs = whitelistIPs.String
	rl.WhitelistHostnames = model.DNSNamesOrEmpty(whitelistHostnames)
	return &rl, nil
}

func (r *RateLimitRepository) Delete(ctx context.Context, proxyHostID string) error {
	_, err := r.db.ExecContext(ctx, "DELETE FROM rate_limits WHERE proxy_host_id = $1", proxyHostID)
	return err
}

// Fail2ban operations

func (r *RateLimitRepository) GetFail2banByProxyHostID(ctx context.Context, proxyHostID string) (*model.Fail2banConfig, error) {
	query := `
		SELECT id, proxy_host_id, enabled, max_retries, find_time, ban_time,
		       fail_codes, action, created_at, updated_at, use_global
		FROM fail2ban_configs
		WHERE proxy_host_id = $1
	`

	var f model.Fail2banConfig
	err := r.db.QueryRowContext(ctx, query, proxyHostID).Scan(
		&f.ID, &f.ProxyHostID, &f.Enabled, &f.MaxRetries, &f.FindTime, &f.BanTime,
		&f.FailCodes, &f.Action, &f.CreatedAt, &f.UpdatedAt, &f.UseGlobal,
	)
	if err == sql.ErrNoRows {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}

	return &f, nil
}

// GetGlobalFail2ban returns the singleton jail, creating it with the shipped
// defaults if the row does not exist yet. Pointer fields on the update request
// mean an absent field keeps the stored value; the row is only ever one.
func (r *RateLimitRepository) GetGlobalFail2ban(ctx context.Context) (*model.GlobalFail2banConfig, error) {
	const sel = `SELECT id, enabled, max_retries, find_time, ban_time, fail_codes, action, ignore_private_ips, no_proxy_confirmed, count_binary_requests, created_at, updated_at
	             FROM global_fail2ban LIMIT 1`
	var g model.GlobalFail2banConfig
	err := r.db.QueryRowContext(ctx, sel).Scan(
		&g.ID, &g.Enabled, &g.MaxRetries, &g.FindTime, &g.BanTime, &g.FailCodes, &g.Action, &g.IgnorePrivateIPs, &g.NoProxyConfirmed, &g.CountBinaryRequests, &g.CreatedAt, &g.UpdatedAt,
	)
	if err == sql.ErrNoRows {
		// Insert the row and read it back so every DB default reaches the
		// caller rather than a Go zero value.
		if _, err := r.db.ExecContext(ctx, `INSERT INTO global_fail2ban DEFAULT VALUES ON CONFLICT DO NOTHING`); err != nil {
			return nil, err
		}
		err = r.db.QueryRowContext(ctx, sel).Scan(
			&g.ID, &g.Enabled, &g.MaxRetries, &g.FindTime, &g.BanTime, &g.FailCodes, &g.Action, &g.IgnorePrivateIPs, &g.NoProxyConfirmed, &g.CountBinaryRequests, &g.CreatedAt, &g.UpdatedAt,
		)
	}
	if err != nil {
		return nil, err
	}
	return &g, nil
}

// UpdateGlobalFail2ban applies a partial update to the singleton.
func (r *RateLimitRepository) UpdateGlobalFail2ban(ctx context.Context, req *model.UpdateGlobalFail2banRequest) (*model.GlobalFail2banConfig, error) {
	// Ensure the row exists before updating it.
	if _, err := r.GetGlobalFail2ban(ctx); err != nil {
		return nil, err
	}

	setClauses := []string{"updated_at = NOW()"}
	args := []interface{}{}
	idx := 1
	add := func(col string, v interface{}) {
		setClauses = append(setClauses, fmt.Sprintf("%s = $%d", col, idx))
		args = append(args, v)
		idx++
	}
	if req.Enabled != nil {
		add("enabled", *req.Enabled)
	}
	if req.MaxRetries != nil {
		add("max_retries", *req.MaxRetries)
	}
	if req.FindTime != nil {
		add("find_time", *req.FindTime)
	}
	if req.BanTime != nil {
		add("ban_time", *req.BanTime)
	}
	if req.FailCodes != nil {
		add("fail_codes", *req.FailCodes)
	}
	if req.Action != nil {
		add("action", *req.Action)
	}
	if req.IgnorePrivateIPs != nil {
		add("ignore_private_ips", *req.IgnorePrivateIPs)
	}
	if req.NoProxyConfirmed != nil {
		add("no_proxy_confirmed", *req.NoProxyConfirmed)
	}
	if req.CountBinaryRequests != nil {
		add("count_binary_requests", *req.CountBinaryRequests)
	}

	query := fmt.Sprintf(`UPDATE global_fail2ban SET %s
	    RETURNING id, enabled, max_retries, find_time, ban_time, fail_codes, action, ignore_private_ips, no_proxy_confirmed, count_binary_requests, created_at, updated_at`,
		strings.Join(setClauses, ", "))

	var g model.GlobalFail2banConfig
	if err := r.db.QueryRowContext(ctx, query, args...).Scan(
		&g.ID, &g.Enabled, &g.MaxRetries, &g.FindTime, &g.BanTime, &g.FailCodes, &g.Action, &g.IgnorePrivateIPs, &g.NoProxyConfirmed, &g.CountBinaryRequests, &g.CreatedAt, &g.UpdatedAt,
	); err != nil {
		return nil, err
	}
	return &g, nil
}

func (r *RateLimitRepository) UpsertFail2ban(ctx context.Context, proxyHostID string, req *model.CreateFail2banRequest) (*model.Fail2banConfig, error) {
	query := `
		INSERT INTO fail2ban_configs (proxy_host_id, enabled, max_retries, find_time, ban_time, fail_codes, action, use_global)
		VALUES ($1, COALESCE($2, TRUE), COALESCE(NULLIF($3, 0), 5), COALESCE(NULLIF($4, 0), 600),
		        COALESCE($5, 3600), COALESCE(NULLIF($6, ''), '403'), COALESCE(NULLIF($7, ''), 'block'),
		        COALESCE($8::boolean, $9::boolean))
		ON CONFLICT (proxy_host_id) DO UPDATE SET
			enabled = COALESCE($2, fail2ban_configs.enabled),
			max_retries = CASE WHEN $3 > 0 THEN $3 ELSE fail2ban_configs.max_retries END,
			find_time = CASE WHEN $4 > 0 THEN $4 ELSE fail2ban_configs.find_time END,
			ban_time = COALESCE($5, fail2ban_configs.ban_time),
			fail_codes = CASE WHEN $6 != '' THEN $6 ELSE fail2ban_configs.fail_codes END,
			action = CASE WHEN $7 != '' THEN $7 ELSE fail2ban_configs.action END,
			use_global = COALESCE($8::boolean, fail2ban_configs.use_global),
			updated_at = NOW()
		RETURNING id, proxy_host_id, enabled, max_retries, find_time, ban_time, fail_codes, action, created_at, updated_at, use_global
	`

	// A new row sent without use_global follows the global settings when it
	// starts at the defaults, as GET promises for a host with no row and as the
	// upgrade did. One created with its own values keeps them.
	maxRetries, findTime, banTime := req.MaxRetries, req.FindTime, model.Fail2banDefaultBanTime
	if maxRetries == 0 {
		maxRetries = model.Fail2banDefaultMaxRetries
	}
	if findTime == 0 {
		findTime = model.Fail2banDefaultFindTime
	}
	if req.BanTime != nil {
		banTime = *req.BanTime
	}
	newRowFollows := model.Fail2banValuesAreDefaults(maxRetries, findTime, banTime)

	var f model.Fail2banConfig
	err := r.db.QueryRowContext(ctx, query,
		proxyHostID, req.Enabled, req.MaxRetries, req.FindTime, req.BanTime, req.FailCodes, req.Action, req.UseGlobal, newRowFollows,
	).Scan(
		&f.ID, &f.ProxyHostID, &f.Enabled, &f.MaxRetries, &f.FindTime, &f.BanTime,
		&f.FailCodes, &f.Action, &f.CreatedAt, &f.UpdatedAt, &f.UseGlobal,
	)
	if err != nil {
		return nil, err
	}

	return &f, nil
}

func (r *RateLimitRepository) DeleteFail2ban(ctx context.Context, proxyHostID string) error {
	_, err := r.db.ExecContext(ctx, "DELETE FROM fail2ban_configs WHERE proxy_host_id = $1", proxyHostID)
	return err
}

// BannedIP operations

// bannedIPCounts describes every ban a list matches, not only the page it
// returns. The banned-IP screen's statistics cards and host filter show these;
// they used to be counted from the page, so a 50-row page made the permanent
// card read 50 however many permanent bans there were (#319).
type bannedIPCounts struct {
	total, permanent, auto int
	byHost                 map[string]int
}

// countBannedIPs counts the bans matching where — the list query's own WHERE,
// with its own arguments — in one statement, so the total and its breakdowns
// are read together and always add up. Grouping by host gives the per-host
// figures in the same pass; global bans fall in the NULL group and only count
// towards the totals.
func (r *RateLimitRepository) countBannedIPs(ctx context.Context, where string, args ...interface{}) (*bannedIPCounts, error) {
	rows, err := r.db.QueryContext(ctx, `
		SELECT proxy_host_id, COUNT(*),
		       COUNT(*) FILTER (WHERE is_permanent),
		       COUNT(*) FILTER (WHERE is_auto_banned)
		FROM banned_ips
		WHERE `+where+`
		GROUP BY proxy_host_id
	`, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	c := &bannedIPCounts{byHost: map[string]int{}}
	for rows.Next() {
		var hostID sql.NullString
		var n, permanent, auto int
		if err := rows.Scan(&hostID, &n, &permanent, &auto); err != nil {
			return nil, err
		}
		c.total += n
		c.permanent += permanent
		c.auto += auto
		if hostID.Valid {
			c.byHost[hostID.String] = n
		}
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return c, nil
}

// bannedIPCategorySQL names the kind of ban a row's reason describes. It is
// the rule the banned-IP screen used to apply in the browser (keywords in the
// reason, checked in this order), moved here so the type filter covers every
// page.
const bannedIPCategorySQL = `CASE WHEN NULLIF(reason, '') IS NULL THEN 'manual' ` +
	`WHEN lower(reason) LIKE '%waf%' OR lower(reason) LIKE '%modsec%' OR lower(reason) LIKE '%rule%' THEN 'waf' ` +
	`WHEN lower(reason) LIKE '%fail2ban%' OR lower(reason) LIKE '%failed%' THEN 'fail2ban' ` +
	`WHEN lower(reason) LIKE '%rate%' OR lower(reason) LIKE '%limit%' THEN 'rate_limit' ` +
	`WHEN lower(reason) LIKE '%bot%' THEN 'bot' ` +
	`WHEN lower(reason) LIKE '%auto%' THEN 'auto' ELSE 'manual' END`

// bannedIPTypeCondition narrows a list to one type of ban (#394). It goes into
// the list's WHERE, so the page, the total and the statistics cards all count
// the same bans; the type filter used to run in the browser over one 50-row
// page while the page count covered every type. Only the literals below are
// written into the SQL; the handler refuses anything else
// (model.IsValidBannedIPType), and a value that still got here would match no
// ban rather than be spliced into the query.
func bannedIPTypeCondition(banType string) string {
	switch banType {
	case "", "all":
		return ""
	case "auto":
		return " AND COALESCE(is_auto_banned, false)"
	case "manual":
		return " AND NOT COALESCE(is_auto_banned, false)"
	case "waf", "fail2ban", "rate_limit", "bot":
		return " AND (" + bannedIPCategorySQL + ") = '" + banType + "'"
	default:
		return " AND FALSE"
	}
}

// escapeLikePattern makes s match itself literally inside a LIKE pattern
// whose ESCAPE character is the backslash.
func escapeLikePattern(s string) string {
	return strings.NewReplacer(`\`, `\\`, `%`, `\%`, `_`, `\_`).Replace(s)
}

// bannedIPSearchCondition narrows a list to bans whose address contains
// search as text, case-insensitively (IPv6 hex): a whole address or any part
// such as the prefix "192.0.2.". It appends its argument to args and numbers
// the placeholder after the ones already there, so it goes last in a WHERE.
// The handler has already refused anything that is not address characters
// (model.ValidateBannedIPSearch); the escaping keeps the text literal anyway.
func bannedIPSearchCondition(search string, args *[]interface{}) string {
	if search == "" {
		return ""
	}
	*args = append(*args, "%"+escapeLikePattern(strings.ToLower(search))+"%")
	return fmt.Sprintf(" AND lower(ip_address) LIKE $%d ESCAPE '\\'", len(*args))
}

// bannedIPPageArgs returns the WHERE arguments followed by LIMIT and OFFSET, and the
// clause naming them, numbered after the WHERE's own placeholders.
func bannedIPPageArgs(whereArgs []interface{}, page, perPage int) (string, []interface{}) {
	n := len(whereArgs)
	args := append(append([]interface{}{}, whereArgs...), perPage, (page-1)*perPage)
	return fmt.Sprintf("LIMIT $%d OFFSET $%d", n+1, n+2), args
}

func (r *RateLimitRepository) ListBannedIPs(ctx context.Context, proxyHostID *string, banType, search string, page, perPage int) (*model.BannedIPListResponse, error) {
	var where string
	var whereArgs []interface{}

	// Only show active bans (permanent or not yet expired)
	activeCondition := "(is_permanent = TRUE OR expires_at > NOW())"

	if proxyHostID != nil {
		where = "proxy_host_id = $1 AND " + activeCondition + bannedIPTypeCondition(banType)
		whereArgs = []interface{}{*proxyHostID}
	} else {
		where = activeCondition + bannedIPTypeCondition(banType)
	}
	where += bannedIPSearchCondition(search, &whereArgs)
	limit, args := bannedIPPageArgs(whereArgs, page, perPage)
	listQuery := `
			SELECT id, proxy_host_id, ip_address, reason, fail_count, banned_at, expires_at, is_permanent, COALESCE(is_auto_banned, false), created_at
			FROM banned_ips
			WHERE ` + where + `
			ORDER BY banned_at DESC
			` + limit + `
		`

	counts, err := r.countBannedIPs(ctx, where, whereArgs...)
	if err != nil {
		return nil, err
	}
	total := counts.total

	rows, err := r.db.QueryContext(ctx, listQuery, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var bannedIPs []model.BannedIP
	for rows.Next() {
		var b model.BannedIP
		var proxyHostID sql.NullString
		var reason sql.NullString
		var expiresAt sql.NullTime

		err := rows.Scan(&b.ID, &proxyHostID, &b.IPAddress, &reason, &b.FailCount,
			&b.BannedAt, &expiresAt, &b.IsPermanent, &b.IsAutoBanned, &b.CreatedAt)
		if err != nil {
			return nil, err
		}

		if proxyHostID.Valid {
			b.ProxyHostID = &proxyHostID.String
		}
		b.Reason = reason.String
		if expiresAt.Valid {
			b.ExpiresAt = &expiresAt.Time
		}

		bannedIPs = append(bannedIPs, b)
	}

	totalPages := (total + perPage - 1) / perPage
	return &model.BannedIPListResponse{
		Data:       bannedIPs,
		Total:      total,
		Page:       page,
		PerPage:    perPage,
		TotalPages: totalPages,

		PermanentCount: counts.permanent,
		AutoCount:      counts.auto,
		HostCounts:     counts.byHost,
	}, nil
}

// ListGlobalBannedIPs returns only banned IPs where proxy_host_id IS NULL (global bans)
func (r *RateLimitRepository) ListGlobalBannedIPs(ctx context.Context, banType, search string, page, perPage int) (*model.BannedIPListResponse, error) {
	activeCondition := "(is_permanent = TRUE OR expires_at > NOW())"

	var whereArgs []interface{}
	where := "proxy_host_id IS NULL AND " + activeCondition + bannedIPTypeCondition(banType)
	where += bannedIPSearchCondition(search, &whereArgs)
	limit, args := bannedIPPageArgs(whereArgs, page, perPage)
	listQuery := `
		SELECT id, proxy_host_id, ip_address, reason, fail_count, banned_at, expires_at, is_permanent, COALESCE(is_auto_banned, false), created_at
		FROM banned_ips
		WHERE ` + where + `
		ORDER BY banned_at DESC
		` + limit + `
	`

	counts, err := r.countBannedIPs(ctx, where, whereArgs...)
	if err != nil {
		return nil, err
	}
	total := counts.total

	rows, err := r.db.QueryContext(ctx, listQuery, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var bannedIPs []model.BannedIP
	for rows.Next() {
		var b model.BannedIP
		var proxyHostID sql.NullString
		var reason sql.NullString
		var expiresAt sql.NullTime

		err := rows.Scan(&b.ID, &proxyHostID, &b.IPAddress, &reason, &b.FailCount,
			&b.BannedAt, &expiresAt, &b.IsPermanent, &b.IsAutoBanned, &b.CreatedAt)
		if err != nil {
			return nil, err
		}

		if proxyHostID.Valid {
			b.ProxyHostID = &proxyHostID.String
		}
		b.Reason = reason.String
		if expiresAt.Valid {
			b.ExpiresAt = &expiresAt.Time
		}

		bannedIPs = append(bannedIPs, b)
	}

	totalPages := (total + perPage - 1) / perPage
	return &model.BannedIPListResponse{
		Data:       bannedIPs,
		Total:      total,
		Page:       page,
		PerPage:    perPage,
		TotalPages: totalPages,

		PermanentCount: counts.permanent,
		AutoCount:      counts.auto,
		HostCounts:     counts.byHost,
	}, nil
}

// ListHostBannedIPs returns only banned IPs where proxy_host_id IS NOT NULL (per-host bans)
func (r *RateLimitRepository) ListHostBannedIPs(ctx context.Context, banType, search string, page, perPage int) (*model.BannedIPListResponse, error) {
	activeCondition := "(is_permanent = TRUE OR expires_at > NOW())"

	var whereArgs []interface{}
	where := "proxy_host_id IS NOT NULL AND " + activeCondition + bannedIPTypeCondition(banType)
	where += bannedIPSearchCondition(search, &whereArgs)
	limit, args := bannedIPPageArgs(whereArgs, page, perPage)
	listQuery := `
		SELECT id, proxy_host_id, ip_address, reason, fail_count, banned_at, expires_at, is_permanent, COALESCE(is_auto_banned, false), created_at
		FROM banned_ips
		WHERE ` + where + `
		ORDER BY banned_at DESC
		` + limit + `
	`

	counts, err := r.countBannedIPs(ctx, where, whereArgs...)
	if err != nil {
		return nil, err
	}
	total := counts.total

	rows, err := r.db.QueryContext(ctx, listQuery, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var bannedIPs []model.BannedIP
	for rows.Next() {
		var b model.BannedIP
		var proxyHostID sql.NullString
		var reason sql.NullString
		var expiresAt sql.NullTime

		err := rows.Scan(&b.ID, &proxyHostID, &b.IPAddress, &reason, &b.FailCount,
			&b.BannedAt, &expiresAt, &b.IsPermanent, &b.IsAutoBanned, &b.CreatedAt)
		if err != nil {
			return nil, err
		}

		if proxyHostID.Valid {
			b.ProxyHostID = &proxyHostID.String
		}
		b.Reason = reason.String
		if expiresAt.Valid {
			b.ExpiresAt = &expiresAt.Time
		}

		bannedIPs = append(bannedIPs, b)
	}

	totalPages := (total + perPage - 1) / perPage
	return &model.BannedIPListResponse{
		Data:       bannedIPs,
		Total:      total,
		Page:       page,
		PerPage:    perPage,
		TotalPages: totalPages,

		PermanentCount: counts.permanent,
		AutoCount:      counts.auto,
		HostCounts:     counts.byHost,
	}, nil
}

// GetActiveBansForHost returns up to activeBansLimit active bans scoped to
// the given proxy host. Used during nginx config generation; cached in
// Valkey with activeBansTTL. Invalidated on Ban/Unban/DeleteExpiredBans.
func (r *RateLimitRepository) GetActiveBansForHost(ctx context.Context, proxyHostID string) ([]model.BannedIP, error) {
	key := r.bansCacheKeyHost(proxyHostID)
	if r.cache != nil {
		var cached []model.BannedIP
		if err := r.cache.Get(ctx, key, &cached); err == nil {
			return cached, nil
		}
	}

	rows, err := r.db.QueryContext(ctx, `
		SELECT id, proxy_host_id, ip_address, reason, fail_count, banned_at,
		       expires_at, is_permanent, COALESCE(is_auto_banned, false), created_at
		FROM banned_ips
		WHERE proxy_host_id = $1 AND (is_permanent = TRUE OR expires_at > NOW())
		ORDER BY banned_at DESC
		LIMIT $2
	`, proxyHostID, activeBansLimit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	bans := make([]model.BannedIP, 0, 32)
	for rows.Next() {
		var b model.BannedIP
		var phID sql.NullString
		var reason sql.NullString
		var expiresAt sql.NullTime
		if err := rows.Scan(&b.ID, &phID, &b.IPAddress, &reason, &b.FailCount,
			&b.BannedAt, &expiresAt, &b.IsPermanent, &b.IsAutoBanned, &b.CreatedAt); err != nil {
			return nil, err
		}
		if phID.Valid {
			b.ProxyHostID = &phID.String
		}
		b.Reason = reason.String
		if expiresAt.Valid {
			b.ExpiresAt = &expiresAt.Time
		}
		bans = append(bans, b)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}

	if r.cache != nil {
		if err := r.cache.Set(ctx, key, bans, activeBansTTL); err != nil {
			log.Printf("[Cache] Failed to cache host bans for %s: %v", proxyHostID, err)
		}
	}
	return bans, nil
}

// GetActiveGlobalBans returns up to activeBansLimit globally-scoped active
// bans (proxy_host_id IS NULL). During SyncAllConfigs this would otherwise
// run identically for every host — caching saves N-1 DB round-trips.
func (r *RateLimitRepository) GetActiveGlobalBans(ctx context.Context) ([]model.BannedIP, error) {
	key := r.bansCacheKeyGlobal()
	if r.cache != nil {
		var cached []model.BannedIP
		if err := r.cache.Get(ctx, key, &cached); err == nil {
			return cached, nil
		}
	}

	rows, err := r.db.QueryContext(ctx, `
		SELECT id, proxy_host_id, ip_address, reason, fail_count, banned_at,
		       expires_at, is_permanent, COALESCE(is_auto_banned, false), created_at
		FROM banned_ips
		WHERE proxy_host_id IS NULL AND (is_permanent = TRUE OR expires_at > NOW())
		ORDER BY banned_at DESC
		LIMIT $1
	`, activeBansLimit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	bans := make([]model.BannedIP, 0, 32)
	for rows.Next() {
		var b model.BannedIP
		var phID sql.NullString
		var reason sql.NullString
		var expiresAt sql.NullTime
		if err := rows.Scan(&b.ID, &phID, &b.IPAddress, &reason, &b.FailCount,
			&b.BannedAt, &expiresAt, &b.IsPermanent, &b.IsAutoBanned, &b.CreatedAt); err != nil {
			return nil, err
		}
		if phID.Valid {
			b.ProxyHostID = &phID.String
		}
		b.Reason = reason.String
		if expiresAt.Valid {
			b.ExpiresAt = &expiresAt.Time
		}
		bans = append(bans, b)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}

	if r.cache != nil {
		if err := r.cache.Set(ctx, key, bans, activeBansTTL); err != nil {
			log.Printf("[Cache] Failed to cache global bans: %v", err)
		}
	}
	return bans, nil
}

func (r *RateLimitRepository) BanIP(ctx context.Context, proxyHostID *string, ip, reason string, banTime int) (*model.BannedIP, error) {
	return r.banIP(ctx, proxyHostID, ip, reason, banTime, 1, false)
}

// BanAutoIP records an automatic ban while preserving the fail count/source flag
// and using the same active-ban cache invalidation path as manual bans.
func (r *RateLimitRepository) BanAutoIP(ctx context.Context, proxyHostID *string, ip, reason string, banTime int, failCount int) (*model.BannedIP, error) {
	if failCount < 1 {
		failCount = 1
	}
	return r.banIP(ctx, proxyHostID, ip, reason, banTime, failCount, true)
}

func (r *RateLimitRepository) banIP(ctx context.Context, proxyHostID *string, ip, reason string, banTime int, failCount int, isAuto bool) (*model.BannedIP, error) {
	var expiresAt *time.Time
	isPermanent := banTime == 0

	if !isPermanent {
		t := time.Now().Add(time.Duration(banTime) * time.Second)
		expiresAt = &t
	}

	// Replace any existing ban for this IP in the same scope with ONE statement.
	// The previous DELETE-then-INSERT was not atomic and left two windows open:
	// an INSERT that never ran after the DELETE had already committed (cancelled
	// request context — the manual ban handler passes the request's — statement
	// timeout, pool reset) silently LIFTED an existing ban, and two writers on
	// the same scope (manual ban, fail2ban's global jail, WAF auto-ban) could
	// both delete before either inserted, so the loser failed with 23505 instead
	// of refreshing. fail2ban's host-scoped path kept its upsert all along; this
	// brings the shared helper back in line with it.
	//
	// Postgres infers a single arbiter index per statement and the two scopes
	// live on two partial unique indexes, so the conflict target is per scope
	// and the WHERE predicate is required — without it the arbiter cannot be
	// inferred (42P10). Those predicates are the exact complements of the old
	// DELETE predicates, so ON CONFLICT can only ever refresh the row the DELETE
	// would have removed.
	onConflict := "ON CONFLICT (ip_address) WHERE proxy_host_id IS NULL"
	if proxyHostID != nil {
		onConflict = "ON CONFLICT (ip_address, proxy_host_id) WHERE proxy_host_id IS NOT NULL"
	}

	// Every mutable column comes from EXCLUDED: is_auto_banned must not be
	// hard-coded (a manual re-ban of an auto-banned IP has to become manual) and
	// expires_at must stay raw (a COALESCE would stop a permanent re-ban from
	// clearing a prior expiry).
	query := `
		INSERT INTO banned_ips (proxy_host_id, ip_address, reason, fail_count, banned_at, expires_at, is_permanent, is_auto_banned)
		VALUES ($1, $2, $3, $4, NOW(), $5, $6, $7)
		` + onConflict + ` DO UPDATE SET
			reason = EXCLUDED.reason,
			fail_count = EXCLUDED.fail_count,
			banned_at = EXCLUDED.banned_at,
			expires_at = EXCLUDED.expires_at,
			is_permanent = EXCLUDED.is_permanent,
			is_auto_banned = EXCLUDED.is_auto_banned
		RETURNING id, proxy_host_id, ip_address, reason, fail_count, banned_at, expires_at, is_permanent, is_auto_banned, created_at
	`

	var b model.BannedIP
	var phID sql.NullString
	var reasonOut sql.NullString
	var expiresAtOut sql.NullTime

	err := r.db.QueryRowContext(ctx, query, proxyHostID, ip, reason, failCount, expiresAt, isPermanent, isAuto).Scan(
		&b.ID, &phID, &b.IPAddress, &reasonOut, &b.FailCount, &b.BannedAt, &expiresAtOut, &b.IsPermanent, &b.IsAutoBanned, &b.CreatedAt,
	)
	if err != nil {
		return nil, err
	}

	if phID.Valid {
		b.ProxyHostID = &phID.String
	}
	b.Reason = reasonOut.String
	if expiresAtOut.Valid {
		b.ExpiresAt = &expiresAtOut.Time
	}

	r.invalidateBans(ctx, proxyHostID)
	return &b, nil
}

func (r *RateLimitRepository) GetBannedIPByID(ctx context.Context, id string) (*model.BannedIP, error) {
	query := `
		SELECT id, proxy_host_id, ip_address, reason, fail_count, banned_at, expires_at, is_permanent, created_at
		FROM banned_ips WHERE id = $1
	`

	var b model.BannedIP
	var phID sql.NullString
	var reason sql.NullString
	var expiresAt sql.NullTime

	err := r.db.QueryRowContext(ctx, query, id).Scan(
		&b.ID, &phID, &b.IPAddress, &reason, &b.FailCount, &b.BannedAt, &expiresAt, &b.IsPermanent, &b.CreatedAt,
	)
	if err != nil {
		if err == sql.ErrNoRows {
			return nil, nil
		}
		return nil, err
	}

	if phID.Valid {
		b.ProxyHostID = &phID.String
	}
	b.Reason = reason.String
	if expiresAt.Valid {
		b.ExpiresAt = &expiresAt.Time
	}

	return &b, nil
}

// UpdateBanDuration re-dates an existing ban. banTime is seconds from NOW, and
// 0 means permanent — the same convention BanIP uses.
//
// Relative to now rather than to when the ban started: "give this one another
// day" is the operation people actually perform, and dating from the original
// ban would silently expire a ban whose window has already passed. (#252)
func (r *RateLimitRepository) UpdateBanDuration(ctx context.Context, id string, banTime int) (*model.BannedIP, error) {
	var expiresAt *time.Time
	isPermanent := banTime == 0
	if !isPermanent {
		t := time.Now().Add(time.Duration(banTime) * time.Second)
		expiresAt = &t
	}

	var phID sql.NullString
	err := r.db.QueryRowContext(ctx, `
		UPDATE banned_ips SET expires_at = $2, is_permanent = $3
		WHERE id = $1 RETURNING proxy_host_id`, id, expiresAt, isPermanent).Scan(&phID)
	if err == sql.ErrNoRows {
		return nil, sql.ErrNoRows
	}
	if err != nil {
		return nil, err
	}

	var phPtr *string
	if phID.Valid {
		phPtr = &phID.String
	}
	// The ban list is cached per host; a stale entry would keep serving the old
	// expiry until the TTL lapsed.
	r.invalidateBans(ctx, phPtr)

	return r.GetBannedIPByID(ctx, id)
}

func (r *RateLimitRepository) UnbanIP(ctx context.Context, id string) error {
	// DELETE ... RETURNING lets us discover which host's cache to invalidate
	// without a separate SELECT round-trip.
	var phID sql.NullString
	err := r.db.QueryRowContext(ctx, "DELETE FROM banned_ips WHERE id = $1 RETURNING proxy_host_id", id).Scan(&phID)
	if err != nil {
		if err == sql.ErrNoRows {
			return nil
		}
		return err
	}
	var phPtr *string
	if phID.Valid {
		phPtr = &phID.String
	}
	r.invalidateBans(ctx, phPtr)
	return nil
}

// GetBannedIPsByIDs returns banned IPs by ID in a single query. Used by
// bulk-unban to pre-fetch IP/host info for cache invalidation and history
// records. Missing IDs are silently omitted from the result.
func (r *RateLimitRepository) GetBannedIPsByIDs(ctx context.Context, ids []string) ([]model.BannedIP, error) {
	if len(ids) == 0 {
		return nil, nil
	}
	query := `
		SELECT id, proxy_host_id, ip_address, reason, fail_count, banned_at, expires_at, is_permanent, created_at
		FROM banned_ips WHERE id = ANY($1::uuid[])
	`
	rows, err := r.db.QueryContext(ctx, query, pq.Array(ids))
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []model.BannedIP
	for rows.Next() {
		var b model.BannedIP
		var phID sql.NullString
		var reason sql.NullString
		var expiresAt sql.NullTime
		if err := rows.Scan(&b.ID, &phID, &b.IPAddress, &reason, &b.FailCount, &b.BannedAt, &expiresAt, &b.IsPermanent, &b.CreatedAt); err != nil {
			return nil, err
		}
		if phID.Valid {
			b.ProxyHostID = &phID.String
		}
		b.Reason = reason.String
		if expiresAt.Valid {
			b.ExpiresAt = &expiresAt.Time
		}
		out = append(out, b)
	}
	return out, rows.Err()
}

// UnbanIPsByIDs deletes multiple banned IPs in a single statement. Returns
// the number of rows actually removed; IDs that no longer exist are silently
// ignored. Cache is invalidated globally because the deleted bans may span
// multiple proxy hosts.
func (r *RateLimitRepository) UnbanIPsByIDs(ctx context.Context, ids []string) (int64, error) {
	if len(ids) == 0 {
		return 0, nil
	}
	rows, err := r.db.QueryContext(ctx, "DELETE FROM banned_ips WHERE id = ANY($1::uuid[]) RETURNING proxy_host_id", pq.Array(ids))
	if err != nil {
		return 0, err
	}
	defer rows.Close()

	var n int64
	hostIDs := make(map[string]struct{})
	// The DELETE has already run server-side by the time the first row is read,
	// so a Scan or rows.Err failure still leaves the rows gone. Invalidate on
	// every exit path, or that error leaves precisely the stale cache this
	// function exists to clear. Detached from cancellation because the handler
	// passes the request context and "Unban all" sends 100-id batches: a client
	// that walks away would otherwise delete the rows and skip the Delete.
	defer func() {
		r.invalidateBansForHosts(context.WithoutCancel(ctx), hostIDs)
	}()

	for rows.Next() {
		var phID sql.NullString
		if err := rows.Scan(&phID); err != nil {
			return 0, err
		}
		n++
		if phID.Valid {
			hostIDs[phID.String] = struct{}{}
		}
	}
	if err := rows.Err(); err != nil {
		return 0, err
	}
	return n, nil
}

func (r *RateLimitRepository) UnbanIPByAddress(ctx context.Context, ip string) error {
	rows, err := r.db.QueryContext(ctx, "DELETE FROM banned_ips WHERE ip_address = $1 RETURNING proxy_host_id", ip)
	if err != nil {
		return err
	}
	defer rows.Close()

	hostIDs := make(map[string]struct{})
	// Same reasoning as UnbanIPsByIDs: the rows are already deleted, so every
	// exit path must invalidate, and it must survive a cancelled request.
	defer func() {
		r.invalidateBansForHosts(context.WithoutCancel(ctx), hostIDs)
	}()

	for rows.Next() {
		var phID sql.NullString
		if err := rows.Scan(&phID); err != nil {
			return err
		}
		if phID.Valid {
			hostIDs[phID.String] = struct{}{}
		}
	}
	if err := rows.Err(); err != nil {
		return err
	}
	return nil
}

// DeleteExpiredBans removes every ban whose time is up, host-scoped and global,
// manual and automatic, and returns the removed rows. The active-ban caches go
// with them: a config rendered from a cached list would keep blocking.
func (r *RateLimitRepository) DeleteExpiredBans(ctx context.Context) ([]model.BannedIP, error) {
	rows, err := r.db.QueryContext(ctx, `
		DELETE FROM banned_ips
		WHERE expires_at IS NOT NULL AND expires_at < NOW() AND is_permanent = FALSE
		RETURNING id, proxy_host_id, ip_address, reason
	`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var bans []model.BannedIP
	hostIDs := make(map[string]struct{})
	// The rows are gone once the first one is read, so every exit invalidates.
	defer func() {
		if len(bans) > 0 {
			r.invalidateBansForHosts(context.WithoutCancel(ctx), hostIDs)
		}
	}()
	for rows.Next() {
		var b model.BannedIP
		var phID, reason sql.NullString
		if err := rows.Scan(&b.ID, &phID, &b.IPAddress, &reason); err != nil {
			return bans, err
		}
		if phID.Valid {
			b.ProxyHostID = &phID.String
			hostIDs[phID.String] = struct{}{}
		}
		b.Reason = reason.String
		bans = append(bans, b)
	}
	return bans, rows.Err()
}

// InvalidateActiveBans drops the cached active-ban lists of the given hosts and
// the global one, so that the next render reads them from the database.
func (r *RateLimitRepository) InvalidateActiveBans(ctx context.Context, hostIDs map[string]struct{}) {
	r.invalidateBansForHosts(ctx, hostIDs)
}

func (r *RateLimitRepository) IsIPBanned(ctx context.Context, proxyHostID *string, ip string) (bool, error) {
	var query string
	var args []interface{}

	if proxyHostID != nil {
		query = `
			SELECT EXISTS(
				SELECT 1 FROM banned_ips
				WHERE ip_address = $1
				AND (proxy_host_id = $2 OR proxy_host_id IS NULL)
				AND (expires_at > NOW() OR is_permanent = TRUE)
			)
		`
		args = []interface{}{ip, *proxyHostID}
	} else {
		query = `
			SELECT EXISTS(
				SELECT 1 FROM banned_ips
				WHERE ip_address = $1
				AND (expires_at > NOW() OR is_permanent = TRUE)
			)
		`
		args = []interface{}{ip}
	}

	var exists bool
	err := r.db.QueryRowContext(ctx, query, args...).Scan(&exists)
	return exists, err
}

// GetActiveBannedIPSet returns the set of IPs from the given list that are currently actively banned.
func (r *RateLimitRepository) GetActiveBannedIPSet(ctx context.Context, ips []string) (map[string]bool, error) {
	result := make(map[string]bool)
	if len(ips) == 0 {
		return result, nil
	}

	query := `
		SELECT DISTINCT ip_address FROM banned_ips
		WHERE ip_address = ANY($1) AND (is_permanent = TRUE OR expires_at > NOW())
	`

	rows, err := r.db.QueryContext(ctx, query, pq.Array(ips))
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	for rows.Next() {
		var ip string
		if err := rows.Scan(&ip); err != nil {
			return nil, err
		}
		result[ip] = true
	}

	return result, rows.Err()
}
