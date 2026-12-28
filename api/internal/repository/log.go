package repository

import (
	"context"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"log"
	"net"
	"strings"
	"time"

	"nginx-proxy-guard/internal/database"
	"nginx-proxy-guard/internal/model"
	"nginx-proxy-guard/pkg/cache"

	"github.com/google/uuid"
)

// canaryURIExclusion drops internal PipelineCanary self-test rows
// (/__npg_canary?n=<nonce>) from any read over logs_partitioned. The rows must
// stay in the table (CanaryRowExists validates the pipeline against them), so
// every user-facing read/aggregation must filter them on read. Adding this to a
// shared const — instead of re-typing the literal per query — is deliberate: the
// exclusion was previously hand-wired into only some paths, so new aggregations
// silently counted canary traffic (#191). Use this everywhere logs_partitioned
// is read for users/stats. NOTE: the `__` are SQL LIKE single-char wildcards, not
// literals — harmless (they still match the literal "__") and kept identical to
// the original exclusion so the golden/grep tests stay consistent.
const canaryURIExclusion = "(request_uri NOT LIKE '/__npg_canary%' OR request_uri IS NULL)"

// logCursor encodes the (created_at, id) of the last row from a previous page
// so the next page can be served via WHERE (created_at, id) < ($1, $2) instead
// of OFFSET N. created_at is the hypertable partition key, so ordering/keyset on
// it lets TimescaleDB walk chunks newest-first and stop early (vs. sorting the
// whole window when ordering by timestamp). Round-trips through base64-encoded
// JSON so it stays opaque to clients (they shouldn't construct or interpret it).
type logCursor struct {
	CreatedAt time.Time `json:"c"`
	ID        string    `json:"i"`
}

func encodeLogCursor(c logCursor) (string, error) {
	b, err := json.Marshal(c)
	if err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}

func decodeLogCursor(s string) (logCursor, error) {
	var c logCursor
	b, err := base64.RawURLEncoding.DecodeString(s)
	if err != nil {
		return c, fmt.Errorf("invalid cursor encoding: %w", err)
	}
	if err := json.Unmarshal(b, &c); err != nil {
		return c, fmt.Errorf("invalid cursor payload: %w", err)
	}
	if c.ID == "" || c.CreatedAt.IsZero() {
		return c, fmt.Errorf("cursor missing fields")
	}
	// Reject far-future values. Without this, `(created_at, id) < ($ca, $id)`
	// would match every existing row and the "cursor" silently becomes "give me
	// everything", defeating pagination. Allow a small clock-skew margin so a
	// freshly-issued cursor isn't rejected by a marginally-behind client clock.
	if c.CreatedAt.After(time.Now().Add(time.Minute)) {
		return c, fmt.Errorf("cursor created_at in future")
	}
	return c, nil
}

type LogRepository struct {
	db    *database.DB
	cache *cache.RedisClient
}

func NewLogRepository(db *database.DB) *LogRepository {
	return &LogRepository{db: db}
}

// SetCache sets the cache client for the repository
func (r *LogRepository) SetCache(c *cache.RedisClient) {
	r.cache = c
}

// buildHostFilter converts a host filter pattern to SQL condition and value.
// - "example.com" -> exact match (host = 'example.com')
// - "*.example.com" -> wildcard match (host LIKE '%.example.com')
func buildHostFilter(host string, argIndex int) (condition string, value string, isExact bool) {
	if strings.HasPrefix(host, "*") {
		// Wildcard pattern: *.example.com -> %.example.com
		pattern := "%" + strings.TrimPrefix(host, "*")
		return fmt.Sprintf("host LIKE $%d", argIndex), pattern, false
	}
	// Exact match
	return fmt.Sprintf("host = $%d", argIndex), host, true
}

func (r *LogRepository) Create(ctx context.Context, req *model.CreateLogRequest) (*model.Log, error) {
	query := `
		INSERT INTO logs_partitioned (
			log_type, timestamp, host, client_ip,
			geo_country, geo_country_code, geo_city, geo_asn, geo_org,
			request_method, request_uri, request_protocol, status_code,
			body_bytes_sent, request_time, upstream_response_time,
			upstream_addr, upstream_status,
			http_referer, http_user_agent, http_x_forwarded_for,
			severity, error_message,
			rule_id, rule_message, rule_severity, rule_data, attack_type, action_taken,
			block_reason, bot_category, exploit_rule,
			proxy_host_id, raw_log, server_port
		) VALUES (
			$1, $2, NULLIF($3, ''), NULLIF($4, '')::inet,
			NULLIF($5, ''), NULLIF($6, ''), NULLIF($7, ''), NULLIF($8, ''), NULLIF($9, ''),
			NULLIF($10, ''), NULLIF($11, ''), NULLIF($12, ''), NULLIF($13, 0),
			NULLIF($14::bigint, 0), NULLIF($15::double precision, 0), NULLIF($16::double precision, 0),
			NULLIF($17, ''), NULLIF($18, ''),
			NULLIF($19, ''), NULLIF($20, ''), NULLIF($21, ''),
			NULLIF($22, '')::log_severity, NULLIF($23, ''),
			NULLIF($24::bigint, 0), NULLIF($25, ''), NULLIF($26, ''), NULLIF($27, ''), NULLIF($28, ''), NULLIF($29, ''),
			COALESCE(NULLIF($30, '')::block_reason, 'none'), NULLIF($31, ''), NULLIF($32, ''),
			NULLIF($33, '')::uuid, NULLIF($34, ''), NULLIF($35, 0)
		)
		RETURNING id, log_type, timestamp, host, client_ip,
			geo_country, geo_country_code, geo_city, geo_asn, geo_org,
			request_method, request_uri, request_protocol, status_code,
			body_bytes_sent, request_time, upstream_response_time,
			upstream_addr, upstream_status,
			http_referer, http_user_agent, http_x_forwarded_for,
			severity, error_message,
			rule_id, rule_message, rule_severity, rule_data, attack_type, action_taken,
			block_reason, bot_category, exploit_rule,
			proxy_host_id, raw_log, created_at, server_port
	`

	timestamp := req.Timestamp
	if timestamp.IsZero() {
		timestamp = time.Now()
	}
	// Sent as UTC: the column keeps the instant, not the offset, and Postgres
	// refuses an offset past ±15:59 that RFC 3339 allows up to ±23:59 (#325).
	timestamp = timestamp.UTC()

	var log model.Log
	var host, clientIP, requestMethod, requestURI, requestProtocol sql.NullString
	var geoCountry, geoCountryCode, geoCity, geoASN, geoOrg sql.NullString
	var statusCode sql.NullInt32
	var ruleID sql.NullInt64
	var bodyBytesSent sql.NullInt64
	var requestTime, upstreamResponseTime sql.NullFloat64
	var upstreamAddr, upstreamStatus sql.NullString
	var httpReferer, httpUserAgent, httpXForwardedFor sql.NullString
	var severity, errorMessage sql.NullString
	var ruleMessage, ruleSeverity, ruleData, attackType, actionTaken sql.NullString
	var blockReason, botCategory, exploitRule sql.NullString
	var proxyHostID, rawLog sql.NullString
	var serverPort sql.NullInt32

	err := r.db.QueryRowContext(ctx, query,
		req.LogType, timestamp, req.Host, req.ClientIP,
		req.GeoCountry, req.GeoCountryCode, req.GeoCity, req.GeoASN, req.GeoOrg,
		req.RequestMethod, req.RequestURI, req.RequestProtocol, req.StatusCode,
		req.BodyBytesSent, req.RequestTime, req.UpstreamResponseTime,
		req.UpstreamAddr, req.UpstreamStatus,
		req.HTTPReferer, req.HTTPUserAgent, req.HTTPXForwardedFor,
		req.Severity, req.ErrorMessage,
		req.RuleID, req.RuleMessage, req.RuleSeverity, req.RuleData, req.AttackType, req.ActionTaken,
		req.BlockReason, req.BotCategory, req.ExploitRule,
		req.ProxyHostID, req.RawLog,
		req.ServerPort,
	).Scan(
		&log.ID, &log.LogType, &log.Timestamp, &host, &clientIP,
		&geoCountry, &geoCountryCode, &geoCity, &geoASN, &geoOrg,
		&requestMethod, &requestURI, &requestProtocol, &statusCode,
		&bodyBytesSent, &requestTime, &upstreamResponseTime,
		&upstreamAddr, &upstreamStatus,
		&httpReferer, &httpUserAgent, &httpXForwardedFor,
		&severity, &errorMessage,
		&ruleID, &ruleMessage, &ruleSeverity, &ruleData, &attackType, &actionTaken,
		&blockReason, &botCategory, &exploitRule,
		&proxyHostID, &rawLog, &log.CreatedAt, &serverPort,
	)

	if err != nil {
		return nil, fmt.Errorf("failed to create log: %w", err)
	}

	// Map nullable fields
	if host.Valid {
		log.Host = &host.String
	}
	if clientIP.Valid {
		ip := net.ParseIP(clientIP.String)
		log.ClientIP = &ip
	}
	if geoCountry.Valid {
		log.GeoCountry = &geoCountry.String
	}
	if geoCountryCode.Valid {
		log.GeoCountryCode = &geoCountryCode.String
	}
	if geoCity.Valid {
		log.GeoCity = &geoCity.String
	}
	if geoASN.Valid {
		log.GeoASN = &geoASN.String
	}
	if geoOrg.Valid {
		log.GeoOrg = &geoOrg.String
	}
	if requestMethod.Valid {
		log.RequestMethod = &requestMethod.String
	}
	if requestURI.Valid {
		log.RequestURI = &requestURI.String
	}
	if requestProtocol.Valid {
		log.RequestProtocol = &requestProtocol.String
	}
	if statusCode.Valid {
		code := int(statusCode.Int32)
		log.StatusCode = &code
	}
	if bodyBytesSent.Valid {
		log.BodyBytesSent = &bodyBytesSent.Int64
	}
	if requestTime.Valid {
		log.RequestTime = &requestTime.Float64
	}
	if upstreamResponseTime.Valid {
		log.UpstreamResponseTime = &upstreamResponseTime.Float64
	}
	if upstreamAddr.Valid {
		log.UpstreamAddr = &upstreamAddr.String
	}
	if upstreamStatus.Valid {
		log.UpstreamStatus = &upstreamStatus.String
	}
	if httpReferer.Valid {
		log.HTTPReferer = &httpReferer.String
	}
	if httpUserAgent.Valid {
		log.HTTPUserAgent = &httpUserAgent.String
	}
	if httpXForwardedFor.Valid {
		log.HTTPXForwardedFor = &httpXForwardedFor.String
	}
	if severity.Valid {
		sev := model.LogSeverity(severity.String)
		log.Severity = &sev
	}
	if errorMessage.Valid {
		log.ErrorMessage = &errorMessage.String
	}
	if ruleID.Valid {
		id := ruleID.Int64
		log.RuleID = &id
	}
	if ruleMessage.Valid {
		log.RuleMessage = &ruleMessage.String
	}
	if ruleSeverity.Valid {
		log.RuleSeverity = &ruleSeverity.String
	}
	if ruleData.Valid {
		log.RuleData = &ruleData.String
	}
	if attackType.Valid {
		log.AttackType = &attackType.String
	}
	if actionTaken.Valid {
		log.ActionTaken = &actionTaken.String
	}
	// Mapped as List maps them, so a stored entry reads back the same way.
	if blockReason.Valid {
		br := model.BlockReason(blockReason.String)
		log.BlockReason = &br
	}
	if botCategory.Valid {
		log.BotCategory = &botCategory.String
	}
	if exploitRule.Valid && exploitRule.String != "" {
		log.ExploitRule = &exploitRule.String
	}
	if proxyHostID.Valid {
		log.ProxyHostID = &proxyHostID.String
	}
	if rawLog.Valid {
		log.RawLog = &rawLog.String
	}
	if serverPort.Valid {
		port := int(serverPort.Int32)
		log.ServerPort = &port
	}

	return &log, nil
}

func (r *LogRepository) CreateBatch(ctx context.Context, logs []model.CreateLogRequest) error {
	if len(logs) == 0 {
		return nil
	}

	// Try batch transaction first
	err := r.createBatchTx(ctx, logs)
	if err == nil {
		return nil
	}

	// Distinguish a connection-level failure (DB down/unreachable) from a poison
	// row. A cheap PingContext tells them apart: if the DB itself is unreachable,
	// the per-row fallback below would issue up to len(logs) doomed single-row
	// round trips per flush tick — and the collector re-queues and retries every
	// second, turning a DB outage into a self-inflicted round-trip storm. When
	// the ping fails, skip the fallback and return the error so the caller backs
	// off (the rows are re-queued, not lost). When the ping succeeds the DB is
	// up and the batch failure is a poison row, so the per-row fallback still
	// runs to isolate it — its behavior is unchanged.
	pingCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
	pingErr := r.db.PingContext(pingCtx)
	cancel()
	if pingErr != nil {
		log.Printf("[LogRepository] Batch insert failed and DB ping failed (%v); skipping per-row fallback to avoid retry storm: %v", pingErr, err)
		return fmt.Errorf("database unreachable during batch insert: %w", err)
	}

	// Batch failed but DB is up (poison row) - fall back to mini-batch inserts (50 at a time) to avoid N round-trips
	log.Printf("[LogRepository] Batch insert failed, falling back to mini-batch inserts: %v", err)
	const miniBatchSize = 50
	var failCount int
	for i := 0; i < len(logs); i += miniBatchSize {
		end := i + miniBatchSize
		if end > len(logs) {
			end = len(logs)
		}
		chunk := logs[i:end]
		if err := r.createBatchTx(ctx, chunk); err != nil {
			// Mini-batch failed, fall back to individual inserts for this chunk
			for j, req := range chunk {
				if err := r.createSingle(ctx, &req); err != nil {
					failCount++
					log.Printf("[LogRepository] Failed to insert log %d/%d: %v", i+j+1, len(logs), err)
				}
			}
		}
	}
	if failCount > 0 {
		log.Printf("[LogRepository] Mini-batch fallback: %d/%d logs failed", failCount, len(logs))
	}
	if failCount == len(logs) {
		return fmt.Errorf("all %d log inserts failed after batch failure", failCount)
	}
	return nil
}

// ListResult bundles paginated logs with the keyset cursor for the next page.
//
// Total is NOT a true row count — it's a synthetic value (offset + len(Logs),
// +1 when hasMore) so callers can detect "more rows exist" without paying for
// COUNT(*). Treat it as a one-bit "are there more pages?" signal, not as an
// accurate row total.
//
// NextCursor is empty when there are no further rows or when the request used
// a custom (non-default) sort order (the encoded cursor only carries
// created_at+id; switching sort key would silently return the wrong rows).
//
// AsOf is set for the time sort: the moment its pages are pinned to
// (model.LogFilter.AsOf).
type ListResult struct {
	Logs       []model.Log
	Total      int
	NextCursor string
	AsOf       *time.Time
}

// requestTimeOrder returns the ORDER BY of the time sort (sort_by=timestamp)
// and a created_at window to read it from, given the list's WHERE clause and
// the placeholder of how many rows the page reaches (offset + rows fetched).
//
// Rows are stored in insert order, and a row can trail its request by
// seconds: nginx holds each worker's lines for up to 5 s (flush=5s), the
// collector stores a batch a second, and rows of one batch share created_at,
// ordered among themselves by a random id (#373). timestamp has no index, so
// ordering by it outright sorts the whole time window. Instead the window is
// bounded by the first rows in created_at order, which the created_at index
// reads cheaply.
//
// Newest first, the key is the request time, or the insert time when that is
// earlier (a skewed clock), so no row's key is later than its created_at. A
// row created before the least key of the first rows ranks after all of them
// and cannot be on the page. Oldest first, a row's key is at least its
// created_at less a minute, so a row created over a minute after the greatest
// key of the first rows ranks after them. A row stored more than a minute after
// its request is placed, oldest first, a minute before it was stored.
func requestTimeOrder(where string, asc bool, reachArg int) (window, orderBy string) {
	if asc {
		key := "GREATEST(timestamp, created_at - interval '1 minute')"
		return fmt.Sprintf(`created_at <= (SELECT max(%s) FROM (SELECT timestamp, created_at FROM logs_partitioned %s ORDER BY created_at ASC, id ASC LIMIT $%d) w) + interval '1 minute'`, key, where, reachArg),
			key + " ASC, created_at ASC, id ASC"
	}
	key := "LEAST(timestamp, created_at)"
	return fmt.Sprintf(`created_at >= (SELECT min(%s) FROM (SELECT timestamp, created_at FROM logs_partitioned %s ORDER BY created_at DESC, id DESC LIMIT $%d) w)`, key, where, reachArg),
		key + " DESC, created_at DESC, id DESC"
}

// wafAccessLine matches the access row of a request the WAF refused. The WAF's
// event is a row of its own with the same reason, so what counts both kinds of
// row leaves this one out.
const wafAccessLine = "(log_type = 'access' AND block_reason = 'waf')"

// blockedLogCondition matches the requests the dashboard counts as blocked
// (dashboardBlocked24hSQL): a row with a block reason, or a 403 that never
// reached an upstream. A WAF block before v3.0.1 left its access row at 'none',
// so the reason alone misses it (#407).
const blockedLogCondition = "(block_reason != 'none' OR (status_code = 403 AND (upstream_addr IS NULL OR upstream_addr IN ('', '-'))))"

func (r *LogRepository) List(ctx context.Context, filter *model.LogFilter, page, perPage int) (*ListResult, error) {
	if page < 1 {
		page = 1
	}
	if perPage < 1 {
		perPage = 50
	}
	if perPage > 1000 {
		perPage = 1000
	}
	offset := (page - 1) * perPage

	// The time sort (sort_by=timestamp) orders by request time, read through a
	// window of created_at (requestTimeOrder); the default order is created_at.
	sortBy := ""
	if filter != nil && filter.SortBy != nil {
		sortBy = *filter.SortBy
	}

	// Cursor mode is only safe for the default sort. Custom SortBy still
	// uses OFFSET because the cursor encodes (created_at, id) — switching
	// the sort key mid-stream would silently return the wrong rows.
	useCursor := false
	var cursor logCursor
	if filter != nil && filter.Cursor != nil && *filter.Cursor != "" &&
		(sortBy == "" || sortBy == "created_at") &&
		(filter.SortOrder == nil || strings.EqualFold(*filter.SortOrder, "desc")) {
		// Keyset predicate below is DESC-only ((created_at,id) < cursor); an ASC
		// sort must fall back to OFFSET or it would page the wrong direction.
		c, err := decodeLogCursor(*filter.Cursor)
		if err == nil {
			cursor = c
			useCursor = true
		} else {
			// Bad cursor falls through to OFFSET mode — better than 500.
			// Log so support can diagnose user reports of "skipped logs after
			// clicking Next" (which is what a silently-mismatched cursor causes).
			log.Printf("[LogRepository] cursor decode failed (page=%d): %v", page, err)
		}
	}

	// Build WHERE clause using shared builder
	conditions := []string{}
	args := []interface{}{}
	argIndex := 1

	// Always exclude canary self-test rows (internal pipeline diagnostics) from
	// the user-facing logs list, regardless of any user filters.
	conditions = append(conditions, canaryURIExclusion)

	if filter != nil {
		if filter.LogType != nil {
			conditions = append(conditions, fmt.Sprintf("log_type = $%d", argIndex))
			args = append(args, *filter.LogType)
			argIndex++

			// For access logs, exclude internal requests
			if *filter.LogType == "access" {
				conditions = append(conditions, "(request_uri NOT IN ('/health', '/nginx_status') OR request_uri IS NULL)")
				conditions = append(conditions, "(request_uri NOT LIKE '/.well-known/%' OR request_uri IS NULL)")
				conditions = append(conditions, "(host NOT IN ('localhost', '127.0.0.1', 'nginx', '') OR host IS NULL)")
			}
		}
		if filter.Host != nil && *filter.Host != "" {
			condition, value, _ := buildHostFilter(*filter.Host, argIndex)
			conditions = append(conditions, condition)
			args = append(args, value)
			argIndex++
		}
		if filter.ClientIP != nil && *filter.ClientIP != "" {
			conditions = append(conditions, fmt.Sprintf("client_ip = $%d::inet", argIndex))
			args = append(args, *filter.ClientIP)
			argIndex++
		}
		if filter.StatusCode != nil && *filter.StatusCode > 0 {
			conditions = append(conditions, fmt.Sprintf("status_code = $%d", argIndex))
			args = append(args, *filter.StatusCode)
			argIndex++
		}
		if filter.Severity != nil {
			conditions = append(conditions, fmt.Sprintf("severity = $%d", argIndex))
			args = append(args, *filter.Severity)
			argIndex++
		}
		if filter.RuleID != nil && *filter.RuleID > 0 {
			// Use partial match (prefix) for rule_id filter
			conditions = append(conditions, fmt.Sprintf("rule_id::text LIKE $%d", argIndex))
			args = append(args, fmt.Sprintf("%d%%", *filter.RuleID))
			argIndex++
		}
		if filter.ProxyHostID != nil && *filter.ProxyHostID != "" {
			// Guard the ::uuid cast: a malformed value (e.g. "1000") makes
			// Postgres raise "invalid input syntax for type uuid" and 500 the
			// request. Treat an unparseable id as "matches nothing" instead.
			if _, err := uuid.Parse(*filter.ProxyHostID); err == nil {
				conditions = append(conditions, fmt.Sprintf("proxy_host_id = $%d::uuid", argIndex))
				args = append(args, *filter.ProxyHostID)
				argIndex++
			} else {
				conditions = append(conditions, "1=0")
			}
		}
		if filter.StartTime != nil {
			// Bound created_at (the hypertable partition key) so TimescaleDB can
			// prune chunks; filtering timestamp could not prune and forced a
			// lock on every chunk. (Issue #152)
			conditions = append(conditions, fmt.Sprintf("created_at >= $%d", argIndex))
			args = append(args, *filter.StartTime)
			argIndex++
		}
		if filter.EndTime != nil {
			conditions = append(conditions, fmt.Sprintf("created_at <= $%d", argIndex))
			args = append(args, *filter.EndTime)
			argIndex++
		}
		if filter.Search != nil && *filter.Search != "" {
			// Check if search term looks like an IP address
			isIPLike := strings.Contains(*filter.Search, ".") || strings.Contains(*filter.Search, ":")

			// Check if search term contains only digits (for rule_id partial match)
			isNumeric := true
			for _, c := range *filter.Search {
				if c < '0' || c > '9' {
					isNumeric = false
					break
				}
			}

			if isIPLike {
				// Search looks like IP address - search in client_ip field
				conditions = append(conditions, fmt.Sprintf(
					"(host(client_ip) LIKE $%d OR host ILIKE $%d OR http_user_agent ILIKE $%d OR request_uri ILIKE $%d)",
					argIndex, argIndex+1, argIndex+1, argIndex+1,
				))
				args = append(args, *filter.Search+"%", "%"+*filter.Search+"%")
				argIndex += 2
			} else if isNumeric && len(*filter.Search) > 0 {
				// Search is numeric - search by rule_id (partial match using LIKE on text cast)
				conditions = append(conditions, fmt.Sprintf(
					"(rule_id::text LIKE $%d OR request_uri ILIKE $%d OR error_message ILIKE $%d OR rule_message ILIKE $%d)",
					argIndex, argIndex+1, argIndex+1, argIndex+1,
				))
				args = append(args, *filter.Search+"%", "%"+*filter.Search+"%")
				argIndex += 2
			} else {
				// Search is text - search by host, user_agent, uri, and error fields
				conditions = append(conditions, fmt.Sprintf(
					"(host ILIKE $%d OR http_user_agent ILIKE $%d OR request_uri ILIKE $%d OR error_message ILIKE $%d OR rule_message ILIKE $%d)",
					argIndex, argIndex, argIndex, argIndex, argIndex,
				))
				args = append(args, "%"+*filter.Search+"%")
				argIndex++
			}
		}

		// Block reason filters
		if filter.BlockReason != nil && *filter.BlockReason != "" {
			conditions = append(conditions, fmt.Sprintf("block_reason = $%d", argIndex))
			if *filter.BlockReason == model.BlockReasonWAF && filter.LogType == nil {
				conditions = append(conditions, "NOT "+wafAccessLine) // once per block
			}
			args = append(args, *filter.BlockReason)
			argIndex++
		}
		if filter.Blocked {
			conditions = append(conditions, blockedLogCondition)
		}
		if filter.BotCategory != nil && *filter.BotCategory != "" {
			conditions = append(conditions, fmt.Sprintf("bot_category = $%d", argIndex))
			args = append(args, *filter.BotCategory)
			argIndex++
		}
		if filter.ExploitRule != nil && *filter.ExploitRule != "" {
			conditions = append(conditions, fmt.Sprintf("exploit_rule = $%d", argIndex))
			args = append(args, *filter.ExploitRule)
			argIndex++
		}

		// Array filters for multi-select support
		if len(filter.Hosts) > 0 {
			orConditions := make([]string, len(filter.Hosts))
			for i, host := range filter.Hosts {
				condition, value, _ := buildHostFilter(host, argIndex)
				orConditions[i] = condition
				args = append(args, value)
				argIndex++
			}
			conditions = append(conditions, fmt.Sprintf("(%s)", strings.Join(orConditions, " OR ")))
		}
		if len(filter.ClientIPs) > 0 {
			placeholders := make([]string, len(filter.ClientIPs))
			for i, ip := range filter.ClientIPs {
				placeholders[i] = fmt.Sprintf("$%d", argIndex)
				args = append(args, ip)
				argIndex++
			}
			conditions = append(conditions, fmt.Sprintf("host(client_ip) IN (%s)", strings.Join(placeholders, ",")))
		}
		if len(filter.URIs) > 0 {
			orConditions := make([]string, len(filter.URIs))
			for i, uri := range filter.URIs {
				orConditions[i] = fmt.Sprintf("request_uri ILIKE $%d", argIndex)
				args = append(args, "%"+uri+"%")
				argIndex++
			}
			conditions = append(conditions, fmt.Sprintf("(%s)", strings.Join(orConditions, " OR ")))
		}
		if len(filter.UserAgents) > 0 {
			orConditions := make([]string, len(filter.UserAgents))
			for i, ua := range filter.UserAgents {
				orConditions[i] = fmt.Sprintf("http_user_agent ILIKE $%d", argIndex)
				args = append(args, "%"+ua+"%")
				argIndex++
			}
			conditions = append(conditions, fmt.Sprintf("(%s)", strings.Join(orConditions, " OR ")))
		}

		// Extended filters (legacy single-value)
		if filter.UserAgent != nil && *filter.UserAgent != "" {
			conditions = append(conditions, fmt.Sprintf("http_user_agent ILIKE $%d", argIndex))
			args = append(args, "%"+*filter.UserAgent+"%")
			argIndex++
		}
		if filter.URI != nil && *filter.URI != "" {
			conditions = append(conditions, fmt.Sprintf("request_uri ILIKE $%d", argIndex))
			args = append(args, "%"+*filter.URI+"%")
			argIndex++
		}
		if filter.Method != nil && *filter.Method != "" {
			conditions = append(conditions, fmt.Sprintf("request_method = $%d", argIndex))
			args = append(args, *filter.Method)
			argIndex++
		}
		if filter.GeoCountryCode != nil && *filter.GeoCountryCode != "" {
			conditions = append(conditions, fmt.Sprintf("geo_country_code = $%d", argIndex))
			args = append(args, *filter.GeoCountryCode)
			argIndex++
		}
		if len(filter.StatusCodes) > 0 {
			placeholders := make([]string, len(filter.StatusCodes))
			for i, code := range filter.StatusCodes {
				placeholders[i] = fmt.Sprintf("$%d", argIndex)
				args = append(args, code)
				argIndex++
			}
			conditions = append(conditions, fmt.Sprintf("status_code IN (%s)", strings.Join(placeholders, ",")))
		}
		if filter.MinSize != nil && *filter.MinSize > 0 {
			conditions = append(conditions, fmt.Sprintf("body_bytes_sent >= $%d", argIndex))
			args = append(args, *filter.MinSize)
			argIndex++
		}
		if filter.MaxSize != nil && *filter.MaxSize > 0 {
			conditions = append(conditions, fmt.Sprintf("body_bytes_sent <= $%d", argIndex))
			args = append(args, *filter.MaxSize)
			argIndex++
		}
		if filter.MinRequestTime != nil && *filter.MinRequestTime > 0 {
			conditions = append(conditions, fmt.Sprintf("request_time >= $%d", argIndex))
			args = append(args, *filter.MinRequestTime)
			argIndex++
		}
		// Upstream filters (Issue #109). Substring match since upstream_addr may be a
		// comma-separated list on retries; we want "10.0.0.1" to hit "10.0.0.1:8080" too.
		if filter.UpstreamAddr != nil && *filter.UpstreamAddr != "" {
			conditions = append(conditions, fmt.Sprintf("upstream_addr ILIKE $%d", argIndex))
			args = append(args, "%"+*filter.UpstreamAddr+"%")
			argIndex++
		}
		if filter.UpstreamStatus != nil && *filter.UpstreamStatus != "" {
			conditions = append(conditions, fmt.Sprintf("upstream_status ILIKE $%d", argIndex))
			args = append(args, "%"+*filter.UpstreamStatus+"%")
			argIndex++
		}

		// Exclude filters. Entries containing "/" are CIDR ranges (e.g. an
		// internal subnet) matched with the inet containment operator; plain IPs
		// use exact matching via host(). Values are validated at the handler, so
		// they are always a parseable IP or CIDR here. (#210)
		if len(filter.ExcludeIPs) > 0 {
			exactPlaceholders := make([]string, 0, len(filter.ExcludeIPs))
			for _, ip := range filter.ExcludeIPs {
				if strings.Contains(ip, "/") {
					conditions = append(conditions, fmt.Sprintf("(client_ip IS NULL OR NOT (client_ip <<= $%d::inet))", argIndex))
					args = append(args, ip)
					argIndex++
					continue
				}
				exactPlaceholders = append(exactPlaceholders, fmt.Sprintf("$%d", argIndex))
				args = append(args, ip)
				argIndex++
			}
			if len(exactPlaceholders) > 0 {
				// host() extracts the IP without the /32 suffix for exact comparison
				conditions = append(conditions, fmt.Sprintf("(client_ip IS NULL OR host(client_ip) NOT IN (%s))", strings.Join(exactPlaceholders, ",")))
			}
		}
		if len(filter.ExcludeUserAgents) > 0 {
			for _, ua := range filter.ExcludeUserAgents {
				conditions = append(conditions, fmt.Sprintf("(http_user_agent IS NULL OR http_user_agent NOT ILIKE $%d)", argIndex))
				args = append(args, "%"+ua+"%")
				argIndex++
			}
		}
		if len(filter.ExcludeURIs) > 0 {
			for _, uri := range filter.ExcludeURIs {
				conditions = append(conditions, fmt.Sprintf("(request_uri IS NULL OR request_uri NOT ILIKE $%d)", argIndex))
				args = append(args, "%"+uri+"%")
				argIndex++
			}
		}
		if len(filter.ExcludeHosts) > 0 {
			placeholders := make([]string, len(filter.ExcludeHosts))
			for i, host := range filter.ExcludeHosts {
				placeholders[i] = fmt.Sprintf("$%d", argIndex)
				args = append(args, host)
				argIndex++
			}
			conditions = append(conditions, fmt.Sprintf("(host IS NULL OR host NOT IN (%s))", strings.Join(placeholders, ",")))
		}
		if len(filter.ExcludeCountries) > 0 {
			placeholders := make([]string, len(filter.ExcludeCountries))
			for i, country := range filter.ExcludeCountries {
				placeholders[i] = fmt.Sprintf("$%d", argIndex)
				args = append(args, country)
				argIndex++
			}
			conditions = append(conditions, fmt.Sprintf("(geo_country_code IS NULL OR geo_country_code NOT IN (%s))", strings.Join(placeholders, ",")))
		}
		if len(filter.ExcludeStatusCodes) > 0 {
			placeholders := make([]string, len(filter.ExcludeStatusCodes))
			for i, code := range filter.ExcludeStatusCodes {
				placeholders[i] = fmt.Sprintf("$%d", argIndex)
				args = append(args, code)
				argIndex++
			}
			// `error` rows carry a NULL status_code; without the IS NULL arm
			// they would vanish from the error tab whenever any code is excluded.
			conditions = append(conditions, fmt.Sprintf("(status_code IS NULL OR status_code NOT IN (%s))", strings.Join(placeholders, ",")))
		}
	}

	whereClause := ""
	if len(conditions) > 0 {
		whereClause = "WHERE " + strings.Join(conditions, " AND ")
	}

	// Build ORDER BY clause. Default sort is created_at (the hypertable partition
	// key) DESC with `, id DESC` as a stable tiebreaker so keyset pagination
	// doesn't skip or duplicate rows. Ordering by created_at lets TimescaleDB's
	// ChunkAppend walk chunks newest-first and stop at LIMIT, instead of scanning
	// and sorting the entire time window (which ORDER BY timestamp forces, since
	// timestamp is not the partition key and has no covering index). On a large
	// table this is the difference between ~2.6s and ~100ms. It is insert
	// order, not request order: rows can trail their requests by seconds.
	orderBy := "created_at DESC, id DESC"
	customSort := false
	requestTimeSort, requestTimeAsc := false, false
	if sortBy != "" {
		allowedSortFields := map[string]bool{
			"created_at":      true,
			"timestamp":       true,
			"body_bytes_sent": true,
			"request_time":    true,
			"status_code":     true,
			"client_ip":       true,
			"host":            true,
		}
		if allowedSortFields[sortBy] {
			sortOrder := "DESC"
			if filter.SortOrder != nil && (*filter.SortOrder == "asc" || *filter.SortOrder == "ASC") {
				sortOrder = "ASC"
			}
			if sortBy == "created_at" {
				orderBy = fmt.Sprintf("created_at %s, id %s", sortOrder, sortOrder)
				// The cursor predicate is `(created_at, id) < (...)`, which only
				// walks DESC. Ascending order kept minting a cursor the server
				// then refused to honour, so a client following next_cursor —
				// the documented keyset pattern — received page 1 forever.
				if sortOrder == "ASC" {
					customSort = true
				}
			} else if sortBy == "timestamp" {
				// Ordered after the WHERE clause is final (requestTimeOrder).
				requestTimeSort, requestTimeAsc = true, sortOrder == "ASC"
				customSort = true
			} else {
				// Any other explicit sort can't keyset on (created_at, id), so
				// it falls back to OFFSET pagination.
				orderBy = fmt.Sprintf("%s %s", sortBy, sortOrder)
				customSort = true
			}
		}
	}
	if customSort {
		// Custom sort can't safely keyset on (created_at, id).
		useCursor = false
	}

	// Cursor predicate: keep before the LIMIT clause but after the sort.
	// Row-comparison on (created_at, id) matches the ORDER BY so ChunkAppend
	// stays ordered, and keeps the keyset semantics atomic vs. concurrent inserts.
	if useCursor {
		conditions = append(conditions, fmt.Sprintf("(created_at, id) < ($%d, $%d::uuid)", argIndex, argIndex+1))
		args = append(args, cursor.CreatedAt, cursor.ID)
		argIndex += 2
		whereClause = "WHERE " + strings.Join(conditions, " AND ")
	}

	var asOf *time.Time
	if requestTimeSort {
		// OFFSET pages shift as logs are stored, so the pages are pinned to
		// the rows stored by the time page 1 was read: it returns that moment
		// and later pages send it back. A batch whose insert began before it
		// and committed after can still slip into a later page.
		pinned := time.Time{}
		if filter.AsOf != nil {
			pinned = *filter.AsOf
		} else if err := r.db.QueryRowContext(ctx, "SELECT now()").Scan(&pinned); err != nil {
			return nil, fmt.Errorf("failed to list logs: %w", err)
		}
		asOf = &pinned
		conditions = append(conditions, fmt.Sprintf("created_at <= $%d", argIndex))
		args = append(args, pinned)
		argIndex++
		whereClause = "WHERE " + strings.Join(conditions, " AND ")

		var window string
		window, orderBy = requestTimeOrder(whereClause, requestTimeAsc, argIndex)
		args = append(args, offset+perPage+1)
		argIndex++
		conditions = append(conditions, window)
		whereClause = "WHERE " + strings.Join(conditions, " AND ")
	}

	// Fetch perPage+1 rows to determine hasMore without COUNT(*)
	// Select only columns needed for list view to reduce IO (~60% less data)
	fetchLimit := perPage + 1
	// Keyset mode skips OFFSET entirely — the predicate already restricts
	// the result set, so offset=0 is correct.
	effectiveOffset := offset
	if useCursor {
		effectiveOffset = 0
	}
	query := fmt.Sprintf(`
		SELECT id, log_type, timestamp, host, client_ip,
			geo_country, geo_country_code, geo_org,
			request_method, request_uri, status_code,
			body_bytes_sent, request_time,
			upstream_addr, upstream_status,
			http_user_agent,
			severity, error_message,
			rule_id, rule_message, action_taken,
			block_reason, bot_category, exploit_rule,
			created_at, server_port
		FROM logs_partitioned
		%s
		ORDER BY %s
		LIMIT $%d OFFSET $%d
	`, whereClause, orderBy, argIndex, argIndex+1)

	args = append(args, fetchLimit, effectiveOffset)

	rows, err := r.db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, fmt.Errorf("failed to list logs: %w", err)
	}
	defer rows.Close()

	var logs []model.Log
	for rows.Next() {
		var log model.Log
		var host, clientIP, requestMethod, requestURI sql.NullString
		var geoCountry, geoCountryCode, geoOrg sql.NullString
		var statusCode sql.NullInt32
		var ruleID sql.NullInt64
		var bodyBytesSent sql.NullInt64
		var requestTime sql.NullFloat64
		var upstreamAddr, upstreamStatus sql.NullString
		var httpUserAgent sql.NullString
		var severity, errorMessage sql.NullString
		var ruleMessage, actionTaken sql.NullString
		var blockReason, botCategory, exploitRule sql.NullString
		// The Stream log tab shows the port (#392); it is an integer, so it
		// costs the list nothing like the text columns the list leaves out.
		var serverPort sql.NullInt32

		err := rows.Scan(
			&log.ID, &log.LogType, &log.Timestamp, &host, &clientIP,
			&geoCountry, &geoCountryCode, &geoOrg,
			&requestMethod, &requestURI, &statusCode,
			&bodyBytesSent, &requestTime,
			&upstreamAddr, &upstreamStatus,
			&httpUserAgent,
			&severity, &errorMessage,
			&ruleID, &ruleMessage, &actionTaken,
			&blockReason, &botCategory, &exploitRule,
			&log.CreatedAt, &serverPort,
		)
		if err != nil {
			return nil, fmt.Errorf("failed to scan log: %w", err)
		}
		if serverPort.Valid {
			p := int(serverPort.Int32)
			log.ServerPort = &p
		}

		if host.Valid {
			log.Host = &host.String
		}
		if clientIP.Valid {
			ip := net.ParseIP(clientIP.String)
			log.ClientIP = &ip
		}
		if geoCountry.Valid {
			log.GeoCountry = &geoCountry.String
		}
		if geoCountryCode.Valid {
			log.GeoCountryCode = &geoCountryCode.String
		}
		if geoOrg.Valid {
			log.GeoOrg = &geoOrg.String
		}
		if requestMethod.Valid {
			log.RequestMethod = &requestMethod.String
		}
		if requestURI.Valid {
			log.RequestURI = &requestURI.String
		}
		if statusCode.Valid {
			code := int(statusCode.Int32)
			log.StatusCode = &code
		}
		if bodyBytesSent.Valid {
			log.BodyBytesSent = &bodyBytesSent.Int64
		}
		if requestTime.Valid {
			log.RequestTime = &requestTime.Float64
		}
		if upstreamAddr.Valid {
			log.UpstreamAddr = &upstreamAddr.String
		}
		if upstreamStatus.Valid {
			log.UpstreamStatus = &upstreamStatus.String
		}
		if httpUserAgent.Valid {
			log.HTTPUserAgent = &httpUserAgent.String
		}
		if severity.Valid {
			sev := model.LogSeverity(severity.String)
			log.Severity = &sev
		}
		if errorMessage.Valid {
			log.ErrorMessage = &errorMessage.String
		}
		if ruleID.Valid {
			id := ruleID.Int64
			log.RuleID = &id
		}
		if ruleMessage.Valid {
			log.RuleMessage = &ruleMessage.String
		}
		if actionTaken.Valid {
			log.ActionTaken = &actionTaken.String
		}
		if blockReason.Valid {
			br := model.BlockReason(blockReason.String)
			log.BlockReason = &br
		}
		if botCategory.Valid {
			log.BotCategory = &botCategory.String
		}
		if exploitRule.Valid && exploitRule.String != "" {
			log.ExploitRule = &exploitRule.String
		}

		logs = append(logs, log)
	}

	// Determine hasMore: if we fetched more than perPage, there are more rows
	hasMore := len(logs) > perPage
	if hasMore {
		logs = logs[:perPage] // trim the extra row
	}

	// Synthetic total avoids expensive COUNT(*).
	// Add +1 when hasMore so the handler can detect it via total > page*perPage.
	// The frontend relies on has_more for navigation, not on total.
	total := offset + len(logs)
	if hasMore {
		total++
	}

	// Mint the next-page cursor only when there's something to fetch next AND
	// the ordering is the DESC keyset the cursor encodes. Custom sorts and
	// ascending order skip it, so the client falls back to OFFSET — handing out
	// a cursor the request path will not honour is worse than handing out none,
	// because the client loops on page 1 with no error.
	var nextCursor string
	if hasMore && !customSort && len(logs) > 0 {
		last := logs[len(logs)-1]
		if !last.CreatedAt.IsZero() && last.ID != "" {
			tok, err := encodeLogCursor(logCursor{CreatedAt: last.CreatedAt, ID: last.ID})
			if err == nil {
				nextCursor = tok
			} else {
				// json.Marshal of {time.Time, string} should never fail in
				// practice — log so a future struct change can't silently
				// disable cursor pagination.
				log.Printf("[LogRepository] cursor encode failed: %v", err)
			}
		}
	}

	return &ListResult{Logs: logs, Total: total, NextCursor: nextCursor, AsOf: asOf}, nil
}
