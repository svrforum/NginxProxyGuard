package repository

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"strings"
	"sync"
	"time"

	"golang.org/x/sync/errgroup"
	"nginx-proxy-guard/internal/model"
)

type DashboardRepository struct {
	db *sql.DB
}

func NewDashboardRepository(db *sql.DB) *DashboardRepository {
	return &DashboardRepository{db: db}
}

// dashboardSummary24hSQL is the dashboard's 24h request, bandwidth, response
// time and error totals, from the hourly rollup since $1.
//
// The response time is weighted by each hour's timed requests, the requests
// its average covers. AVG(avg_response_time) averaged the hourly averages,
// so an hour with two requests counted as much as an hour with a hundred
// thousand (#251). Weighting by total_requests repeated that the other way
// round: total_requests counts the instant answers too (stored without a
// time), so an hour of blocked scanners multiplied the time of its few
// measured requests by every scanner request.
const dashboardSummary24hSQL = `
		SELECT COALESCE(SUM(total_requests), 0),
		       COALESCE(SUM(bytes_sent + bytes_received), 0),
		       COALESCE(SUM(avg_response_time * timed_requests)
		                / NULLIF(SUM(timed_requests), 0), 0),
		       COALESCE(SUM(status_4xx + status_5xx), 0),
		       COALESCE(SUM(total_requests), 1)
		FROM dashboard_stats_hourly
		WHERE hour_bucket >= $1 AND proxy_host_id IS NULL
	`

// dashboardBlocked24hSQL is the dashboard's blocked requests since $1: how
// many, from how many client IPs, and the WAF, rate limit and bot filter
// counts. It reads the logs, not the hourly rollup, which keeps only three of
// the block reasons (geo_block, uri_block, banned_ip and the rest would be
// missing from the total).
//
// The total and the IPs count each request once, from its access row: a row
// nginx gave a block reason, or a 403 nginx answered itself (no upstream)
// with none. The second kind is mostly the WAF's: ModSecurity answers before
// any server-block code can name a reason, so a WAF block's access row says
// 'none' unless a label set for every request of the host (an access list's)
// or the bot user agent fallback put another on it. Counting the modsec row
// too would count those requests twice.
//
// The WAF count is the modsec rows marked 'waf', the blocks the WAF events
// page lists; reading only access rows kept it at 0 (#369). It includes a
// request another feature blocked first when CRS rules matched it as well,
// as that page does. Each half has an index: idx_logs_part_block_reason_created
// and idx_logs_part_status_created for the access rows,
// idx_logs_part_type_created for the modsec ones.
const dashboardBlocked24hSQL = `
		WITH blocked AS (
			SELECT client_ip, block_reason FROM logs_partitioned
			WHERE created_at >= $1 AND log_type = 'access' AND block_reason != 'none'
			UNION ALL
			SELECT client_ip, block_reason FROM logs_partitioned
			WHERE created_at >= $1 AND log_type = 'access' AND block_reason = 'none'
			  AND status_code = 403 AND (upstream_addr IS NULL OR upstream_addr IN ('', '-'))
		)
		SELECT
			COUNT(*),
			COUNT(DISTINCT client_ip),
			(SELECT COUNT(*) FROM logs_partitioned
			 WHERE created_at >= $1 AND log_type = 'modsec' AND block_reason = 'waf'),
			COUNT(*) FILTER (WHERE block_reason = 'rate_limit'),
			COUNT(*) FILTER (WHERE block_reason = 'bot_filter')
		FROM blocked
	`

// ReadCounts fills in how many hosts and certificates there are. When it
// cannot, summary keeps the numbers it has.
func (r *DashboardRepository) ReadCounts(ctx context.Context, summary *model.DashboardSummary) {
	counts := *summary
	if err := r.db.QueryRowContext(ctx, `
		SELECT
			(SELECT COUNT(*) FROM proxy_hosts),
			(SELECT COUNT(*) FROM proxy_hosts WHERE enabled = TRUE),
			(SELECT COUNT(*) FROM redirect_hosts),
			(SELECT COUNT(*) FROM certificates),
			(SELECT COUNT(*) FROM certificates WHERE expires_at < NOW() + INTERVAL '30 days' AND expires_at > NOW())
	`).Scan(&counts.TotalProxyHosts, &counts.ActiveProxyHosts, &counts.TotalRedirectHosts,
		&counts.TotalCertificates, &counts.ExpiringCertificates); err == nil {
		*summary = counts
	}
}

// GetSummary returns the main dashboard summary
func (r *DashboardRepository) GetSummary(ctx context.Context) (*model.DashboardSummary, error) {
	summary := &model.DashboardSummary{}

	// Get system health
	health, err := r.GetSystemHealth(ctx)
	if err == nil && health != nil {
		summary.SystemHealth = *health
	}

	// Get 24h stats
	now := time.Now()
	last24h := now.Add(-24 * time.Hour)

	// Total requests, bandwidth, response time in last 24h
	row := r.db.QueryRowContext(ctx, dashboardSummary24hSQL, last24h)

	var totalReq, totalBW, totalErrors, totalForRate int64
	var avgRT float64
	row.Scan(&totalReq, &totalBW, &avgRT, &totalErrors, &totalForRate)
	summary.TotalRequests24h = totalReq
	summary.TotalBandwidth24h = totalBW
	summary.AvgResponseTime24h = avgRT
	if totalForRate > 0 {
		summary.ErrorRate24h = float64(totalErrors) / float64(totalForRate) * 100
	}

	// Security stats in last 24h, from the logs (see dashboardBlocked24hSQL).
	row = r.db.QueryRowContext(ctx, dashboardBlocked24hSQL, last24h)
	if err := row.Scan(&summary.BlockedRequests24h, &summary.BlockedUniqueIPs24h,
		&summary.WAFBlocked24h, &summary.RateLimited24h, &summary.BotBlocked24h); err != nil {
		log.Printf("[DashboardRepository] Warning: failed to scan security stats from logs_partitioned: %v", err)
	}

	// Banned IPs count
	r.db.QueryRowContext(ctx, "SELECT COUNT(*) FROM banned_ips WHERE (expires_at > NOW() OR is_permanent = TRUE)").Scan(&summary.BannedIPs)

	// If hourly stats are completely empty, fill total requests from logs
	if summary.TotalRequests24h == 0 {
		row = r.db.QueryRowContext(ctx, `
			SELECT COUNT(*) FROM logs_partitioned
			WHERE created_at >= $1 AND log_type = 'access'
			  AND `+canaryURIExclusion+`
		`, last24h)
		row.Scan(&summary.TotalRequests24h)
	}

	r.ReadCounts(ctx, summary)

	// Get all chart data in single query (last 24 hours, hourly)
	r.getAllChartData(ctx, last24h, now, summary)

	// Get top data in parallel
	var mu sync.Mutex
	g, gctx := errgroup.WithContext(ctx)

	g.Go(func() error {
		result := r.getTopHosts(gctx, last24h)
		mu.Lock()
		summary.TopHosts = result
		mu.Unlock()
		return nil
	})
	g.Go(func() error {
		result := r.getTopCountries(gctx, last24h)
		mu.Lock()
		summary.TopCountries = result
		mu.Unlock()
		return nil
	})
	g.Go(func() error {
		result := r.getTopPaths(gctx, last24h)
		mu.Lock()
		summary.TopPaths = result
		mu.Unlock()
		return nil
	})
	g.Go(func() error {
		public, private := r.getTopIPs(gctx, last24h)
		mu.Lock()
		summary.TopIPs = public
		summary.TopPrivateIPs = private
		mu.Unlock()
		return nil
	})
	g.Go(func() error {
		result := r.getTopUserAgents(gctx, last24h)
		mu.Lock()
		summary.TopUserAgents = result
		mu.Unlock()
		return nil
	})
	g.Wait()

	return summary, nil
}

// getAllChartData fetches all chart data (requests, bandwidth, status codes, security) in a single query
func (r *DashboardRepository) getAllChartData(ctx context.Context, start, end time.Time, summary *model.DashboardSummary) {
	rows, err := r.db.QueryContext(ctx, `
		SELECT hour_bucket,
		       SUM(total_requests),
		       SUM(bytes_sent + bytes_received),
		       SUM(status_2xx), SUM(status_3xx), SUM(status_4xx), SUM(status_5xx),
		       SUM(waf_blocked), SUM(rate_limited), SUM(bot_blocked)
		FROM dashboard_stats_hourly
		WHERE hour_bucket >= $1 AND hour_bucket <= $2 AND proxy_host_id IS NULL
		GROUP BY hour_bucket
		ORDER BY hour_bucket
		LIMIT 200
	`, start, end)
	if err != nil {
		summary.RequestsChart = []model.ChartDataPoint{}
		summary.BandwidthChart = []model.ChartDataPoint{}
		summary.StatusCodeChart = []model.StatusCodePoint{}
		summary.SecurityChart = []model.SecurityChartPoint{}
		return
	}
	defer rows.Close()

	for rows.Next() {
		var ts time.Time
		var totalReq, totalBW float64
		var s2xx, s3xx, s4xx, s5xx int64
		var wafBlocked, rateLimited, botBlocked int64

		rows.Scan(&ts, &totalReq, &totalBW, &s2xx, &s3xx, &s4xx, &s5xx, &wafBlocked, &rateLimited, &botBlocked)

		summary.RequestsChart = append(summary.RequestsChart, model.ChartDataPoint{Timestamp: ts, Value: totalReq})
		summary.BandwidthChart = append(summary.BandwidthChart, model.ChartDataPoint{Timestamp: ts, Value: totalBW})
		summary.StatusCodeChart = append(summary.StatusCodeChart, model.StatusCodePoint{
			Timestamp: ts, Status2xx: s2xx, Status3xx: s3xx, Status4xx: s4xx, Status5xx: s5xx,
		})
		summary.SecurityChart = append(summary.SecurityChart, model.SecurityChartPoint{
			Timestamp: ts, WAFBlocked: wafBlocked, RateLimited: rateLimited, BotBlocked: botBlocked,
		})
	}

	if summary.RequestsChart == nil {
		summary.RequestsChart = []model.ChartDataPoint{}
	}
	if summary.BandwidthChart == nil {
		summary.BandwidthChart = []model.ChartDataPoint{}
	}
	if summary.StatusCodeChart == nil {
		summary.StatusCodeChart = []model.StatusCodePoint{}
	}
	if summary.SecurityChart == nil {
		summary.SecurityChart = []model.SecurityChartPoint{}
	}
}

func (r *DashboardRepository) getTopHosts(ctx context.Context, since time.Time) []model.HostStat {
	// Host rollups merge aliases and omit unregistered domains. Rank the raw
	// requested hostnames so enabling host rollups does not change this chart.
	// Exclude health check hosts (nginx, localhost, IPs, _, 0.0.0.0)
	rows, err := r.db.QueryContext(ctx, `
		SELECT COALESCE(proxy_host_id::TEXT, ''), host, COUNT(*) as total
		FROM logs_partitioned
		WHERE created_at >= $1
		  AND log_type = 'access'
		  AND host IS NOT NULL
		  AND host != ''
		  AND host NOT IN ('nginx', 'localhost', '_', '0.0.0.0')
		  AND host !~ '^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$'
		AND `+canaryURIExclusion+`
			GROUP BY proxy_host_id, host
		ORDER BY total DESC
		LIMIT 10
	`, since)
	if err != nil {
		return []model.HostStat{}
	}
	defer rows.Close()

	var stats []model.HostStat
	for rows.Next() {
		var s model.HostStat
		rows.Scan(&s.HostID, &s.Domain, &s.Requests)
		stats = append(stats, s)
	}
	return stats
}

// getTopIPs ranks client addresses in two lists: public ones, and local ones
// (127.x.x.x, ::1, 10.x.x.x, 172.16-31.x.x, 192.168.x.x), which on most
// installs are the router, Docker networks or health checks and would push
// real visitors off the first list. The dashboard adds the second on request
// (#380). One aggregation feeds both.
func (r *DashboardRepository) getTopIPs(ctx context.Context, since time.Time) (public, private []model.IPStat) {
	public, private = []model.IPStat{}, []model.IPStat{}
	rows, err := r.db.QueryContext(ctx, `
		WITH counts AS (
			SELECT client_ip, COUNT(*) AS total,
			       (client_ip <<= '127.0.0.0/8'::inet OR
			        client_ip <<= '::1/128'::inet OR
			        client_ip <<= '10.0.0.0/8'::inet OR
			        client_ip <<= '172.16.0.0/12'::inet OR
			        client_ip <<= '192.168.0.0/16'::inet) AS is_local
			FROM logs_partitioned
			WHERE created_at >= $1
			  AND log_type = 'access'
			  AND client_ip IS NOT NULL
			  AND `+canaryURIExclusion+`
			GROUP BY client_ip
		)
		(SELECT HOST(client_ip), total, is_local FROM counts WHERE NOT is_local ORDER BY total DESC LIMIT 10)
		UNION ALL
		(SELECT HOST(client_ip), total, is_local FROM counts WHERE is_local ORDER BY total DESC LIMIT 10)
		ORDER BY 2 DESC
	`, since)
	if err != nil {
		return public, private
	}
	defer rows.Close()

	for rows.Next() {
		var s model.IPStat
		var local bool
		if err := rows.Scan(&s.IP, &s.Count, &local); err != nil {
			continue
		}
		if local {
			private = append(private, s)
		} else {
			public = append(public, s)
		}
	}
	return public, private
}

// DigestOverview is the "how does the install look right now" block of the
// daily summary — the same counters the dashboard leads with, so the message
// answers "is everything still up" without opening a browser. (#221)
type DigestOverview struct {
	ProxyHostsTotal   int
	ProxyHostsEnabled int
	RedirectsEnabled  int
	CertificatesTotal int
	BannedIPsActive   int
	RequestsTotal     int64
}

// GetDigestOverview reads the current shape of the install plus the request
// volume over the window. The counts are over small config tables; only the
// request total touches the log hypertable, and it is bounded to the window.
func (r *DashboardRepository) GetDigestOverview(ctx context.Context, since time.Time) (*DigestOverview, error) {
	var o DigestOverview
	if err := r.db.QueryRowContext(ctx, `
		SELECT (SELECT count(*) FROM proxy_hosts),
		       (SELECT count(*) FROM proxy_hosts WHERE enabled),
		       (SELECT count(*) FROM redirect_hosts WHERE enabled),
		       (SELECT count(*) FROM certificates),
		       (SELECT count(*) FROM banned_ips WHERE expires_at IS NULL OR expires_at > now())
	`).Scan(&o.ProxyHostsTotal, &o.ProxyHostsEnabled, &o.RedirectsEnabled,
		&o.CertificatesTotal, &o.BannedIPsActive); err != nil {
		return nil, fmt.Errorf("failed to read digest overview: %w", err)
	}
	// Separate query: this one hits logs_partitioned and must carry the canary
	// exclusion, while the counts above do not touch it at all.
	if err := r.db.QueryRowContext(ctx, `
		SELECT count(*) FROM logs_partitioned
		WHERE created_at >= $1 AND log_type = 'access' AND `+canaryURIExclusion, since).Scan(&o.RequestsTotal); err != nil {
		return nil, fmt.Errorf("failed to count requests: %w", err)
	}
	return &o, nil
}

// DigestResources is what the box itself is consuming, for the daily summary.
//
// The numbers come from the newest system_health row rather than from a live
// gopsutil read. A live read would block ~500ms inside a scheduler tick for the
// CPU percentage alone, and it would print figures that disagree with the
// dashboard the operator opens straight after reading the summary.
type DigestResources struct {
	// RecordedAt is zero when no sample exists — a fresh install, or a stopped
	// stats collector. DatabaseBytes is filled either way.
	RecordedAt    time.Time
	CPUUsage      float64
	MemoryUsage   float64
	DiskUsage     float64
	MemoryTotal   int64
	MemoryUsed    int64
	DiskTotal     int64
	DiskUsed      int64
	UptimeSeconds int64
	DatabaseBytes int64
}

// GetDigestResources reads the resource picture for the digest.
func (r *DashboardRepository) GetDigestResources(ctx context.Context) (*DigestResources, error) {
	var res DigestResources

	// pg_database_size is the honest headline for storage. hypertable_size()
	// counts only the chunks TimescaleDB still tracks, which on this dev
	// install reported 197MB against a real 740MB — orphaned chunk relations,
	// telemetry tables and catalogue bloat are all invisible to it.
	if err := r.db.QueryRowContext(ctx, `SELECT pg_database_size(current_database())`).Scan(&res.DatabaseBytes); err != nil {
		return nil, fmt.Errorf("failed to read database size: %w", err)
	}

	// A missing row is not an error: a fresh install has none until the stats
	// collector's first tick.
	err := r.db.QueryRowContext(ctx, `
		SELECT recorded_at, cpu_usage, memory_usage, disk_usage,
		       COALESCE(memory_total, 0), COALESCE(memory_used, 0),
		       COALESCE(disk_total, 0), COALESCE(disk_used, 0),
		       COALESCE(uptime_seconds, 0)
		FROM system_health
		ORDER BY recorded_at DESC
		LIMIT 1
	`).Scan(&res.RecordedAt, &res.CPUUsage, &res.MemoryUsage, &res.DiskUsage,
		&res.MemoryTotal, &res.MemoryUsed, &res.DiskTotal, &res.DiskUsed, &res.UptimeSeconds)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return nil, fmt.Errorf("failed to read system health: %w", err)
	}
	return &res, nil
}

// GetTopBlockedIPs returns the addresses that were REFUSED, with counts, for
// the daily digest. (#221)
//
// It reports attackers, not visitors: the digest leaves the operator's network
// and a list of who visited would be exporting other people's browsing to
// Discord. Restricting to rows that carry a block reason is also what keeps the
// query cheap — blocked requests are a small fraction of the table, so this
// never becomes a full scan of a 154M-row hypertable.
func (r *DashboardRepository) GetTopBlockedIPs(ctx context.Context, since time.Time, limit int) ([]model.IPStat, error) {
	rows, err := r.db.QueryContext(ctx, `
		SELECT HOST(client_ip), COUNT(*) AS total
		FROM logs_partitioned
		WHERE created_at >= $1
		  AND client_ip IS NOT NULL
		  AND block_reason IS NOT NULL
		  AND block_reason <> 'none'
		  AND `+canaryURIExclusion+`
		GROUP BY client_ip
		ORDER BY total DESC
		LIMIT $2
	`, since, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	out := []model.IPStat{}
	for rows.Next() {
		var s model.IPStat
		if err := rows.Scan(&s.IP, &s.Count); err != nil {
			return nil, err
		}
		out = append(out, s)
	}
	return out, rows.Err()
}

// GetBlockBreakdown counts blocked requests by reason over a window, which is
// the body of the digest.
func (r *DashboardRepository) GetBlockBreakdown(ctx context.Context, since time.Time) (map[string]int64, int64, error) {
	rows, err := r.db.QueryContext(ctx, `
		SELECT block_reason::text, COUNT(*)
		FROM logs_partitioned
		WHERE created_at >= $1
		  AND block_reason IS NOT NULL
		  AND block_reason <> 'none'
		  AND `+canaryURIExclusion+`
		GROUP BY block_reason
		ORDER BY 2 DESC
	`, since)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()

	out := map[string]int64{}
	var total int64
	for rows.Next() {
		var reason string
		var n int64
		if err := rows.Scan(&reason, &n); err != nil {
			return nil, 0, err
		}
		out[reason] = n
		total += n
	}
	return out, total, rows.Err()
}

func (r *DashboardRepository) getTopCountries(ctx context.Context, since time.Time) []model.CountryStat {
	// Aggregate from JSONB top_countries column
	rows, err := r.db.QueryContext(ctx, `
		SELECT key, SUM(value::INT) as total
		FROM dashboard_stats_hourly, jsonb_each_text(top_countries)
		WHERE hour_bucket >= $1
		GROUP BY key
		ORDER BY total DESC
		LIMIT 10
	`, since)
	if err != nil {
		return []model.CountryStat{}
	}
	defer rows.Close()

	var stats []model.CountryStat
	for rows.Next() {
		var s model.CountryStat
		rows.Scan(&s.Country, &s.Count)
		stats = append(stats, s)
	}
	return stats
}

// GetGeoIPStats returns detailed GeoIP statistics from logs_partitioned table
func (r *DashboardRepository) GetGeoIPStats(ctx context.Context, since time.Time) ([]model.GeoIPStat, int64, error) {
	// Single query with window function to get both total and per-country counts
	// No LIMIT: the dashboard map colours every country and sums them into region
	// totals, and GeoIP reports at most ~250 country codes.
	rows, err := r.db.QueryContext(ctx, `
		SELECT
			geo_country_code,
			COALESCE(MAX(geo_country), geo_country_code) as country_name,
			COUNT(*) as request_count,
			SUM(COUNT(*)) OVER () as total_count
		FROM logs_partitioned
		WHERE log_type = 'access'
		AND created_at >= $1
		AND geo_country_code IS NOT NULL
		AND geo_country_code != ''
		AND `+canaryURIExclusion+`
			GROUP BY geo_country_code
		ORDER BY request_count DESC
	`, since)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()

	var stats []model.GeoIPStat
	var totalCount int64
	for rows.Next() {
		var s model.GeoIPStat
		err := rows.Scan(&s.CountryCode, &s.Country, &s.Count, &totalCount)
		if err != nil {
			continue
		}
		if totalCount > 0 {
			s.Percentage = float64(s.Count) / float64(totalCount) * 100
		}
		if coords, ok := countryCoordinates[s.CountryCode]; ok {
			s.Lat = coords[0]
			s.Lng = coords[1]
		}
		stats = append(stats, s)
	}

	return stats, totalCount, nil
}

// Country coordinates (ISO 3166-1 alpha-2 to lat/lng)
var countryCoordinates = map[string][2]float64{
	"US": {37.0902, -95.7129},
	"CN": {35.8617, 104.1954},
	"JP": {36.2048, 138.2529},
	"KR": {35.9078, 127.7669},
	"DE": {51.1657, 10.4515},
	"GB": {55.3781, -3.4360},
	"FR": {46.2276, 2.2137},
	"BR": {-14.2350, -51.9253},
	"IN": {20.5937, 78.9629},
	"RU": {61.5240, 105.3188},
	"AU": {-25.2744, 133.7751},
	"CA": {56.1304, -106.3468},
	"IT": {41.8719, 12.5674},
	"ES": {40.4637, -3.7492},
	"NL": {52.1326, 5.2913},
	"SG": {1.3521, 103.8198},
	"HK": {22.3193, 114.1694},
	"TW": {23.6978, 120.9605},
	"VN": {14.0583, 108.2772},
	"TH": {15.8700, 100.9925},
	"ID": {-0.7893, 113.9213},
	"MY": {4.2105, 101.9758},
	"PH": {12.8797, 121.7740},
	"PK": {30.3753, 69.3451},
	"BD": {23.6850, 90.3563},
	"MX": {23.6345, -102.5528},
	"AR": {-38.4161, -63.6167},
	"CL": {-35.6751, -71.5430},
	"CO": {4.5709, -74.2973},
	"PE": {-9.1900, -75.0152},
	"VE": {6.4238, -66.5897},
	"ZA": {-30.5595, 22.9375},
	"EG": {26.8206, 30.8025},
	"NG": {9.0820, 8.6753},
	"KE": {-0.0236, 37.9062},
	"SA": {23.8859, 45.0792},
	"AE": {23.4241, 53.8478},
	"IL": {31.0461, 34.8516},
	"TR": {38.9637, 35.2433},
	"PL": {51.9194, 19.1451},
	"UA": {48.3794, 31.1656},
	"CZ": {49.8175, 15.4730},
	"SE": {60.1282, 18.6435},
	"NO": {60.4720, 8.4689},
	"FI": {61.9241, 25.7482},
	"DK": {56.2639, 9.5018},
	"AT": {47.5162, 14.5501},
	"CH": {46.8182, 8.2275},
	"BE": {50.5039, 4.4699},
	"PT": {39.3999, -8.2245},
	"GR": {39.0742, 21.8243},
	"RO": {45.9432, 24.9668},
	"HU": {47.1625, 19.5033},
	"NZ": {-40.9006, 174.8860},
	"IE": {53.1424, -7.6921},
}

func (r *DashboardRepository) getTopPaths(ctx context.Context, since time.Time) []model.PathStat {
	// This would need to aggregate from JSONB, simplified for now
	return []model.PathStat{}
}

func (r *DashboardRepository) getTopUserAgents(ctx context.Context, since time.Time) []model.UserAgentStat {
	rows, err := r.db.QueryContext(ctx, `
		SELECT
			COALESCE(http_user_agent, 'Unknown') as ua,
			COUNT(*) as total
		FROM logs_partitioned
		WHERE created_at >= $1
		  AND log_type = 'access'
		  AND http_user_agent IS NOT NULL
		  AND http_user_agent != ''
		  AND http_user_agent != '-'
		AND `+canaryURIExclusion+`
			GROUP BY http_user_agent
		ORDER BY total DESC
		LIMIT 10
	`, since)
	if err != nil {
		return []model.UserAgentStat{}
	}
	defer rows.Close()

	var stats []model.UserAgentStat
	for rows.Next() {
		var s model.UserAgentStat
		rows.Scan(&s.UserAgent, &s.Count)
		// Categorize user agent
		s.Category = categorizeUserAgent(s.UserAgent)
		stats = append(stats, s)
	}
	return stats
}

// categorizeUserAgent categorizes a user agent string
func categorizeUserAgent(ua string) string {
	uaLower := strings.ToLower(ua)

	// Search engine bots
	if strings.Contains(uaLower, "googlebot") || strings.Contains(uaLower, "bingbot") ||
		strings.Contains(uaLower, "yandexbot") || strings.Contains(uaLower, "baiduspider") ||
		strings.Contains(uaLower, "duckduckbot") {
		return "search_engine"
	}

	// AI bots
	if strings.Contains(uaLower, "gptbot") || strings.Contains(uaLower, "claudebot") ||
		strings.Contains(uaLower, "anthropic") || strings.Contains(uaLower, "chatgpt") ||
		strings.Contains(uaLower, "ccbot") || strings.Contains(uaLower, "bytespider") {
		return "ai_bot"
	}

	// Bad bots / crawlers
	if strings.Contains(uaLower, "ahrefsbot") || strings.Contains(uaLower, "mj12bot") ||
		strings.Contains(uaLower, "semrushbot") || strings.Contains(uaLower, "dotbot") ||
		strings.Contains(uaLower, "petalbot") || strings.Contains(uaLower, "scrapy") {
		return "bad_bot"
	}

	// Monitoring / health check
	if strings.Contains(uaLower, "uptime") || strings.Contains(uaLower, "pingdom") ||
		strings.Contains(uaLower, "healthcheck") || strings.Contains(uaLower, "monitoring") ||
		strings.Contains(uaLower, "kube-probe") || strings.Contains(uaLower, "prometheus") {
		return "monitoring"
	}

	// CLI tools
	if strings.Contains(uaLower, "curl") || strings.Contains(uaLower, "wget") ||
		strings.Contains(uaLower, "python-requests") || strings.Contains(uaLower, "httpie") ||
		strings.Contains(uaLower, "axios") || strings.Contains(uaLower, "node-fetch") {
		return "cli_tool"
	}

	// Browsers
	if strings.Contains(uaLower, "chrome") || strings.Contains(uaLower, "firefox") ||
		strings.Contains(uaLower, "safari") || strings.Contains(uaLower, "edge") ||
		strings.Contains(uaLower, "opera") || strings.Contains(uaLower, "mozilla") {
		return "browser"
	}

	// Mobile apps
	if strings.Contains(uaLower, "android") || strings.Contains(uaLower, "iphone") ||
		strings.Contains(uaLower, "ipad") || strings.Contains(uaLower, "mobile") {
		return "mobile"
	}

	return "other"
}

// GetSystemHealth returns current system health
func (r *DashboardRepository) GetSystemHealth(ctx context.Context) (*model.SystemHealth, error) {
	// Try to get latest recorded health
	query := `
		SELECT id, recorded_at, nginx_status, nginx_workers, nginx_connections_active,
		       nginx_connections_reading, nginx_connections_writing, nginx_connections_waiting,
		       db_status, db_connections, cpu_usage, memory_usage, disk_usage,
		       certs_total, certs_expiring_soon, certs_expired,
		       upstreams_total, upstreams_healthy, upstreams_unhealthy
		FROM system_health
		ORDER BY recorded_at DESC
		LIMIT 1
	`

	var h model.SystemHealth
	err := r.db.QueryRowContext(ctx, query).Scan(
		&h.ID, &h.RecordedAt, &h.NginxStatus, &h.NginxWorkers, &h.NginxConnectionsActive,
		&h.NginxConnectionsReading, &h.NginxConnectionsWriting, &h.NginxConnectionsWaiting,
		&h.DBStatus, &h.DBConnections, &h.CPUUsage, &h.MemoryUsage, &h.DiskUsage,
		&h.CertsTotal, &h.CertsExpiringSoon, &h.CertsExpired,
		&h.UpstreamsTotal, &h.UpstreamsHealthy, &h.UpstreamsUnhealthy,
	)
	if err == sql.ErrNoRows {
		// Return a default health check with live data
		h = model.SystemHealth{
			RecordedAt:  time.Now(),
			NginxStatus: "unknown",
			DBStatus:    "ok",
		}
	} else if err != nil {
		return nil, err
	}

	// Fetch live certificate counts in single query
	r.db.QueryRowContext(ctx, `
		SELECT
			COUNT(*) FILTER (WHERE status = 'issued'),
			COUNT(*) FILTER (WHERE expires_at < NOW() + INTERVAL '30 days' AND expires_at > NOW() AND status = 'issued'),
			COUNT(*) FILTER (WHERE expires_at < NOW() OR status = 'expired')
		FROM certificates
	`).Scan(&h.CertsTotal, &h.CertsExpiringSoon, &h.CertsExpired)

	// Fetch live upstream counts in single query
	r.db.QueryRowContext(ctx, `
		SELECT
			COUNT(*),
			COUNT(*) FILTER (WHERE is_healthy = TRUE),
			COUNT(*) FILTER (WHERE is_healthy = FALSE)
		FROM upstreams
	`).Scan(&h.UpstreamsTotal, &h.UpstreamsHealthy, &h.UpstreamsUnhealthy)

	return &h, nil
}

// RecordSystemHealth saves a system health snapshot
func (r *DashboardRepository) RecordSystemHealth(ctx context.Context, health *model.SystemHealth) error {
	query := `
		INSERT INTO system_health (nginx_status, nginx_workers, nginx_connections_active,
		       nginx_connections_reading, nginx_connections_writing, nginx_connections_waiting,
		       db_status, db_connections, cpu_usage, memory_usage, disk_usage,
		       certs_total, certs_expiring_soon, certs_expired,
		       upstreams_total, upstreams_healthy, upstreams_unhealthy)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, $17)
	`

	_, err := r.db.ExecContext(ctx, query,
		health.NginxStatus, health.NginxWorkers, health.NginxConnectionsActive,
		health.NginxConnectionsReading, health.NginxConnectionsWriting, health.NginxConnectionsWaiting,
		health.DBStatus, health.DBConnections, health.CPUUsage, health.MemoryUsage, health.DiskUsage,
		health.CertsTotal, health.CertsExpiringSoon, health.CertsExpired,
		health.UpstreamsTotal, health.UpstreamsHealthy, health.UpstreamsUnhealthy,
	)
	return err
}

// RecordHourlyStats records hourly statistics
func (r *DashboardRepository) RecordHourlyStats(ctx context.Context, stats *model.DashboardStatsHourly) error {
	topCountriesJSON, _ := json.Marshal(stats.TopCountries)
	topPathsJSON, _ := json.Marshal(stats.TopPaths)
	topIPsJSON, _ := json.Marshal(stats.TopIPs)

	query := `
		INSERT INTO dashboard_stats_hourly (proxy_host_id, hour_bucket, total_requests,
		       status_2xx, status_3xx, status_4xx, status_5xx,
		       avg_response_time, max_response_time, min_response_time, p95_response_time, p99_response_time,
		       bytes_sent, bytes_received, waf_blocked, waf_detected, rate_limited, bot_blocked,
		       top_countries, top_paths, top_ips)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, $17, $18, $19, $20, $21)
		ON CONFLICT (proxy_host_id, hour_bucket) DO UPDATE SET
			total_requests = dashboard_stats_hourly.total_requests + EXCLUDED.total_requests,
			status_2xx = dashboard_stats_hourly.status_2xx + EXCLUDED.status_2xx,
			status_3xx = dashboard_stats_hourly.status_3xx + EXCLUDED.status_3xx,
			status_4xx = dashboard_stats_hourly.status_4xx + EXCLUDED.status_4xx,
			status_5xx = dashboard_stats_hourly.status_5xx + EXCLUDED.status_5xx,
			bytes_sent = dashboard_stats_hourly.bytes_sent + EXCLUDED.bytes_sent,
			bytes_received = dashboard_stats_hourly.bytes_received + EXCLUDED.bytes_received,
			waf_blocked = dashboard_stats_hourly.waf_blocked + EXCLUDED.waf_blocked,
			waf_detected = dashboard_stats_hourly.waf_detected + EXCLUDED.waf_detected,
			rate_limited = dashboard_stats_hourly.rate_limited + EXCLUDED.rate_limited,
			bot_blocked = dashboard_stats_hourly.bot_blocked + EXCLUDED.bot_blocked
	`

	_, err := r.db.ExecContext(ctx, query,
		stats.ProxyHostID, stats.HourBucket, stats.TotalRequests,
		stats.Status2xx, stats.Status3xx, stats.Status4xx, stats.Status5xx,
		stats.AvgResponseTime, stats.MaxResponseTime, stats.MinResponseTime, stats.P95ResponseTime, stats.P99ResponseTime,
		stats.BytesSent, stats.BytesReceived, stats.WAFBlocked, stats.WAFDetected, stats.RateLimited, stats.BotBlocked,
		topCountriesJSON, topPathsJSON, topIPsJSON,
	)
	return err
}

// GetHourlyStats returns hourly stats for a time range
func (r *DashboardRepository) GetHourlyStats(ctx context.Context, params *model.DashboardQueryParams) ([]model.DashboardStatsHourly, error) {
	query := `
		SELECT id, proxy_host_id, hour_bucket, total_requests,
		       status_2xx, status_3xx, status_4xx, status_5xx,
		       avg_response_time, max_response_time, min_response_time, p95_response_time, p99_response_time,
		       bytes_sent, bytes_received, waf_blocked, waf_detected, rate_limited, bot_blocked,
		       top_countries, top_paths, top_ips, created_at
		FROM dashboard_stats_hourly
		WHERE hour_bucket >= $1 AND hour_bucket <= $2
	`
	args := []interface{}{params.StartTime, params.EndTime}

	if params.ProxyHostID != "" {
		query += " AND proxy_host_id = $3"
		args = append(args, params.ProxyHostID)
	} else {
		query += " AND proxy_host_id IS NULL"
	}

	query += " ORDER BY hour_bucket DESC LIMIT 1000"

	rows, err := r.db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var stats []model.DashboardStatsHourly
	for rows.Next() {
		var s model.DashboardStatsHourly
		var proxyHostID sql.NullString
		var topCountries, topPaths, topIPs []byte

		err := rows.Scan(
			&s.ID, &proxyHostID, &s.HourBucket, &s.TotalRequests,
			&s.Status2xx, &s.Status3xx, &s.Status4xx, &s.Status5xx,
			&s.AvgResponseTime, &s.MaxResponseTime, &s.MinResponseTime, &s.P95ResponseTime, &s.P99ResponseTime,
			&s.BytesSent, &s.BytesReceived, &s.WAFBlocked, &s.WAFDetected, &s.RateLimited, &s.BotBlocked,
			&topCountries, &topPaths, &topIPs, &s.CreatedAt,
		)
		if err != nil {
			return nil, err
		}

		if proxyHostID.Valid {
			s.ProxyHostID = &proxyHostID.String
		}

		json.Unmarshal(topCountries, &s.TopCountries)
		json.Unmarshal(topPaths, &s.TopPaths)
		json.Unmarshal(topIPs, &s.TopIPs)

		stats = append(stats, s)
	}
	return stats, nil
}

// CleanupOldStats removes stats older than retention period
func (r *DashboardRepository) CleanupOldStats(ctx context.Context, hourlyRetentionDays, dailyRetentionDays int) error {
	// Cleanup hourly stats
	_, err := r.db.ExecContext(ctx, `
		DELETE FROM dashboard_stats_hourly
		WHERE hour_bucket < NOW() - INTERVAL '1 day' * $1
	`, hourlyRetentionDays)
	if err != nil {
		return err
	}

	// Cleanup daily stats
	_, err = r.db.ExecContext(ctx, `
		DELETE FROM dashboard_stats_daily
		WHERE day_bucket < NOW() - INTERVAL '1 day' * $1
	`, dailyRetentionDays)
	if err != nil {
		return err
	}

	// Cleanup old health records (keep last 24 hours)
	_, err = r.db.ExecContext(ctx, `
		DELETE FROM system_health
		WHERE recorded_at < NOW() - INTERVAL '24 hours'
	`)
	return err
}

// GetSystemHealthHistory returns historical system health data for charts
func (r *DashboardRepository) GetSystemHealthHistory(ctx context.Context, since time.Time, limit int) ([]model.SystemHealth, error) {
	if limit <= 0 || limit > 1000 {
		limit = 100
	}

	// Use window function to evenly sample data points across the time range
	// This ensures we get data from the entire requested period, not just the oldest records
	query := `
		WITH numbered AS (
			SELECT *,
			       ROW_NUMBER() OVER (ORDER BY recorded_at ASC) as rn,
			       COUNT(*) OVER () as total_count
			FROM system_health
			WHERE recorded_at >= $1
		)
		SELECT id, recorded_at, nginx_status, nginx_workers, nginx_connections_active,
		       nginx_connections_reading, nginx_connections_writing, nginx_connections_waiting,
		       db_status, db_connections, cpu_usage, memory_usage, disk_usage,
		       COALESCE(memory_total, 0), COALESCE(memory_used, 0),
		       COALESCE(disk_total, 0), COALESCE(disk_used, 0), COALESCE(disk_path, '/'),
		       COALESCE(network_in, 0), COALESCE(network_out, 0), COALESCE(uptime_seconds, 0),
		       COALESCE(hostname, ''), COALESCE(os, ''), COALESCE(platform, ''), COALESCE(kernel_version, ''),
		       certs_total, certs_expiring_soon, certs_expired,
		       upstreams_total, upstreams_healthy, upstreams_unhealthy
		FROM numbered
		WHERE total_count <= $2
		   OR rn = 1
		   OR rn = total_count
		   OR (rn - 1) % GREATEST(1, CEIL((total_count - 1)::float / ($2 - 1)))::int = 0
		ORDER BY recorded_at ASC
		LIMIT $2
	`

	rows, err := r.db.QueryContext(ctx, query, since, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var history []model.SystemHealth
	for rows.Next() {
		var h model.SystemHealth
		err := rows.Scan(
			&h.ID, &h.RecordedAt, &h.NginxStatus, &h.NginxWorkers, &h.NginxConnectionsActive,
			&h.NginxConnectionsReading, &h.NginxConnectionsWriting, &h.NginxConnectionsWaiting,
			&h.DBStatus, &h.DBConnections, &h.CPUUsage, &h.MemoryUsage, &h.DiskUsage,
			&h.MemoryTotal, &h.MemoryUsed, &h.DiskTotal, &h.DiskUsed, &h.DiskPath,
			&h.NetworkIn, &h.NetworkOut, &h.UptimeSeconds,
			&h.Hostname, &h.OS, &h.Platform, &h.KernelVersion,
			&h.CertsTotal, &h.CertsExpiringSoon, &h.CertsExpired,
			&h.UpstreamsTotal, &h.UpstreamsHealthy, &h.UpstreamsUnhealthy,
		)
		if err != nil {
			return nil, err
		}
		history = append(history, h)
	}
	return history, nil
}

// AggregateToDaily aggregates hourly stats to daily
func (r *DashboardRepository) AggregateToDaily(ctx context.Context, date time.Time) error {
	query := `
		INSERT INTO dashboard_stats_daily (proxy_host_id, day_bucket, total_requests,
		       status_2xx, status_3xx, status_4xx, status_5xx,
		       avg_response_time, max_response_time, bytes_sent, bytes_received,
		       waf_blocked, rate_limited, bot_blocked)
		SELECT proxy_host_id, DATE($1), SUM(total_requests),
		       SUM(status_2xx), SUM(status_3xx), SUM(status_4xx), SUM(status_5xx),
		       -- Weighted by timed requests, for the same reason as the 24h
		       -- summary (dashboardSummary24hSQL, #251); here it also PERSISTS,
		       -- so a wrongly weighted value would keep misreporting that day.
		       COALESCE(SUM(avg_response_time * timed_requests)
		                / NULLIF(SUM(timed_requests), 0), 0),
		       MAX(max_response_time), SUM(bytes_sent), SUM(bytes_received),
		       SUM(waf_blocked), SUM(rate_limited), SUM(bot_blocked)
		FROM dashboard_stats_hourly
		WHERE DATE(hour_bucket) = DATE($1)
		GROUP BY proxy_host_id
		ON CONFLICT (proxy_host_id, day_bucket) DO UPDATE SET
			total_requests = EXCLUDED.total_requests,
			status_2xx = EXCLUDED.status_2xx,
			status_3xx = EXCLUDED.status_3xx,
			status_4xx = EXCLUDED.status_4xx,
			status_5xx = EXCLUDED.status_5xx,
			avg_response_time = EXCLUDED.avg_response_time,
			max_response_time = EXCLUDED.max_response_time,
			bytes_sent = EXCLUDED.bytes_sent,
			bytes_received = EXCLUDED.bytes_received,
			waf_blocked = EXCLUDED.waf_blocked,
			rate_limited = EXCLUDED.rate_limited,
			bot_blocked = EXCLUDED.bot_blocked
	`

	_, err := r.db.ExecContext(ctx, query, date)
	return err
}
