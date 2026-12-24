package service

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"

	"nginx-proxy-guard/internal/model"
	"nginx-proxy-guard/internal/redact"
)

// Access log format (with host and timing):
// 172.19.0.1 - - [02/Dec/2025:00:47:05 +0000] "app.local" "GET / HTTP/2.0" 200 595 "-" "Mozilla/5.0..." "-" rt=0.001 ... block="bot_filter" bot="ai_bot"
//
// The request is captured as ONE quoted field and split afterwards. Requiring
// three whitespace-separated tokens inside the quotes looked equivalent and was
// not: `"` is a non-space character, so on a request line nginx could not parse
// — a scanner's raw TLS bytes, an SMB or RDP probe, a bare "GARBAGE /path" —
// the three-token pattern happily spanned the quote boundary and captured the
// HOST as the method. That produced request_method = `_"` (161 rows a week on
// one install) and, worse, mis-attributed the host, which is what fail2ban
// counts against a proxy host.
//
// $remote_user is the one field nginx writes without quotes, and it is what
// the client sent: the user name of any Authorization: Basic header, auth_basic
// or not, spaces included. Read as one token, a name like "a b" made every
// line of that client unparseable, so none was stored and fail2ban counted
// none. It is matched up to the time field instead: nginx escapes a double
// quote in the name, so the quoted fields after the time cannot start inside
// it. A name holding " [" can still take the time field's place, and such a
// line gets the time it is read, as any line whose time cannot be read does.
var accessLogRegex = regexp.MustCompile(
	`^(\S+)\s+-\s+(.*?)\s+\[([^\]]+)\]\s+"([^"]*)"\s+"([^"]*)"\s+(\d+)\s+(\d+)\s+"([^"]*)"\s+"([^"]*)"\s+"([^"]*)"`,
)

// splitRequestLine breaks nginx's $request into method / URI / protocol without
// assuming it is well formed. nginx logs whatever arrived, escaped; a malformed
// or non-HTTP request line still deserves an honest row rather than a mis-parse.
func splitRequestLine(raw string) (method, uri, protocol string) {
	fields := strings.Fields(raw)
	switch len(fields) {
	case 0:
		return "", "", ""
	case 1:
		return fields[0], "", ""
	case 2:
		return fields[0], fields[1], ""
	default:
		// A URI cannot contain an unescaped space, so anything between the
		// first and last field belongs to it.
		return fields[0], strings.Join(fields[1:len(fields)-1], " "), fields[len(fields)-1]
	}
}

// Regex patterns for parsing additional log fields
var (
	blockReasonRegex          = regexp.MustCompile(`block="([^"]*)"`)
	botCategoryRegex          = regexp.MustCompile(`bot="([^"]*)"`)
	exploitRuleRegex          = regexp.MustCompile(`exploit_rule="([^"]*)"`)
	requestTimeRegex          = regexp.MustCompile(`rt=([0-9.]+)`)
	geoCountryRegex           = regexp.MustCompile(`geo="([^"]*)"`)
	upstreamResponseTimeRegex = regexp.MustCompile(`urt="([^"]*)"`)
	// $upstream_addr / $upstream_status from nginx. On retries these become comma-separated
	// lists, e.g. ua="10.0.0.1:8080, 10.0.0.2:8080" / us="502, 200". We preserve the raw
	// value so the UI can show the full retry path; the DB column is text (not inet/int).
	upstreamAddrRegex     = regexp.MustCompile(`ua="([^"]*)"`)
	upstreamStatusRegex   = regexp.MustCompile(`us="([^"]*)"`)
	errorLogClientIPRegex = regexp.MustCompile(`client:\s+([0-9a-fA-F:.]+)`)

	// $server_port, last on the line (#389). Lines written before it was added have none.
	serverPortRegex = regexp.MustCompile(`(?:^|\s)sp=(\d{1,5})(?:\s|$)`)
)

// Old access log format (without host) - fallback
var accessLogRegexOld = regexp.MustCompile(
	`^(\S+)\s+-\s+(.*?)\s+\[([^\]]+)\]\s+"(\S+)\s+(\S+)\s+(\S+)"\s+(\d+)\s+(\d+)\s+"([^"]*)"\s+"([^"]*)"\s+"([^"]*)"`,
)

// parseAccessLog and parseErrorLog leave RawLog empty. Nothing reads the
// verbatim line back for these rows - no API returns raw_log for them (the
// log list does not select the column, so the UI's raw-log panels were
// already empty) - yet it was about half of every stored row; the line itself
// stays in access_raw.log and docker logs. Only modsec rows keep a raw_log:
// the trimmed audit record the WAF event panel reads.
func (c *LogCollector) parseAccessLog(line string) (*model.CreateLogRequest, error) {
	// Try new format with host first
	matches := accessLogRegex.FindStringSubmatch(line)
	if matches != nil && len(matches) >= 11 {
		// New format: client - user [time] "host" "request" status bytes "referer" "ua" "xff"
		//
		// The fields after these (rt=, ua=, block=, ...) are read from what
		// follows the X-Forwarded-For field, which nginx writes itself. The
		// client chooses the Referer, User-Agent and X-Forwarded-For values,
		// and one ending in `block=` or `ua=` read as the first match of the
		// whole line would set the block reason or the upstream address: it
		// could erase the reason of a request NPG blocked, or make it look
		// answered by the backend, and a host's log rules (#347) would then
		// leave it out of the database.
		tail := line[len(matches[0]):]
		timestamp, err := time.Parse("02/Jan/2006:15:04:05 -0700", matches[3])
		if err != nil {
			timestamp = time.Now()
		}

		statusCode, _ := strconv.Atoi(matches[6])
		bodyBytes, _ := strconv.ParseInt(matches[7], 10, 64)

		host := matches[4]
		reqMethod, reqURI, reqProtocol := splitRequestLine(matches[5])
		referer := matches[8]
		if referer == "-" {
			referer = ""
		}

		xForwardedFor := matches[10]
		if xForwardedFor == "-" {
			xForwardedFor = ""
		}

		// Extract block_reason, bot_category, and exploit_rule from log line (set by nginx)
		var blockReason model.BlockReason
		var botCategory string
		var exploitRule string

		// Treat block="-" / block="" as "nginx did not tag this request" and leave
		// blockReason at its zero value (""). The collector's status-based fallback
		// (log_collector.go: 429→rate_limit, 403+UA→bot_filter) checks for "" and
		// would otherwise stay dead code: ParseBlockReason("-") returns
		// BlockReasonNone ("none"), which makes that fallback condition false.
		// Issue #130 surfaced this for global rate-limit blocks; the same gap also
		// silently disabled the bot-filter user-agent fallback.
		if brMatches := blockReasonRegex.FindStringSubmatch(tail); brMatches != nil && brMatches[1] != "-" && brMatches[1] != "" {
			reason := model.ParseBlockReason(brMatches[1])
			// Only set access_denied if the request was actually denied (403)
			// This prevents false positives when Access List is configured but request is allowed
			if reason == model.BlockReasonAccessDenied && statusCode != 403 {
				blockReason = model.BlockReasonNone
			} else {
				blockReason = reason
			}
		}
		if bcMatches := botCategoryRegex.FindStringSubmatch(tail); bcMatches != nil && bcMatches[1] != "-" {
			botCategory = bcMatches[1]
		}
		if erMatches := exploitRuleRegex.FindStringSubmatch(tail); erMatches != nil && erMatches[1] != "-" {
			exploitRule = erMatches[1]
		}

		// Extract geo country code from log line
		var geoCountryCode string
		if geoMatches := geoCountryRegex.FindStringSubmatch(tail); geoMatches != nil && geoMatches[1] != "-" && geoMatches[1] != "" {
			geoCountryCode = geoMatches[1]
		}

		// Extract request_time from log line (rt=0.001)
		var requestTime float64
		if rtMatches := requestTimeRegex.FindStringSubmatch(tail); rtMatches != nil {
			rawValue := rtMatches[1]
			if parsed, err := strconv.ParseFloat(rawValue, 64); err == nil {
				requestTime = validateRequestTime(parsed, rawValue)
			}
		}

		// Extract upstream_response_time from log line (urt="0.001", urt="-", urt="0.001, 0.002")
		var upstreamResponseTime float64
		if urtMatches := upstreamResponseTimeRegex.FindStringSubmatch(tail); urtMatches != nil {
			urtValue := urtMatches[1]
			if urtValue != "-" && urtValue != "" {
				parts := strings.Split(urtValue, ",")
				rawValue := strings.TrimSpace(parts[len(parts)-1])
				if rawValue != "-" {
					if parsed, err := strconv.ParseFloat(rawValue, 64); err == nil {
						upstreamResponseTime = validateRequestTime(parsed, rawValue)
					}
				}
			}
		}

		// Preserve raw $upstream_addr / $upstream_status strings (may be "-" when no upstream
		// was reached, or a comma-separated list on retries). Normalize "-" to empty so the
		// DB stores NULL and the UI can render "direct" cleanly.
		upstreamAddr := extractUpstreamField(tail, upstreamAddrRegex)
		upstreamStatus := extractUpstreamField(tail, upstreamStatusRegex)

		var serverPort int
		if spMatches := serverPortRegex.FindStringSubmatch(tail); spMatches != nil {
			if p, err := strconv.Atoi(spMatches[1]); err == nil && p <= 65535 {
				serverPort = p
			}
		}

		return &model.CreateLogRequest{
			LogType:              model.LogTypeAccess,
			Timestamp:            timestamp,
			Host:                 host,
			ClientIP:             matches[1],
			RequestMethod:        reqMethod,
			RequestURI:           reqURI,
			RequestProtocol:      reqProtocol,
			StatusCode:           statusCode,
			BodyBytesSent:        bodyBytes,
			HTTPReferer:          referer,
			HTTPUserAgent:        matches[9],
			HTTPXForwardedFor:    xForwardedFor,
			BlockReason:          blockReason,
			BotCategory:          botCategory,
			ExploitRule:          exploitRule,
			GeoCountryCode:       geoCountryCode,
			RequestTime:          requestTime,
			UpstreamResponseTime: upstreamResponseTime,
			UpstreamAddr:         upstreamAddr,
			UpstreamStatus:       upstreamStatus,
			ServerPort:           serverPort,
		}, nil
	}

	// Fallback to old format without host
	matches = accessLogRegexOld.FindStringSubmatch(line)
	if matches == nil {
		return nil, fmt.Errorf("failed to parse access log: %s", line)
	}

	// Old format: client - user [time] "method uri protocol" status bytes "referer" "ua" "xff"
	timestamp, err := time.Parse("02/Jan/2006:15:04:05 -0700", matches[3])
	if err != nil {
		timestamp = time.Now()
	}

	statusCode, _ := strconv.Atoi(matches[7])
	bodyBytes, _ := strconv.ParseInt(matches[8], 10, 64)

	referer := matches[9]
	if referer == "-" {
		referer = ""
	}

	xForwardedFor := matches[11]
	if xForwardedFor == "-" {
		xForwardedFor = ""
	}

	return &model.CreateLogRequest{
		LogType:           model.LogTypeAccess,
		Timestamp:         timestamp,
		Host:              "",
		ClientIP:          matches[1],
		RequestMethod:     matches[4],
		RequestURI:        matches[5],
		RequestProtocol:   matches[6],
		StatusCode:        statusCode,
		BodyBytesSent:     bodyBytes,
		HTTPReferer:       referer,
		HTTPUserAgent:     matches[10],
		HTTPXForwardedFor: xForwardedFor,
	}, nil
}

// Error log format:
// 2025/12/01 14:37:15 [error] 1#1: *123 error message, client: 1.2.3.4, ...
var errorLogRegex = regexp.MustCompile(
	`^(\d{4}/\d{2}/\d{2}\s+\d{2}:\d{2}:\d{2})\s+\[(\w+)\]\s+\d+#\d+:\s+(.+)`,
)

func (c *LogCollector) parseErrorLog(line string) (*model.CreateLogRequest, error) {
	matches := errorLogRegex.FindStringSubmatch(line)
	if matches == nil {
		return nil, fmt.Errorf("failed to parse error log: %s", line)
	}

	// Parse timestamp (nginx error log doesn't include timezone, use local)
	timestamp, err := time.ParseInLocation("2006/01/02 15:04:05", matches[1], time.Local)
	if err != nil {
		timestamp = time.Now()
	}

	severity := model.LogSeverity(matches[2])

	// Try to extract client IP from message (supports IPv4, IPv6, IPv4-mapped IPv6)
	clientIP := ""
	if ipMatches := errorLogClientIPRegex.FindStringSubmatch(matches[3]); ipMatches != nil {
		clientIP = ipMatches[1]
	}

	return &model.CreateLogRequest{
		LogType:      model.LogTypeError,
		Timestamp:    timestamp,
		ClientIP:     clientIP,
		Severity:     severity,
		ErrorMessage: matches[3],
	}, nil
}

// modsecHTTPVersion accepts both the numeric form (ModSecurity 3.0.14 and
// earlier emitted `"http_version": 1.1`) and the string form (3.0.15+ emits
// `"http_version": "1.1"`). Without this, 3.0.15 audit JSON fails to
// unmarshal and every WAF event is silently dropped (#139, regression first
// shipped in v2.13.16 with ModSecurity bump c342ea8).
type modsecHTTPVersion string

func (v *modsecHTTPVersion) UnmarshalJSON(data []byte) error {
	s := string(data)
	if s == "" || s == "null" {
		return nil
	}
	if len(s) >= 2 && s[0] == '"' && s[len(s)-1] == '"' {
		*v = modsecHTTPVersion(s[1 : len(s)-1])
		return nil
	}
	*v = modsecHTTPVersion(s)
	return nil
}

// ModSecAuditLog represents ModSecurity audit log in JSON format. It is also
// the schema of what NPG stores in logs_partitioned.raw_log for a modsec row:
// rows written before the trimmed format hold ModSecurity's full record, newer
// rows the trimmed copy made by storedModSecRecord. Every reader
// (GetEventRules) decodes both with this type.
type ModSecAuditLog struct {
	Transaction ModSecTransaction `json:"transaction"`
}

// ModSecTransaction is the "transaction" object of an audit record.
type ModSecTransaction struct {
	TimeStamp  string `json:"time_stamp"`
	ClientIP   string `json:"client_ip"`
	ClientPort int    `json:"client_port"`
	HostIP     string `json:"host_ip"`
	HostPort   int    `json:"host_port"`
	UniqueID   string `json:"unique_id"`
	Request    struct {
		Method      string            `json:"method"`
		URI         string            `json:"uri"`
		HTTPVersion modsecHTTPVersion `json:"http_version"`
		Hostname    string            `json:"hostname,omitempty"`
		Headers     map[string]string `json:"headers,omitempty"`
	} `json:"request"`
	Response struct {
		HTTPCode int               `json:"http_code"`
		Headers  map[string]string `json:"headers,omitempty"`
	} `json:"response"`
	Producer struct {
		ModSecurity string `json:"modsecurity"`
		Connector   string `json:"connector"`
		SeqRules    string `json:"secrules_engine"`
	} `json:"producer"`
	Messages []ModSecMessage `json:"messages"`
}

// ModSecMessage is one rule match of an audit record.
type ModSecMessage struct {
	Message string `json:"message"`
	Details struct {
		Match      string   `json:"match"`
		Reference  string   `json:"reference"`
		RuleID     string   `json:"ruleId"`
		File       string   `json:"file"`
		LineNumber string   `json:"lineNumber"`
		Data       string   `json:"data"`
		Severity   string   `json:"severity"`
		Ver        string   `json:"ver"`
		Rev        string   `json:"rev"`
		Tags       []string `json:"tags"`
		Maturity   string   `json:"maturity"`
		Accuracy   string   `json:"accuracy"`
	} `json:"details"`
}

// The raw_log stored for a modsec row: what the WAF event panel and an
// operator need to explain the event, nothing that authenticates anyone, and
// no bodies. ModSecurity does not cap a rule's data (a 6 KB argument comes
// back whole in every message), so long fields are cut.
const (
	storedModSecVersion   = 1
	storedModSecFieldCap  = 1024 // runes: messages[].details.data and .match, and the rule_data column
	storedModSecURICap    = 2048 // runes; the request_uri column keeps the full URI
	storedModSecHeaderCap = 512  // runes per kept request header value
)

// storedModSecMarker starts every trimmed record, so a reclaim job can tell
// rows that are already small from legacy full records with a prefix test.
const storedModSecMarker = `{"npg":`

// storedModSecRequestHeaders is an allowlist on purpose: credential headers
// cannot be enumerated (Cookie, Authorization, X-Plex-Token, PRIVATE-TOKEN,
// X-Emby-Token, X-Api-Key, ...). A header that triggered a rule is still
// visible in that rule's details.data ("found within REQUEST_HEADERS:...").
var storedModSecRequestHeaders = map[string]bool{
	"host": true, ":authority": true, "user-agent": true, "referer": true,
	"origin": true, "content-type": true, "content-length": true,
	"accept": true, "accept-language": true, "accept-encoding": true,
	"x-forwarded-for": true, "x-forwarded-proto": true, "x-forwarded-host": true,
	"x-real-ip": true, "via": true, "upgrade": true, "connection": true,
	"transfer-encoding": true, "te": true,
}

// capRunes shortens s to at most n runes and marks the cut with "…".
func capRunes(s string, n int) string {
	if len(s) <= n {
		return s // n bytes hold at least n runes
	}
	runes := 0
	for i := range s {
		if runes == n {
			return s[:i] + "…"
		}
		runes++
	}
	return s
}

// storedModSecRecord returns the raw_log value for a modsec row: the audit
// record without response headers and bodies, with request headers reduced
// to the allowlist and long match data capped, behind an "npg" format marker.
// The result decodes as ModSecAuditLog like a full record does.
func storedModSecRecord(tx ModSecTransaction) string {
	headers := make(map[string]string, len(tx.Request.Headers))
	for k, v := range tx.Request.Headers {
		if storedModSecRequestHeaders[strings.ToLower(k)] {
			headers[k] = capRunes(v, storedModSecHeaderCap)
		}
	}
	tx.Request.Headers = headers
	tx.Request.URI = capRunes(tx.Request.URI, storedModSecURICap)
	tx.Request.Hostname = "" // a column of its own
	tx.Response.Headers = nil
	msgs := make([]ModSecMessage, len(tx.Messages))
	for i, m := range tx.Messages {
		// Redacted before the cap, which could cut the end a match line is found by.
		data, match := redact.ModSecMessage(m.Details.Data, m.Details.Match)
		m.Details.Data = capRunes(data, storedModSecFieldCap)
		m.Details.Match = capRunes(match, storedModSecFieldCap)
		msgs[i] = m
	}
	tx.Messages = msgs

	var b bytes.Buffer
	enc := json.NewEncoder(&b)
	enc.SetEscapeHTML(false) // keep payloads readable, as ModSecurity writes them
	if err := enc.Encode(struct {
		NPG         int               `json:"npg"`
		Transaction ModSecTransaction `json:"transaction"`
	}{storedModSecVersion, tx}); err != nil {
		return ""
	}
	return strings.TrimSuffix(b.String(), "\n")
}

// TrimStoredModSecRawLog rewrites a modsec raw_log stored before the trimmed
// format existed; those rows still hold full request headers (Cookie,
// Authorization) and response bodies. Idempotent: a value that already
// carries the marker, or that does not decode as an audit record, is returned
// unchanged with changed=false.
func TrimStoredModSecRawLog(raw string) (trimmed string, changed bool) {
	if raw == "" || strings.HasPrefix(raw, storedModSecMarker) {
		return raw, false
	}
	var a ModSecAuditLog
	if err := json.Unmarshal([]byte(raw), &a); err != nil {
		return raw, false
	}
	out := storedModSecRecord(a.Transaction)
	if out == "" {
		return raw, false
	}
	return out, true
}

// modSecRefuses reports whether the rules of a record refuse the request: the
// check of the anomaly score, or a body that cannot be read. The other CRS rules
// only add to the score. ownRules counts the operator's own rules as well, which
// may refuse by themselves or only log; the record does not say which.
func modSecRefuses(messages []ModSecMessage, ownRules bool) bool {
	for _, m := range messages {
		id, err := strconv.Atoi(m.Details.RuleID)
		switch {
		case err != nil:
		case id == 949110, id == 949111, id == 959100, id == 959101, id >= 200002 && id <= 200007:
			return true
		case id < 900000 || id > 999999:
			if ownRules {
				return true
			}
		}
	}
	return false
}

func (c *LogCollector) parseModSecLog(line string) (*model.CreateLogRequest, error) {
	var auditLog ModSecAuditLog
	if err := json.Unmarshal([]byte(line), &auditLog); err != nil {
		return nil, fmt.Errorf("failed to parse modsec log: %w", err)
	}

	tx := auditLog.Transaction

	// Parse timestamp (format: "Tue Dec  2 00:42:29 2025")
	// ModSecurity timestamp doesn't include timezone, so use local timezone
	timestamp, err := time.ParseInLocation("Mon Jan 2 15:04:05 2006", tx.TimeStamp, time.Local)
	if err != nil {
		// Try alternate format with double space for single digit day
		timestamp, err = time.ParseInLocation("Mon Jan  2 15:04:05 2006", tx.TimeStamp, time.Local)
		if err != nil {
			timestamp = time.Now()
		}
	}

	// Get first meaningful rule info (skip the final anomaly evaluation rule)
	var ruleID int64
	var ruleMessage, ruleSeverity, ruleData, attackType string
	for _, msg := range tx.Messages {
		// Skip the anomaly evaluation message, we want the actual attack rule
		if strings.Contains(msg.Message, "Anomaly Score Exceeded") {
			continue
		}
		ruleMessage = msg.Message
		ruleSeverity = msg.Details.Severity
		ruleData, _ = redact.ModSecMessage(msg.Details.Data, msg.Details.Match)
		if id, err := strconv.ParseInt(msg.Details.RuleID, 10, 64); err == nil {
			ruleID = id
		}
		// Extract attack type from tags
		for _, tag := range msg.Details.Tags {
			if strings.HasPrefix(tag, "attack-") {
				attackType = strings.TrimPrefix(tag, "attack-")
				break
			}
		}
		if attackType == "" && len(msg.Details.Tags) > 0 {
			attackType = msg.Details.Tags[0]
		}
		break // Use first meaningful message
	}

	// If we only have anomaly message, use it
	if ruleID == 0 && len(tx.Messages) > 0 {
		msg := tx.Messages[0]
		ruleMessage = msg.Message
		if id, err := strconv.ParseInt(msg.Details.RuleID, 10, 64); err == nil {
			ruleID = id
		}
	}

	// Skip logging if no WAF rules were triggered (messages is empty)
	// This prevents logging bot filter blocks, rate limits, etc. as WAF events
	if len(tx.Messages) == 0 {
		return nil, fmt.Errorf("no WAF rules triggered, skipping (likely bot filter or other block)")
	}

	// What the WAF did. While it only logs, a request it would have refused is
	// marked: the count of those says what blocking would do to a site. While it
	// blocks, it answers 403; a 403 beside a match that decides nothing came from
	// the site itself.
	actionTaken := "logged"
	isDetectionOnly := strings.EqualFold(tx.Producer.SeqRules, "DetectionOnly")
	switch {
	case isDetectionOnly && modSecRefuses(tx.Messages, false):
		actionTaken = "would_block"
	case !isDetectionOnly && tx.Response.HTTPCode == 403 && modSecRefuses(tx.Messages, true):
		actionTaken = "blocked"
	}
	// Check if this is an excluded rule (pass action)
	if strings.Contains(ruleMessage, "[EXCLUDED]") {
		actionTaken = "excluded"
		// Clean up the message by removing [EXCLUDED] prefix
		ruleMessage = strings.TrimSpace(strings.Replace(ruleMessage, "[EXCLUDED]", "", 1))
	}

	// Get host from request headers (case-insensitive lookup)
	// HTTP/1.1 and HTTP/2 use "Host" header, HTTP/3 uses ":authority" pseudo-header
	var host string
	for k, v := range tx.Request.Headers {
		lowerKey := strings.ToLower(k)
		if lowerKey == "host" || k == ":authority" {
			host = v
			// Strip port suffix: "example.com:443" → "example.com"
			if h, _, splitErr := net.SplitHostPort(host); splitErr == nil {
				host = h
			}
			break
		}
	}

	// Without the header, the record names the server that took the request.
	if host == "" && tx.Request.Hostname != "_" { // the default server's name
		host = tx.Request.Hostname
	}

	// Fallback 1: extract host from response "Link" header (WordPress/API response headers)
	// This is more reliable than Referer since it's from the actual server response
	if host == "" {
		for k, v := range tx.Response.Headers {
			if strings.ToLower(k) == "link" && v != "" {
				// Link header format: <https://example.com/wp-json/>; rel="..."
				if strings.Contains(v, "://") {
					start := strings.Index(v, "://") + 3
					end := strings.Index(v[start:], "/")
					if end > 0 {
						host = v[start : start+end]
						break
					}
				}
			}
		}
	}

	// Fallback 2: extract host from response "X-Pingback" or other headers with full URL
	if host == "" {
		for k, v := range tx.Response.Headers {
			lowerKey := strings.ToLower(k)
			if (lowerKey == "x-pingback" || lowerKey == "location") && strings.Contains(v, "://") {
				if u, err := url.Parse(v); err == nil && u.Host != "" {
					host = u.Host
					break
				}
			}
		}
	}

	// Fallback 3: extract host from referer header (NOT recommended - can be incorrect)
	// Only use this as last resort since referer domain often differs from request host
	if host == "" {
		for k, v := range tx.Request.Headers {
			if strings.ToLower(k) == "referer" && v != "" {
				if u, err := url.Parse(v); err == nil && u.Host != "" {
					host = u.Host
				}
				break
			}
		}
	}

	// Determine block reason for WAF events
	var blockReason model.BlockReason
	if actionTaken == "blocked" {
		blockReason = model.BlockReasonWAF
	}

	return &model.CreateLogRequest{
		LogType:           model.LogTypeModSec,
		Timestamp:         timestamp,
		Host:              host,
		ClientIP:          tx.ClientIP,
		RequestMethod:     tx.Request.Method,
		RequestURI:        tx.Request.URI,
		RequestProtocol:   "HTTP/" + string(tx.Request.HTTPVersion),
		StatusCode:        tx.Response.HTTPCode,
		RuleID:            ruleID,
		RuleMessage:       ruleMessage,
		RuleSeverity:      ruleSeverity,
		RuleData:          capRunes(ruleData, storedModSecFieldCap),
		AttackType:        attackType,
		ActionTaken:       actionTaken,
		WAFEngineBlocking: !isDetectionOnly,
		BlockReason:       blockReason,
		RawLog:            storedModSecRecord(tx),
	}, nil
}

// extractUpstreamField reads a "key=value" pair like ua="..." from a log line.
// Returns "" when the field is missing, quoted as "-", or empty — nginx uses "-"
// for requests that never reached an upstream (e.g. local 403 / cached responses).
func extractUpstreamField(line string, re *regexp.Regexp) string {
	matches := re.FindStringSubmatch(line)
	if matches == nil {
		return ""
	}
	value := strings.TrimSpace(matches[1])
	if value == "" || value == "-" {
		return ""
	}
	return value
}
