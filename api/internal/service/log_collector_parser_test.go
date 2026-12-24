package service

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"nginx-proxy-guard/internal/model"
)

// Issue #130: when nginx's global_req_limit fires, it hard-aborts the request
// before any server-block code can assign $block_reason_var, so the access log
// arrives with block="-". The log_collector status->reason fallback at
// log_collector.go:625-628 must tag it as rate_limit based on status alone.
//
// This test exercises the full parser path against a real-shape log line that
// matches what nginx now emits with limit_req_status 429 (the fix this PR
// landed). Without the fix, nginx would emit 503 here and the fallback would
// not match — the request would land in the DB with block_reason="" and
// disappear from the UI's Block column.
func TestParseAccessLog_RateLimitTaggingFor429(t *testing.T) {
	c := &LogCollector{}

	// Real access-log shape from main_config.go log_format `main`.
	const line = `127.0.0.1 - - [28/Apr/2026:00:00:00 +0900] "test.local" "GET /ui/chunk-XYZ.js HTTP/2.0" 429 0 "-" "Mozilla/5.0" "-" rt=0.000 uct="-" uht="-" urt="-" ua="-" us="-" geo="-" asn="-" block="-" bot="-" exploit_rule="-"`

	logReq, err := c.parseAccessLog(line)
	if err != nil {
		t.Fatalf("parseAccessLog returned error: %v", err)
	}
	if logReq == nil {
		t.Fatal("parseAccessLog returned nil request")
	}
	if logReq.StatusCode != 429 {
		t.Errorf("expected status 429, got %d", logReq.StatusCode)
	}
	// Parser leaves BlockReason at its zero value when nginx says block="-"
	// — this is what unlocks the status-based fallback in log_collector.go.
	// Before this fix the parser wrote "none" here and the fallback was dead code.
	if logReq.BlockReason != "" {
		t.Errorf("expected empty BlockReason from parser when block=\"-\", got %q", logReq.BlockReason)
	}

	// Run the collector's real fallback instead of a copy of it, so this test
	// keeps failing if that logic changes. ua="-" above means nginx rejected the
	// request itself, which is the only shape allowed to be tagged "rate_limit".
	c.applyBlockReasonFallback(logReq)
	if logReq.BlockReason != model.BlockReasonRateLimit {
		t.Errorf("expected BlockReasonRateLimit after fallback, got %q", logReq.BlockReason)
	}
}

// Issue #258: a 429 that carries an upstream address came from the backend
// application, not from nginx's limit_req — nginx rejects at the PREACCESS
// phase, so anything it blocks logs ua="-". Tagging these "Rate Limit" made a
// reporter's NPG-API rate-limit lockout look like an nginx rate-limit problem,
// and the Global Rate Limit exception list was tuned for two rounds against a
// limiter that was never involved.
func TestParseAccessLog_429FromUpstreamIsNotTaggedRateLimit(t *testing.T) {
	c := &LogCollector{}

	// Shape of the reporter's rows: NPG's own admin UI proxied through NPG, the
	// 429 produced by the API's per-IP limiter behind an upstream.
	const line = `192.0.2.10 - - [28/Apr/2026:00:00:00 +0900] "npg.example.com" "GET /api/v1/auth/sso/providers HTTP/2.0" 429 48 "-" "Mozilla/5.0" "-" rt=0.011 uct="-" uht="-" urt="0.011" ua="192.0.2.6:81" us="429" geo="-" asn="-" block="-" bot="-" exploit_rule="-"`

	logReq, err := c.parseAccessLog(line)
	if err != nil {
		t.Fatalf("parseAccessLog: %v", err)
	}
	if logReq.StatusCode != 429 {
		t.Fatalf("expected 429, got %d", logReq.StatusCode)
	}
	if logReq.UpstreamAddr == "" {
		t.Fatal("test line lost its ua= field; this test is now meaningless")
	}

	c.applyBlockReasonFallback(logReq)

	if logReq.BlockReason != "" {
		t.Errorf("a 429 answered by an upstream must stay untagged, got %q", logReq.BlockReason)
	}
}

// An untagged 403 is never labelled bot_filter. The bot filter tags its own
// blocks in nginx; what reaches the fallback untagged is something else — a
// ModSecurity block (nginx answers it, no upstream) or the site's own 403
// (upstream). Guessing from the User-Agent showed a WAF block of curl as a
// bot-filter block, also on a host whose bot filter is off, and a site's own
// 403s to the AdSense crawler as NPG blocking it.
func TestApplyBlockReasonFallback_Untagged403StaysUnlabelled(t *testing.T) {
	c := &LogCollector{}
	cases := []struct {
		name, ua, upstream string
	}{
		{"WAF block of curl, bot filter off", "curl/8.5.0", "-"},
		{"WAF block of okhttp", "okhttp/4.12.0", "-"},
		{"bad bot answered by nginx", "AhrefsBot/7.0", "-"},
		{"ad crawler answered by the site", "Mediapartners-Google", "192.0.2.6:80"},
		{"bad bot answered by the site", "AhrefsBot/7.0", "192.0.2.6:80"},
		{"search engine answered by nginx", "Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)", "-"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			us := "-"
			if tc.upstream != "-" {
				us = "403"
			}
			line := fmt.Sprintf(`192.0.2.10 - - [25/Nov/2026:00:00:00 +0900] "app.example.com" "GET /?id=1%%27%%20OR%%201=1 HTTP/1.1" 403 0 "-" "%s" "-" rt=0.010 uct="-" uht="-" urt="-" ua="%s" us="%s" geo="-" asn="-" block="-" bot="-" exploit_rule="-"`, tc.ua, tc.upstream, us)
			logReq, err := c.parseAccessLog(line)
			if err != nil {
				t.Fatalf("parseAccessLog: %v", err)
			}
			if (tc.upstream != "-") != (logReq.UpstreamAddr != "") {
				t.Fatalf("test line's ua= did not parse as intended: %q", logReq.UpstreamAddr)
			}
			c.applyBlockReasonFallback(logReq)
			if logReq.BlockReason != "" || logReq.BotCategory != "" {
				t.Errorf("got reason %q category %q, want both empty", logReq.BlockReason, logReq.BotCategory)
			}
		})
	}
}

// The bot filter's own blocks keep their label: nginx writes it, the parser
// reads it, the fallback leaves it alone.
func TestApplyBlockReasonFallback_TaggedBotFilterKept(t *testing.T) {
	c := &LogCollector{}
	const line = `192.0.2.10 - - [25/Nov/2026:00:00:00 +0900] "app.example.com" "GET / HTTP/1.1" 403 0 "-" "curl/8.5.0" "-" rt=0.000 uct="-" uht="-" urt="-" ua="-" us="-" geo="-" asn="-" block="bot_filter" bot="suspicious" exploit_rule="-"`
	logReq, err := c.parseAccessLog(line)
	if err != nil {
		t.Fatalf("parseAccessLog: %v", err)
	}
	c.applyBlockReasonFallback(logReq)
	if logReq.BlockReason != model.BlockReasonBotFilter || logReq.BotCategory != "suspicious" {
		t.Errorf("got reason %q category %q, want bot_filter suspicious", logReq.BlockReason, logReq.BotCategory)
	}
}

// Sanity check: a normal 200 response with block="-" should also leave
// BlockReason empty out of the parser. The DB INSERT path (log_insert.go)
// uses COALESCE(NULLIF($30, '')::block_reason, 'none'), so an empty value
// becomes 'none' on disk — preserving the existing UI/query behavior.
func TestParseAccessLog_NormalResponseLeavesBlockReasonEmpty(t *testing.T) {
	c := &LogCollector{}

	const line = `127.0.0.1 - - [28/Apr/2026:00:00:00 +0900] "test.local" "GET / HTTP/2.0" 200 1234 "-" "Mozilla/5.0" "-" rt=0.005 uct="-" uht="-" urt="0.001" ua="10.0.0.1:8080" us="200" geo="KR" asn="9318" block="-" bot="-" exploit_rule="-"`

	logReq, err := c.parseAccessLog(line)
	if err != nil {
		t.Fatalf("parseAccessLog: %v", err)
	}
	if logReq.StatusCode != 200 {
		t.Errorf("expected 200, got %d", logReq.StatusCode)
	}
	if logReq.BlockReason != "" {
		t.Errorf("normal 200 with block=\"-\" must produce empty BlockReason; got %q", logReq.BlockReason)
	}
}

// Counter-test: a 503 (the pre-fix nginx behavior) would NOT be tagged by the
// fallback. This makes the regression visible if anyone reverts limit_req_status
// 429 back to the nginx default.
func TestParseAccessLog_RateLimitFallbackIgnores503(t *testing.T) {
	c := &LogCollector{}

	const line = `127.0.0.1 - - [28/Apr/2026:00:00:00 +0900] "test.local" "GET / HTTP/2.0" 503 0 "-" "curl/8" "-" rt=0.000 uct="-" uht="-" urt="-" ua="-" us="-" geo="-" asn="-" block="-" bot="-" exploit_rule="-"`

	logReq, err := c.parseAccessLog(line)
	if err != nil {
		t.Fatalf("parseAccessLog: %v", err)
	}
	if logReq.StatusCode != 503 {
		t.Errorf("expected 503, got %d", logReq.StatusCode)
	}
	// Run the collector's real fallback. 503 must NOT be tagged — that was the bug.
	c.applyBlockReasonFallback(logReq)
	if logReq.BlockReason != "" {
		t.Errorf("503 must remain untagged so the regression that motivated the fix stays visible; got %q", logReq.BlockReason)
	}
	// Sanity: the line really does say block="-" (the parser must not invent a value).
	if !strings.Contains(line, `block="-"`) {
		t.Fatal("test line lost the block=\"-\" field; this test is now meaningless")
	}
}

// Issue #139: ModSecurity 3.0.15 (shipped in v2.13.16 via c342ea8) changed
// request.http_version in audit JSON from a number (1.1) to a string ("1.1").
// The Go struct used float64, so every audit line silently failed
// json.Unmarshal and every WAF event was dropped before reaching the DB.
//
// These tests pin both the legacy number form and the new string form so a
// future ModSec bump can't silently break log ingestion again.

const modsecAuditTemplate3015 = `{"transaction":{"client_ip":"203.0.113.10","time_stamp":"Mon May 18 10:00:00 2026","server_id":"abc","client_port":52352,"host_ip":"192.168.1.1","host_port":443,"unique_id":"x","request":{"method":"GET","http_version":"1.1","uri":"/?q=union+select","headers":{"Host":"example.com","User-Agent":"curl/8"}},"response":{"http_code":403,"headers":{}},"producer":{"modsecurity":"ModSecurity v3.0.15 (Linux)","connector":"ModSecurity-nginx v1.0.4","secrules_engine":"Enabled"},"messages":[{"message":"SQL Injection Attack","details":{"match":"matched","reference":"r","ruleId":"942100","file":"f","lineNumber":"1","data":"d","severity":"2","ver":"OWASP_CRS/4.21.0","rev":"","tags":["attack-sqli","application-multi"],"maturity":"0","accuracy":"0"}},{"message":"Inbound Anomaly Score Exceeded (Total Score: 5)","details":{"match":"matched","reference":"","ruleId":"949110","file":"f","lineNumber":"1","data":"","severity":"0","ver":"OWASP_CRS/4.21.0","rev":"","tags":["anomaly-evaluation"],"maturity":"0","accuracy":"0"}}]}}`

const modsecAuditTemplate3014 = `{"transaction":{"client_ip":"203.0.113.10","time_stamp":"Mon May 18 10:00:00 2026","server_id":"abc","client_port":52352,"host_ip":"192.168.1.1","host_port":443,"unique_id":"x","request":{"method":"GET","http_version":1.1,"uri":"/?q=union+select","headers":{"Host":"example.com","User-Agent":"curl/8"}},"response":{"http_code":403,"headers":{}},"producer":{"modsecurity":"ModSecurity v3.0.14 (Linux)","connector":"ModSecurity-nginx v1.0.4","secrules_engine":"Enabled"},"messages":[{"message":"SQL Injection Attack","details":{"match":"matched","reference":"r","ruleId":"942100","file":"f","lineNumber":"1","data":"d","severity":"2","ver":"OWASP_CRS/4.21.0","rev":"","tags":["attack-sqli","application-multi"],"maturity":"0","accuracy":"0"}},{"message":"Inbound Anomaly Score Exceeded (Total Score: 5)","details":{"match":"matched","reference":"","ruleId":"949110","file":"f","lineNumber":"1","data":"","severity":"0","ver":"OWASP_CRS/4.21.0","rev":"","tags":["anomaly-evaluation"],"maturity":"0","accuracy":"0"}}]}}`

// Sanity: both fixtures decode into the same Go struct without error. This is
// the load-bearing assertion — if either fails, audit lines from that ModSec
// version land in the bit bucket.
func TestModSecAuditLog_AcceptsBothNumberAndStringHTTPVersion(t *testing.T) {
	for _, tc := range []struct {
		name string
		json string
		want string // expected stored value after unmarshal
	}{
		{"3.0.14 numeric form", modsecAuditTemplate3014, "1.1"},
		{"3.0.15 string form", modsecAuditTemplate3015, "1.1"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var got ModSecAuditLog
			if err := json.Unmarshal([]byte(tc.json), &got); err != nil {
				t.Fatalf("ModSec %s audit JSON failed to unmarshal: %v\n"+
					"This is the exact failure mode of #139 — a parser regression "+
					"silently drops every WAF event from this ModSec version.", tc.name, err)
			}
			if string(got.Transaction.Request.HTTPVersion) != tc.want {
				t.Errorf("HTTPVersion: got %q, want %q", got.Transaction.Request.HTTPVersion, tc.want)
			}
		})
	}
}

// Full parser path: both fixtures must produce a usable CreateLogRequest with
// the same RequestProtocol rendering. This locks the end-to-end behavior, not
// just the JSON shape.
func TestParseModSecLog_EndToEnd_BothFormats(t *testing.T) {
	c := &LogCollector{}
	for _, tc := range []struct {
		name string
		line string
	}{
		{"3.0.14", modsecAuditTemplate3014},
		{"3.0.15", modsecAuditTemplate3015},
	} {
		t.Run(tc.name, func(t *testing.T) {
			req, err := c.parseModSecLog(tc.line)
			if err != nil {
				t.Fatalf("parseModSecLog returned error for %s: %v", tc.name, err)
			}
			if req.LogType != model.LogTypeModSec {
				t.Errorf("LogType: got %q, want %q", req.LogType, model.LogTypeModSec)
			}
			if req.RuleID != 942100 {
				t.Errorf("RuleID: got %d, want 942100", req.RuleID)
			}
			if req.AttackType != "sqli" {
				t.Errorf("AttackType: got %q, want %q", req.AttackType, "sqli")
			}
			if req.RequestProtocol != "HTTP/1.1" {
				t.Errorf("RequestProtocol: got %q, want %q (must match v2.13.13 output for both forms)",
					req.RequestProtocol, "HTTP/1.1")
			}
			if req.ActionTaken != "blocked" {
				t.Errorf("ActionTaken: got %q, want %q (HTTP 403 in blocking mode)", req.ActionTaken, "blocked")
			}
			if req.BlockReason != model.BlockReasonWAF {
				t.Errorf("BlockReason: got %q, want %q", req.BlockReason, model.BlockReasonWAF)
			}
		})
	}
}

// Null/missing http_version must not crash the parser. ModSec emits this field
// today, but a future bump that drops it (or sends null) should produce a
// degraded log row rather than a silent ingestion outage.
func TestModSecAuditLog_NullHTTPVersionIsTolerated(t *testing.T) {
	line := strings.Replace(modsecAuditTemplate3015, `"http_version":"1.1"`, `"http_version":null`, 1)
	var got ModSecAuditLog
	if err := json.Unmarshal([]byte(line), &got); err != nil {
		t.Fatalf("null http_version must not fail unmarshal: %v", err)
	}
	if got.Transaction.Request.HTTPVersion != "" {
		t.Errorf("null should leave HTTPVersion empty, got %q", got.Transaction.Request.HTTPVersion)
	}
}

// TestModSecParser_FixtureSchema asserts the captured ModSec audit fixture is
// parseable by the production parser AND that its schema matches the committed
// lockfile. Both halves are essential:
//
//   - Parser robustness: every entry that ModSec considers a WAF event must
//     parse without error and populate the fields downstream callers depend on
//     (rule_id, unique_id, client_ip, request.uri). A ModSec version that
//     changes a field type from number→string (#139 incident) fails this
//     check. Entries with zero messages are skipped — that path returns
//     "no WAF rules triggered, skipping" by design (bot/ratelimit/etc.).
//
//   - Schema parity: the lockfile captures every key the audit JSON contains
//     at fixture-time. If a future fixture (re-captured via
//     scripts/capture-modsec-audit.sh) introduces a new field or alters a
//     type, this test fails — forcing the reviewer to explicitly accept the
//     schema change (commit new lockfile + sample) AND consider whether the
//     parser needs updating to consume the new field.
//
// Test depends on:
//
//	testdata/modsec_audit_v<ver>.json — captured audit entries
//	testdata/modsec_audit_schema.json — lockfile produced by extract-schema.jq
//
// To add a new ModSec version: re-run scripts/capture-modsec-audit.sh, commit
// the new fixture file + updated schema lockfile, and add the version to the
// `versions` slice below.
func TestModSecParser_FixtureSchema(t *testing.T) {
	versions := []string{"3.0.15"} // add future versions here
	for _, v := range versions {
		v := v
		t.Run("v"+v, func(t *testing.T) {
			fixturePath := filepath.Join("testdata", fmt.Sprintf("modsec_audit_v%s.json", v))
			schemaPath := filepath.Join("testdata", "modsec_audit_schema.json")

			fixtureBytes, err := os.ReadFile(fixturePath)
			if err != nil {
				t.Fatalf("read fixture %s: %v", fixturePath, err)
			}

			var entries []map[string]any
			if err := json.Unmarshal(fixtureBytes, &entries); err != nil {
				t.Fatalf("unmarshal fixture as []map[string]any: %v", err)
			}
			if len(entries) == 0 {
				t.Fatal("fixture should contain at least one entry")
			}

			c := &LogCollector{}

			// Direction 1: every WAF-event entry parses cleanly + key fields
			// populated. Entries whose messages array is empty are skipped on
			// purpose — the parser returns an error for them by design
			// ("no WAF rules triggered"), they represent non-WAF blocks the
			// access-log path handles.
			parsedCount := 0
			skippedNoMessages := 0
			for i, raw := range entries {
				rawBytes, mErr := json.Marshal(raw)
				if mErr != nil {
					t.Fatalf("remarshal entry %d: %v", i, mErr)
				}

				// Probe: is this an empty-messages entry the parser is
				// expected to skip? If so, assert the skip path matches the
				// documented contract and move on.
				var probe ModSecAuditLog
				if uErr := json.Unmarshal(rawBytes, &probe); uErr != nil {
					t.Fatalf("entry %d: ModSecAuditLog unmarshal: %v\n"+
						"This is the exact failure mode of #139 — a parser regression "+
						"silently drops every WAF event from this ModSec version.", i, uErr)
				}
				if len(probe.Transaction.Messages) == 0 {
					skippedNoMessages++
					if _, pErr := c.parseModSecLog(string(rawBytes)); pErr == nil {
						t.Errorf("entry %d: messages=[] should return the "+
							"'no WAF rules triggered, skipping' error so the "+
							"collector falls back to access-log handling; "+
							"got nil error", i)
					}
					continue
				}

				req, pErr := c.parseModSecLog(string(rawBytes))
				if pErr != nil {
					t.Errorf("entry %d: parser must accept fixture: %v", i, pErr)
					continue
				}
				if req == nil {
					t.Errorf("entry %d: parser returned nil request without error", i)
					continue
				}

				if probe.Transaction.UniqueID == "" {
					t.Errorf("entry %d: fixture transaction.unique_id is empty (bad fixture)", i)
				}
				if req.ClientIP == "" {
					t.Errorf("entry %d: ClientIP empty after parse", i)
				}
				if req.RequestURI == "" {
					t.Errorf("entry %d: RequestURI empty after parse", i)
				}
				if req.RuleID == 0 {
					// At least one message had a numeric ruleId per the
					// fixture inspection; if this fails the parser is dropping it.
					t.Errorf("entry %d: RuleID 0 despite messages present "+
						"(first ruleId in fixture: %q)", i, probe.Transaction.Messages[0].Details.RuleID)
				}
				if req.LogType != model.LogTypeModSec {
					t.Errorf("entry %d: LogType=%q, want %q", i, req.LogType, model.LogTypeModSec)
				}
				parsedCount++
			}

			if parsedCount == 0 {
				t.Fatalf("no WAF-event entries parsed (skipped=%d, total=%d) — "+
					"fixture is missing the entries this test exists to pin",
					skippedNoMessages, len(entries))
			}
			t.Logf("parsed %d WAF entries cleanly, skipped %d empty-messages entries (total %d)",
				parsedCount, skippedNoMessages, len(entries))

			// Direction 2: fixture schema matches lockfile. Mirrors
			// scripts/extract-schema.jq applied to entries[0] (the jq script
			// uses only the first entry — keep this consistent).
			extracted := extractSchemaFromAny(entries[0])

			lockedBytes, err := os.ReadFile(schemaPath)
			if err != nil {
				t.Fatalf("read lockfile %s: %v", schemaPath, err)
			}
			var locked any
			if err := json.Unmarshal(lockedBytes, &locked); err != nil {
				t.Fatalf("unmarshal lockfile: %v", err)
			}

			if !reflect.DeepEqual(extracted, locked) {
				// Render both as pretty JSON for a human-friendly diff.
				// encoding/json already sorts map[string]any keys
				// alphabetically, so both sides serialize deterministically.
				extractedJSON, _ := json.MarshalIndent(extracted, "", "  ")
				lockedJSON, _ := json.MarshalIndent(locked, "", "  ")
				t.Errorf("Fixture schema diverged from lockfile (%s).\n"+
					"If the change is intentional (ModSec version bump, captured new fields), run:\n"+
					"  ./scripts/capture-modsec-audit.sh\n"+
					"review the diff, update parser if needed, then commit the new fixture + lockfile.\n"+
					"\n--- locked ---\n%s\n\n--- extracted ---\n%s",
					schemaPath, string(lockedJSON), string(extractedJSON))
			}
		})
	}
}

// extractSchemaFromAny mirrors scripts/extract-schema.jq: replace each leaf
// with its JSON type name; recurse into objects; for arrays recurse into the
// first element only (homogeneous-array assumption — same caveat the jq
// script calls out). Sentinel "empty" preserves the empty-array signal.
//
// Map iteration order doesn't matter for equality because reflect.DeepEqual
// compares maps by key. We don't need to sort keys.
func extractSchemaFromAny(v any) any {
	switch x := v.(type) {
	case map[string]any:
		out := make(map[string]any, len(x))
		for k, val := range x {
			out[k] = extractSchemaFromAny(val)
		}
		return out
	case []any:
		if len(x) == 0 {
			return []any{"empty"}
		}
		return []any{extractSchemaFromAny(x[0])}
	case string:
		return "string"
	case bool:
		return "boolean"
	case float64, int, int64, json.Number:
		return "number"
	case nil:
		return "null"
	default:
		return fmt.Sprintf("unknown:%T", v)
	}
}

// What a WAF event says the WAF did. The rule sets are those of real records of
// one request sent to a blocking and to a logging host.
func TestParseModSecLogOutcome(t *testing.T) {
	const blocking, logging = "Enabled", "DetectionOnly"
	for _, c := range []struct {
		name   string
		engine string
		status int
		rules  []string
		want   string
	}{
		{"over the score, blocking", blocking, 403, []string{"942100", "949110"}, "blocked"},
		{"over the score, logging", logging, 200, []string{"942100", "949110"}, "would_block"},
		{"over the score, logging, the site refused it too", logging, 403, []string{"942100", "949110"}, "would_block"},
		{"a body that cannot be read, blocking", blocking, 403, []string{"200002"}, "blocked"},
		{"a body that cannot be read, logging", logging, 201, []string{"200002"}, "would_block"},
		{"an answer over the score, blocking", blocking, 403, []string{"953100", "959100"}, "blocked"},
		{"below the score, blocking", blocking, 200, []string{"920350"}, "logged"},
		{"below the score, logging", logging, 200, []string{"920350"}, "logged"},
		// The site's own 403 beside a harmless match.
		{"below the score, the site answered 403", blocking, 403, []string{"920350"}, "logged"},
		{"over the score, but another answer won", blocking, 429, []string{"942100", "949110"}, "logged"},
		// An operator's own rule may refuse by itself.
		{"an own rule, blocking", blocking, 403, []string{"10001"}, "blocked"},
		{"an own rule, logging", logging, 200, []string{"10001"}, "logged"},
	} {
		t.Run(c.name, func(t *testing.T) {
			var messages []string
			for _, id := range c.rules {
				messages = append(messages, `{"message":"m`+id+`","details":{"ruleId":"`+id+`"}}`)
			}
			req, err := (&LogCollector{}).parseModSecLog(fmt.Sprintf(`{"transaction":{"time_stamp":"Mon May 18 10:00:00 2026",
				"request":{"method":"GET","http_version":"1.1","hostname":"app.example.com","uri":"/","headers":{}},
				"response":{"http_code":%d},"producer":{"secrules_engine":"%s"},"messages":[%s]}}`, c.status, c.engine, strings.Join(messages, ",")))
			if err != nil {
				t.Fatal(err)
			}
			if req.ActionTaken != c.want {
				t.Errorf("action %q, want %q", req.ActionTaken, c.want)
			}
			if (req.BlockReason == model.BlockReasonWAF) != (c.want == "blocked") {
				t.Errorf("block reason %q beside action %q", req.BlockReason, req.ActionTaken)
			}
			if req.Host != "app.example.com" {
				t.Errorf("a request without a Host header is stored for host %q", req.Host)
			}
			if strings.Contains(req.RawLog, "hostname") {
				t.Errorf("the stored record repeats the host name: %s", req.RawLog)
			}
		})
	}
}
