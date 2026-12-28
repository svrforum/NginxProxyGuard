package service

import (
	"context"
	"strings"
	"testing"
	"time"

	"nginx-proxy-guard/internal/model"
)

// The access line of a request the WAF refused says only 403. Its reason comes
// from the WAF's event, whichever of the two is read first, and from nothing
// else.
func TestWAFReasonComesFromTheEvent(t *testing.T) {
	at := time.Date(2026, 10, 15, 12, 0, 0, 0, time.UTC)
	line := func(uri string, edit ...func(*model.CreateLogRequest)) *model.CreateLogRequest {
		r := &model.CreateLogRequest{LogType: model.LogTypeAccess, Timestamp: at, Host: "a.example.com", ClientIP: "203.0.113.9", RequestMethod: "GET", RequestURI: uri, StatusCode: 403}
		for _, e := range edit {
			e(r)
		}
		return r
	}
	event := func(uri string) *model.CreateLogRequest {
		return &model.CreateLogRequest{LogType: model.LogTypeModSec, Host: "A.example.com", ClientIP: "203.0.113.9", RequestMethod: "GET", RequestURI: uri, RuleID: 942100, AttackType: "sqli", BlockReason: model.BlockReasonWAF}
	}
	explained := func(r *model.CreateLogRequest) bool {
		return r != nil && r.BlockReason == model.BlockReasonWAF && r.RuleID == 942100 && r.AttackType == "sqli"
	}

	t.Run("event first", func(t *testing.T) {
		var w wafReasons
		w.refused(event("/?id=1"), at.Add(800*time.Millisecond), at)
		w.refused(event("/?id=1"), at.Add(900*time.Millisecond), at)
		for i := 0; i < 2; i++ {
			if got := w.accessLine(line("/?id=1"), at.Add(5*time.Second)); !explained(got) {
				t.Fatalf("request %d: %+v", i+1, got)
			}
		}
		if got := w.accessLine(line("/?id=1"), at); got != nil {
			t.Errorf("a third request took an event that was used up: %+v", got)
		}
	})
	t.Run("line first", func(t *testing.T) {
		var w wafReasons
		if got := w.accessLine(line("/?id=1"), at); got != nil {
			t.Fatalf("the line did not wait: %+v", got)
		}
		if got := w.release(at.Add(time.Second)); len(got) != 0 {
			t.Fatalf("gave up after a second: %+v", got)
		}
		if got := w.refused(event("/?id=1"), at, at.Add(time.Second)); !explained(got) {
			t.Fatalf("the event did not find its line: %+v", got)
		}
		if got := w.release(at.Add(time.Hour)); len(got) != 0 {
			t.Errorf("the line came out twice: %+v", got)
		}
	})
	t.Run("no event", func(t *testing.T) {
		var w wafReasons
		w.accessLine(line("/private"), at)
		if got := w.release(at.Add(wafLineHold)); len(got) != 1 || got[0].BlockReason != "" || got[0].RequestURI != "/private" {
			t.Errorf("want the line as it came, got %+v", got)
		}
	})
	t.Run("another request", func(t *testing.T) {
		for name, l := range map[string]*model.CreateLogRequest{
			"address": line("/?id=2"),
			"client":  line("/?id=1", func(r *model.CreateLogRequest) { r.ClientIP = "203.0.113.10" }),
			"host":    line("/?id=1", func(r *model.CreateLogRequest) { r.Host = "b.example.com" }),
			"method":  line("/?id=1", func(r *model.CreateLogRequest) { r.RequestMethod = "POST" }),
			"time":    line("/?id=1", func(r *model.CreateLogRequest) { r.Timestamp = at.Add(wafReasonSkew + time.Second) }),
		} {
			var w wafReasons
			w.refused(event("/?id=1"), at, at)
			if got := w.accessLine(l, at); got != nil {
				t.Errorf("other %s: %+v", name, got)
			}
		}
	})
	t.Run("escaped address", func(t *testing.T) {
		for logged, sent := range map[string]string{
			`/?q=\x22a\x22`:               `/?q="a"`,
			`/?q=\x5Cx41`:                 `/?q=\x41`,
			`/\xD0\xBF\xD0\xB8?a=1`:       "/пи?a=1",
			`/\xFF\xFE?a=1`:               "/��?a=1",
			`http://x.example.com/a?b=1`:  "/a?b=1",
			`http://x.example.com`:        "/",
			`/r?to=http://x.example.com/`: "/r?to=http://x.example.com/",
		} {
			var w wafReasons
			w.refused(event(sent), at, at)
			if got := w.accessLine(line(logged), at); !explained(got) {
				t.Errorf("%s and %s did not pair", logged, sent)
			}
		}
	})
	t.Run("log without queries", func(t *testing.T) {
		w := wafReasons{noQuery: func() bool { return true }}
		w.refused(event("/search?q=1'--"), at, at)
		if got := w.accessLine(line("/search"), at); !explained(got) {
			t.Errorf("the path alone did not pair: %+v", got)
		}
		w.refused(event("/page#q=1'--"), at, at)
		if got := w.accessLine(line("/page"), at); !explained(got) {
			t.Errorf("the path before a # did not pair: %+v", got)
		}
		var with wafReasons
		with.refused(event("/search?q=1'--"), at, at)
		if got := with.accessLine(line("/search"), at); got != nil {
			t.Errorf("another query of a log that has them: %+v", got)
		}
	})
	t.Run("not the WAF's", func(t *testing.T) {
		for name, l := range map[string]*model.CreateLogRequest{
			"the site's own 403": line("/?id=1", func(r *model.CreateLogRequest) { r.UpstreamAddr = "192.0.2.10:80" }),
			"another reason":     line("/?id=1", func(r *model.CreateLogRequest) { r.BlockReason = model.BlockReasonGeoBlock }),
			"answered":           line("/?id=1", func(r *model.CreateLogRequest) { r.StatusCode = 200 }),
		} {
			var w wafReasons
			w.refused(event("/?id=1"), at, at)
			if got := w.accessLine(l, at); got != l || explained(got) {
				t.Errorf("%s: %+v", name, got)
			}
		}
	})
	t.Run("access list", func(t *testing.T) {
		denied := func(r *model.CreateLogRequest) { r.BlockReason = model.BlockReasonAccessDenied }
		var w wafReasons
		if got := w.accessLine(line("/?id=1", denied), at); got == nil || got.BlockReason != model.BlockReasonAccessDenied {
			t.Errorf("a refusal of the list waited or changed: %+v", got)
		}
		w.refused(event("/?id=1"), at, at)
		if got := w.accessLine(line("/?id=1", denied), at); !explained(got) {
			t.Errorf("the WAF refused it before the list was asked: %+v", got)
		}
	})
	t.Run("bounds", func(t *testing.T) {
		var w wafReasons
		for i := 0; i < wafLinesMax; i++ {
			w.accessLine(line("/private"), at)
		}
		if got := w.accessLine(line("/private"), at); got == nil {
			t.Error("a line beyond the limit was kept as well")
		}
		w.release(at.Add(wafLineHold))
		for i := 0; i < wafEventsMax+10; i++ {
			w.refused(event("/?id=1"), at, at)
		}
		if w.count != wafEventsMax || len(w.events[w.key(event("/?id=1"))]) != wafEventsMax {
			t.Errorf("kept %d events, want %d", w.count, wafEventsMax)
		}
		if w.release(at.Add(wafEventKeep + time.Second)); w.count != 0 || len(w.events) != 0 {
			t.Errorf("%d events in %d lists are left", w.count, len(w.events))
		}
	})
}

// From the raw records to what is stored: two rows, both with the reason.
func TestCollectorStoresTheWAFsReason(t *testing.T) {
	at := time.Date(2026, 10, 15, 12, 0, 0, 0, time.FixedZone("", 9*3600))
	access := accessLine("-", "GET /?q=union+select HTTP/1.1", 403, "-", "curl/8", "-", "-", "-")
	audit := strings.NewReplacer(`"client_ip":"203.0.113.10"`, `"client_ip":"203.0.113.9"`, `"Host":"example.com"`, `"Host":"app.example.com"`).Replace(modsecAuditTemplate3015)
	for name, run := range map[string]func(*LogCollector){
		"event first": func(c *LogCollector) {
			c.handleModSecLine(context.Background(), audit, at)
			c.handleAccessLine(context.Background(), access)
		},
		"line first": func(c *LogCollector) {
			c.handleAccessLine(context.Background(), access)
			c.handleModSecLine(context.Background(), audit, at)
		},
	} {
		c := NewLogCollector(nil, "npg-proxy", "", nil, nil)
		run(c)
		got := map[model.LogType]model.CreateLogRequest{}
		for _, l := range c.buffer {
			got[l.LogType] = l
		}
		if len(c.buffer) != 2 || got[model.LogTypeAccess].BlockReason != model.BlockReasonWAF || got[model.LogTypeAccess].RuleID != 942100 || got[model.LogTypeModSec].BlockReason != model.BlockReasonWAF {
			t.Errorf("%s: stored %+v", name, c.buffer)
		}
	}
}
