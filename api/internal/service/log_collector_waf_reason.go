package service

import (
	"strconv"
	"strings"
	"sync"
	"time"

	"nginx-proxy-guard/internal/model"
)

const (
	// wafReasonSkew is how far apart the access line and the audit event of one
	// request may be dated. The event has docker's time, which is late when the
	// server is busy.
	wafReasonSkew = 10 * time.Second

	// wafEventKeep is how long an event waits for its access line, which nginx
	// writes up to one flush (5s) after the request.
	wafEventKeep = 30 * time.Second

	// wafLineHold is how long an access line waits for its event.
	wafLineHold = 5 * time.Second

	// Under a flood the rest goes without a reason instead of piling up.
	wafEventsMax = 20000
	wafLinesMax  = 5000
)

// wafReasons gives the access line of a request the WAF refused its reason.
// nginx cannot write it there: ModSecurity answers before any code of the
// server block runs, so the line is a bare 403 and the event is a record of its
// own. Both name the client, the host, the method and the address of the
// request, and that pairs them. The event usually comes first, because nginx
// holds access lines back until its next flush; a line that is earlier waits a
// moment.
type wafReasons struct {
	// noQuery: the access log leaves queries out (access_log_strip_query), so
	// only the paths can be compared. nil: it does not.
	noQuery func() bool

	mu     sync.Mutex
	events map[string][]wafRefusal
	count  int
	lines  []heldAccessLine
}

type wafRefusal struct {
	at, seen   time.Time
	ruleID     int64
	attackType string
}

type heldAccessLine struct {
	key   string
	since time.Time
	log   model.CreateLogRequest
}

// wafReasonMissing: a 403 nginx answered itself without saying why.
func wafReasonMissing(r *model.CreateLogRequest) bool {
	return r.StatusCode == 403 && r.UpstreamAddr == "" && (r.BlockReason == "" || r.BlockReason == model.BlockReasonNone)
}

// accessLine returns the line, with its reason when its event is here. A line
// that has no reason and no event yet is kept, and nil returned: refused or
// release hands it out.
func (w *wafReasons) accessLine(line *model.CreateLogRequest, now time.Time) *model.CreateLogRequest {
	// An access list names itself on every request of its host beforehand. The
	// WAF comes before it, so with an event the request never got that far.
	missing := wafReasonMissing(line)
	if !missing && !accessPhaseDenial(line) {
		return line
	}
	key := w.key(line)
	w.mu.Lock()
	defer w.mu.Unlock()
	for i, e := range w.events[key] {
		if e.at.Sub(line.Timestamp).Abs() <= wafReasonSkew {
			w.events[key] = append(w.events[key][:i], w.events[key][i+1:]...)
			if w.count--; len(w.events[key]) == 0 {
				delete(w.events, key)
			}
			e.explain(line)
			return line
		}
	}
	if !missing || len(w.lines) >= wafLinesMax {
		return line
	}
	w.lines = append(w.lines, heldAccessLine{key: key, since: now, log: *line})
	return nil
}

// refused takes in the event of a request the WAF refused, dated at. It returns
// the line that waited for it, if one did.
func (w *wafReasons) refused(event *model.CreateLogRequest, at, now time.Time) *model.CreateLogRequest {
	e := wafRefusal{at: at, seen: now, ruleID: event.RuleID, attackType: event.AttackType}
	key := w.key(event)
	w.mu.Lock()
	defer w.mu.Unlock()
	for i := range w.lines {
		if l := w.lines[i]; l.key == key && at.Sub(l.log.Timestamp).Abs() <= wafReasonSkew {
			w.lines = append(w.lines[:i], w.lines[i+1:]...)
			e.explain(&l.log)
			return &l.log
		}
	}
	if w.count >= wafEventsMax {
		return nil
	}
	if w.events == nil {
		w.events = map[string][]wafRefusal{}
	}
	w.events[key] = append(w.events[key], e)
	w.count++
	return nil
}

// release returns the lines whose event did not come in time, and forgets the
// events no line came for.
func (w *wafReasons) release(now time.Time) []model.CreateLogRequest {
	w.mu.Lock()
	defer w.mu.Unlock()
	var out []model.CreateLogRequest
	n := 0
	for n < len(w.lines) && now.Sub(w.lines[n].since) >= wafLineHold {
		out = append(out, w.lines[n].log)
		n++
	}
	w.lines = append([]heldAccessLine(nil), w.lines[n:]...)
	for key, events := range w.events {
		old := 0
		for old < len(events) && now.Sub(events[old].seen) > wafEventKeep {
			old++
		}
		if w.count -= old; old == len(events) {
			delete(w.events, key)
		} else if old > 0 {
			w.events[key] = events[old:]
		}
	}
	return out
}

func (e wafRefusal) explain(line *model.CreateLogRequest) {
	line.BlockReason, line.RuleID, line.AttackType = model.BlockReasonWAF, e.ruleID, e.attackType
}

// key is what both records say about a request. nginx escapes quotes and
// everything outside ASCII in the access log, and the audit log may have
// replaced bytes that are no text, so those compare as one placeholder. A
// request line with a whole URL is logged as sent; the event has its path.
func (w *wafReasons) key(r *model.CreateLogRequest) string {
	uri, placeholder := r.RequestURI, false
	if scheme, rest, ok := strings.Cut(uri, "://"); ok && !strings.ContainsAny(scheme, "/?") {
		uri = "/"
		if i := strings.IndexByte(rest, '/'); i >= 0 {
			uri = rest[i:]
		}
	}
	if i := strings.IndexAny(uri, "?#"); i >= 0 && w.noQuery != nil && w.noQuery() {
		uri = uri[:i]
	}
	var b strings.Builder
	b.WriteString(r.ClientIP + " " + strings.ToLower(r.Host) + " " + r.RequestMethod + " ")
	for i := 0; i < len(uri); i++ {
		c := uri[i]
		if r.LogType == model.LogTypeAccess && c == '\\' && i+3 < len(uri) && uri[i+1] == 'x' {
			if n, err := strconv.ParseUint(uri[i+2:i+4], 16, 8); err == nil {
				c = byte(n)
				i += 3
			}
		}
		if c > ' ' && c < 0x7f {
			b.WriteByte(c)
			placeholder = false
		} else if !placeholder {
			b.WriteByte(0)
			placeholder = true
		}
	}
	return b.String()
}
