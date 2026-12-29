package service

import (
	"context"
	"errors"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"nginx-proxy-guard/internal/model"
)

type fakeMonitorWorld struct {
	hosts     []model.ProxyHost
	unwatched map[string]bool
	up        map[string]bool // accepts connections
	answering map[string]bool // answers a request
	answers   map[string]model.HostAnswers
	upstreams map[string]*model.Upstream
	outages   map[string]time.Time
	proxy     string // "", "stopped" or "unknown"
	mu        sync.Mutex
	asked     []string
	log       []string
}

func (f *fakeMonitorWorld) List(_ context.Context, page, _ int, _, _, _ string, _ model.ProxyHostListFilter) ([]model.ProxyHost, int, error) {
	if page > 1 {
		return nil, len(f.hosts), nil
	}
	return f.hosts, len(f.hosts), nil
}

func (f *fakeMonitorWorld) WatchedHostIDs(context.Context) (map[string]bool, error) {
	ids := map[string]bool{}
	for _, h := range f.hosts {
		ids[h.ID] = !f.unwatched[h.ID]
	}
	return ids, nil
}

func (f *fakeMonitorWorld) RecentAnswers(context.Context) (map[string]model.HostAnswers, error) {
	return f.answers, nil
}

func (f *fakeMonitorWorld) Outages(context.Context) (map[string]time.Time, error) {
	return f.outages, nil
}

func (f *fakeMonitorWorld) EmitTransitions(_ context.Context, _ string, failing bool, items []Transition) error {
	for _, it := range items {
		state := "up"
		if failing {
			state = "down:" + it.Reason
		}
		f.log = append(f.log, it.Subject+" "+state)
	}
	return nil
}

func (f *fakeMonitorWorld) ResolveQuietly(_ context.Context, _, subject string) error {
	f.log = append(f.log, subject+" closed")
	return nil
}

func newFakeMonitor(ids ...string) (*fakeMonitorWorld, *HostMonitor) {
	f := &fakeMonitorWorld{
		unwatched: map[string]bool{}, up: map[string]bool{}, answering: map[string]bool{},
		answers: map[string]model.HostAnswers{}, upstreams: map[string]*model.Upstream{},
	}
	for _, id := range ids {
		f.hosts = append(f.hosts, model.ProxyHost{ID: id, Enabled: true, DomainNames: []string{id + ".example.com"}, ForwardScheme: "http", ForwardHost: id, ForwardPort: 80})
		f.up[id] = true
	}
	return f, NewHostMonitor(HostMonitorDeps{
		Hosts: f, Store: f, Notifier: f,
		Upstreams: func(_ context.Context, id string) (*model.Upstream, error) { return f.upstreams[id], nil },
		ProxyRuns: func(context.Context) (bool, bool) { return f.proxy == "", f.proxy != "unknown" },
		Dial:      func(_ context.Context, host string, _ int) bool { return f.up[host] },
		Answers: func(_ context.Context, scheme, _, host string, _ int) bool {
			f.mu.Lock()
			defer f.mu.Unlock()
			f.asked = append(f.asked, scheme+"://"+host)
			return f.answering[host]
		},
	})
}

func (f *fakeMonitorWorld) rounds(m *HostMonitor, n int) []string {
	f.log, f.asked = nil, nil
	for range n {
		m.Tick(context.Background())
	}
	slices.Sort(f.log)
	return slices.DeleteFunc(f.log, func(s string) bool { return s == "nginx up" })
}

func wantLog(t *testing.T, step string, got []string, want ...string) {
	t.Helper()
	if !slices.Equal(got, want) {
		t.Errorf("%s: got %v, want %v", step, got, want)
	}
}

var (
	failingNow    = model.HostAnswers{Failing: true, FailingJustNow: true}
	failedEarlier = model.HostAnswers{Failing: true}
	workingNow    = model.HostAnswers{Good: true, GoodJustNow: true}
)

func TestHostMonitorProbeDomain(t *testing.T) {
	f, m := newFakeMonitor("mixed", "wildcard", "regular")
	f.hosts[0].DomainNames = []string{"*.example.com", "app.example.com"}
	f.hosts[1].DomainNames = []string{"*.example.com"}
	for i := range f.hosts {
		f.hosts[i].ForwardHost = "backend"
	}
	ctx := context.Background()
	watched, err := m.watchedHosts(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if got := watched["mixed"].domain; got != "*.example.com" {
		t.Fatalf("notification label changed to %q", got)
	}
	m.d.Answers = func(_ context.Context, _, domain, _ string, _ int) bool {
		return domain == "app.example.com" || domain == "regular.example.com"
	}
	got := m.askAll(ctx, watched)
	if !got["mixed"] || !got["regular"] || got["wildcard"] {
		t.Errorf("unexpected answers for shared backend: %v", got)
	}
}

func TestHostMonitorAnnouncesOnceAndRecovers(t *testing.T) {
	f, m := newFakeMonitor("a", "b")
	wantLog(t, "start", f.rounds(m, 3), "a up", "b up")

	f.up["a"] = false
	wantLog(t, "two failures are not an outage", f.rounds(m, 2))
	wantLog(t, "the third is", f.rounds(m, 1), "a down:backend_connect")
	wantLog(t, "and is said once", f.rounds(m, 5))
	if down, monitoring, _ := m.Down(); len(down) != 1 || down[0].Domain != "a.example.com" || !monitoring {
		t.Errorf("Down() = %+v, %v", down, monitoring)
	}

	f.up["a"] = true
	wantLog(t, "one success may be luck", f.rounds(m, 1))
	wantLog(t, "two are a recovery", f.rounds(m, 1), "a up")
	if down, _, _ := m.Down(); len(down) != 0 {
		t.Errorf("still down after the recovery: %+v", down)
	}
	if len(f.asked) != 0 {
		t.Errorf("sent requests to backends: %v", f.asked)
	}
}

func TestHostMonitorLeavesOut(t *testing.T) {
	f, m := newFakeMonitor("a", "udp")
	f.hosts[1].ProxyType, f.hosts[1].StreamProtocol = model.ProxyTypeStream, "udp"
	f.up["a"], f.up["udp"] = false, false
	wantLog(t, "UDP cannot be tried", f.rounds(m, 4), "a down:backend_connect")
	f.unwatched["a"] = true
	wantLog(t, "switching a host off closes it without a recovery", f.rounds(m, 3), "a closed")
}

func TestHostMonitorProxyItself(t *testing.T) {
	f, m := newFakeMonitor("a")
	f.rounds(m, 3)
	f.proxy = "stopped"
	wantLog(t, "a restart of nginx is no news", f.rounds(m, 2))
	wantLog(t, "one that stays down is, once and not for every host", f.rounds(m, 5), "nginx down:proxy_stopped")
	if down, monitoring, since := m.Down(); since == nil || monitoring || len(down) != 0 {
		t.Errorf("Down() = %v, %v, %v", down, monitoring, since)
	}
	f.proxy = ""
	f.log = nil
	m.Tick(context.Background())
	m.Tick(context.Background())
	wantLog(t, "back", f.log, "nginx up")

	f.proxy = "unknown"
	wantLog(t, "Docker does not answer: nothing can be said", f.rounds(m, 5))
	m.lastRound = time.Now().Add(-6 * HostMonitorInterval)
	if _, monitoring, since := m.Down(); monitoring || since != nil {
		t.Errorf("claims to know: %v, %v", monitoring, since)
	}
}

func TestHostMonitorBackends(t *testing.T) {
	f, m := newFakeMonitor("lb", "gw")
	f.upstreams["lb"] = &model.Upstream{Scheme: "https", Servers: []model.UpstreamServer{{Address: "s1", Port: 1}, {Address: "s2", Port: 2}, {Address: "s3", Port: 3, IsDown: true}}}
	f.up["s2"], f.answers["gw"] = true, failingNow
	wantLog(t, "one server is enough; all 502 is down", f.rounds(m, 3), "gw down:backend_gateway", "lb up")
	f.up["s2"], f.up["s3"] = false, true
	wantLog(t, "a server switched off does not count", f.rounds(m, 3), "lb down:backend_connect")
	f.up["s2"], f.answers["lb"] = true, failedEarlier
	f.rounds(m, 1)
	if !slices.Equal(f.asked, []string{"https://s1", "https://s2"}) && !slices.Equal(f.asked, []string{"https://s2", "https://s1"}) {
		t.Errorf("asked %v, want both servers with the load balancer's scheme", f.asked)
	}
}

// Five 502 while an app restarts stay in the log for minutes.
func TestHostMonitorOldFailuresAreCheckedFirst(t *testing.T) {
	f, m := newFakeMonitor("a")
	f.rounds(m, 3)
	f.answers["a"], f.answering["a"] = failingNow, true
	f.rounds(m, 1)
	f.answers["a"] = failedEarlier
	wantLog(t, "the app is back", f.rounds(m, 4))
	if len(f.asked) != 4 {
		t.Errorf("asked %d times, want once a round", len(f.asked))
	}
	f.answering["a"] = false
	wantLog(t, "the app is not back", f.rounds(m, 3), "a down:backend_gateway")
}

// With log rules that store failures only, a broken page looks like a broken site.
func TestHostMonitorChecksPartialLogs(t *testing.T) {
	f, m := newFakeMonitor("a")
	partial := failingNow
	partial.Partial = true
	f.answers["a"], f.answering["a"] = partial, true
	wantLog(t, "the site works", f.rounds(m, 5), "a up")
	f.answering["a"] = false
	wantLog(t, "it does not", f.rounds(m, 3), "a down:backend_gateway")
}

func TestHostMonitorGatewayOutageNeedsProofToEnd(t *testing.T) {
	f, m := newFakeMonitor("gw")
	f.answers["gw"] = failingNow
	wantLog(t, "all 502", f.rounds(m, 3), "gw down:backend_gateway")

	delete(f.answers, "gw")
	wantLog(t, "no visitors: a request still gets no answer", f.rounds(m, 5))
	f.answering["gw"] = true
	wantLog(t, "and now it does", f.rounds(m, 2), "gw up")

	f.answers["gw"], f.answering["gw"] = failingNow, false
	wantLog(t, "down again", f.rounds(m, 3), "gw down:backend_gateway")
	f.answers["gw"] = model.HostAnswers{Good: true}
	wantLog(t, "a visitor's good answer is proof enough", f.rounds(m, 2), "gw up")
	if len(f.asked) != 0 {
		t.Errorf("sent requests although visitors told: %v", f.asked)
	}
}

// The forward address of a site whose Advanced Config proxies "location /"
// elsewhere or redirects may be a placeholder nothing listens on.
func TestHostMonitorTrustsVisitorsOverTheAddress(t *testing.T) {
	f, m := newFakeMonitor("custom", "moved", "visited")
	f.hosts[0].AdvancedConfig = "location / {\n  proxy_pass http://192.0.2.9:3000;\n}"
	f.hosts[1].AdvancedConfig = "return 301 https://new.example.com$request_uri;"
	f.up = map[string]bool{}
	f.answers["visited"] = workingNow
	wantLog(t, "all three work", f.rounds(m, 4), "custom up", "moved up", "visited up")

	f.answers["custom"] = failingNow
	f.answers["visited"] = model.HostAnswers{Good: true}
	wantLog(t, "until visitors get 502, or stop getting through", f.rounds(m, 3), "custom down:backend_gateway", "visited down:backend_connect")
	delete(f.answers, "custom")
	wantLog(t, "with nobody there it stays down", f.rounds(m, 3))
	f.answers["custom"] = workingNow
	wantLog(t, "and is back with the first good answers", f.rounds(m, 2), "custom up")
	f.answers["custom"] = failedEarlier
	wantLog(t, "failures that are over say nothing", f.rounds(m, 5))
	if len(f.asked) != 0 {
		t.Errorf("sent requests to a placeholder: %v", f.asked)
	}
}

func TestHostMonitorResumesAfterRestart(t *testing.T) {
	f, m := newFakeMonitor("dead", "gw", "back")
	since := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	f.outages = map[string]time.Time{"dead": since, "gw": since, "back": since, "deleted": since}
	f.up["dead"], f.answering["back"] = false, true
	wantLog(t, "nothing is announced again, only what is really back", f.rounds(m, 4), "back up", "deleted closed")
	down, _, _ := m.Down()
	if len(down) != 2 || !down[0].Since.Equal(since) || !down[1].Since.Equal(since) {
		t.Errorf("Down() = %+v", down)
	}
}

type memoryNotifyStore struct {
	notifyStore
	states   map[string]string
	sent     []model.RenderedMessage
	stateErr error
}

func (s *memoryNotifyStore) TablesExist(context.Context) (bool, error) { return true, nil }
func (s *memoryNotifyStore) GetState(_ context.Context, _, subject string) (string, error) {
	return s.states[subject], nil
}
func (s *memoryNotifyStore) SetState(_ context.Context, _, subject, _, state, _ string) error {
	if s.stateErr != nil {
		return s.stateErr
	}
	s.states[subject] = state
	return nil
}
func (s *memoryNotifyStore) SetSubjectLabel(context.Context, string, string, string) error {
	return nil
}
func (s *memoryNotifyStore) ChannelsForEvent(context.Context, string) ([]model.NotificationChannel, error) {
	return []model.NotificationChannel{{ID: "c"}}, nil
}
func (s *memoryNotifyStore) ChannelsForDigestEvent(context.Context, string) ([]model.NotificationChannel, error) {
	return nil, nil
}
func (s *memoryNotifyStore) Enqueue(_ context.Context, _, _ string, m model.RenderedMessage) error {
	s.sent = append(s.sent, m)
	return nil
}

func TestEmitTransitionsGroupsWhatChangesTogether(t *testing.T) {
	items := func(names ...string) (out []Transition) {
		for _, n := range names {
			out = append(out, Transition{Subject: n, Label: n + ".example.com", Detail: "192.0.2.1:80", Reason: model.HostDownConnect})
		}
		return out
	}
	store := &memoryNotifyStore{states: map[string]string{"d": stateFailing}}
	s := NewNotificationServiceWithStore(store)
	ctx := context.Background()

	if err := s.EmitTransitions(ctx, eventHostDown, true, items("a", "b", "d")); err != nil || len(store.sent) != 2 {
		t.Fatalf("two of three are news: %d messages, %v", len(store.sent), err)
	}
	if text := store.sent[0].Text; strings.Contains(text, model.HostDownConnect) {
		t.Errorf("a code instead of words: %q", text)
	}
	store.sent = nil
	if err := s.EmitTransitions(ctx, eventHostDown, true, items("a", "e", "f", "g", "h")); err != nil || len(store.sent) != 1 {
		t.Fatalf("four together are one message: %d, %v", len(store.sent), err)
	}
	if text := store.sent[0].Text; !strings.Contains(text, "e.example.com +3") || strings.Contains(text, "a.example.com") {
		t.Errorf("message: %q", text)
	}
	store.sent = nil
	if err := s.EmitTransitions(ctx, eventHostDown, false, items("a", "never-seen")); err != nil || len(store.sent) != 1 || store.sent[0].Event != eventHostRecovered {
		t.Errorf("recovery: %+v, %v", store.sent, err)
	}

	// The database goes away between the message and the record: said twice
	// rather than never.
	store.sent, store.stateErr = nil, errors.New("connection reset")
	many := items("p", "q", "r", "s")
	if err := s.EmitTransitions(ctx, eventHostDown, true, many); err == nil {
		t.Error("a failure to record was not reported")
	}
	store.stateErr = nil
	if err := s.EmitTransitions(ctx, eventHostDown, true, many); err != nil || len(store.sent) != 2 {
		t.Errorf("%d messages, %v, want the lost one again", len(store.sent), err)
	}
}
