package service

import (
	"context"
	"slices"
	"strings"
	"testing"
	"time"

	"nginx-proxy-guard/internal/model"
)

type fakeMonitorWorld struct {
	hosts            []model.ProxyHost
	muted, maint, up map[string]bool
	answers          map[string]model.HostAnswers
	servers          map[string][]model.UpstreamServer
	nginxDown        bool
	answering        map[string]bool
	asked            int
	outages          map[string]time.Time
	log              []string
}

func (f *fakeMonitorWorld) List(_ context.Context, page, _ int, _, _, _ string, _ model.ProxyHostListFilter) ([]model.ProxyHost, int, error) {
	if page > 1 {
		return nil, len(f.hosts), nil
	}
	return f.hosts, len(f.hosts), nil
}
func (f *fakeMonitorWorld) MutedHostIDs(context.Context) (map[string]bool, error) {
	return f.muted, nil
}
func (f *fakeMonitorWorld) Outages(context.Context) (map[string]time.Time, error) {
	return f.outages, nil
}
func (f *fakeMonitorWorld) RecentAnswers(context.Context) (map[string]model.HostAnswers, error) {
	return f.answers, nil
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
	f := &fakeMonitorWorld{muted: map[string]bool{}, maint: map[string]bool{}, answers: map[string]model.HostAnswers{}, up: map[string]bool{}, answering: map[string]bool{}, servers: map[string][]model.UpstreamServer{}}
	for _, id := range ids {
		f.hosts = append(f.hosts, model.ProxyHost{ID: id, Enabled: true, DomainNames: []string{id + ".example.com"}, ForwardScheme: "http", ForwardHost: id, ForwardPort: 80})
		f.up[id] = true
	}
	return f, NewHostMonitor(HostMonitorDeps{
		Hosts: f, Store: f, Notifier: f,
		Upstreams:   func(_ context.Context, id string) ([]model.UpstreamServer, error) { return f.servers[id], nil },
		Maintenance: func(context.Context) (map[string]bool, error) { return f.maint, nil },
		Dial:        func(_ context.Context, host string, _ int) bool { return f.up[host] },
		Ready:       func(context.Context) bool { return !f.nginxDown },
		Answers:     func(_ context.Context, _, _, host string, _ int) bool { f.asked++; return f.answering[host] },
	})
}

func (f *fakeMonitorWorld) rounds(m *HostMonitor, n int) []string {
	f.log = nil
	for range n {
		m.Tick(context.Background())
	}
	slices.Sort(f.log)
	return f.log
}

func wantLog(t *testing.T, step string, got []string, want ...string) {
	t.Helper()
	if !slices.Equal(got, want) {
		t.Errorf("%s: got %v, want %v", step, got, want)
	}
}

func TestHostMonitorAnnouncesOnceAndRecovers(t *testing.T) {
	f, m := newFakeMonitor("a", "b")
	wantLog(t, "start", f.rounds(m, 3), "a up", "b up")

	f.up["a"] = false
	wantLog(t, "two failures are not an outage", f.rounds(m, 2))
	wantLog(t, "the third is", f.rounds(m, 1), "a down:backend_connect")
	wantLog(t, "and is said once", f.rounds(m, 5))
	if down, monitoring := m.Down(); len(down) != 1 || down[0].Domain != "a.example.com" || !monitoring {
		t.Errorf("Down() = %+v, %v", down, monitoring)
	}

	f.up["a"] = true
	wantLog(t, "one success may be luck", f.rounds(m, 1))
	wantLog(t, "two are a recovery", f.rounds(m, 1), "a up")
	if down, _ := m.Down(); len(down) != 0 {
		t.Errorf("still down after the recovery: %+v", down)
	}
}

func TestHostMonitorLeavesOut(t *testing.T) {
	f, m := newFakeMonitor("a", "udp", "off")
	f.hosts[1].ProxyType, f.hosts[1].StreamProtocol = model.ProxyTypeStream, "udp"
	f.hosts[2].Enabled = false
	f.up["a"], f.up["udp"], f.up["off"] = false, false, false
	wantLog(t, "only a is watched", f.rounds(m, 4), "a down:backend_connect")

	f.muted["a"] = true
	wantLog(t, "muting closes without a recovery", f.rounds(m, 3), "a closed")
	f.muted["a"], f.maint["a"] = false, true
	wantLog(t, "maintenance is not an outage", f.rounds(m, 5))
}

func TestHostMonitorNginxDownSaysNothing(t *testing.T) {
	f, m := newFakeMonitor("a")
	f.up["a"], f.nginxDown = false, true
	wantLog(t, "nothing can be said", f.rounds(m, 5))
	if _, monitoring := m.Down(); monitoring {
		t.Error("claims to be monitoring")
	}
}

var allFailing = model.HostAnswers{Failing: true}

// The forward address of a site whose Advanced Config proxies "location /"
// elsewhere may be a placeholder nothing listens on.
func TestHostMonitorTrustsVisitorsOverTheAddress(t *testing.T) {
	f, m := newFakeMonitor("custom", "visited")
	f.hosts[0].AdvancedConfig = "location / {\n  proxy_pass http://192.0.2.9:3000;\n}"
	f.up["custom"], f.up["visited"] = false, false
	f.answers["visited"] = model.HostAnswers{Good: true, GoodJustNow: true}
	wantLog(t, "both sites work", f.rounds(m, 4), "custom up", "visited up")

	f.answers["custom"] = allFailing
	f.answers["visited"] = model.HostAnswers{Good: true}
	wantLog(t, "until visitors get 502, or stop getting through", f.rounds(m, 3), "custom down:backend_gateway", "visited down:backend_connect")
	delete(f.answers, "custom")
	wantLog(t, "with nobody there it stays down", f.rounds(m, 3))
	f.answers["custom"] = model.HostAnswers{Good: true, GoodJustNow: true}
	wantLog(t, "and is back with the first good answers", f.rounds(m, 2), "custom up")
}

func TestHostMonitorBackends(t *testing.T) {
	f, m := newFakeMonitor("lb", "gw")
	f.servers["lb"] = []model.UpstreamServer{{Address: "s1", Port: 1}, {Address: "s2", Port: 2}, {Address: "s3", Port: 3, IsDown: true}}
	f.up["s2"], f.answers["gw"] = true, allFailing
	wantLog(t, "one server is enough; all 502 is down", f.rounds(m, 3), "gw down:backend_gateway", "lb up")
	f.up["s2"], f.up["s3"] = false, true
	wantLog(t, "a server switched off does not count", f.rounds(m, 3), "lb down:backend_connect")
}

func TestHostMonitorGatewayOutageNeedsProofToEnd(t *testing.T) {
	f, m := newFakeMonitor("gw")
	f.answers["gw"] = allFailing
	wantLog(t, "all 502", f.rounds(m, 3), "gw down:backend_gateway")

	delete(f.answers, "gw")
	wantLog(t, "no visitors: a request still gets no answer", f.rounds(m, 5))
	f.answering["gw"] = true
	wantLog(t, "and now it does", f.rounds(m, 2), "gw up")

	f.answers["gw"], f.answering["gw"] = allFailing, false
	wantLog(t, "down again", f.rounds(m, 3), "gw down:backend_gateway")
	f.asked = 0
	f.answers["gw"] = model.HostAnswers{Good: true}
	wantLog(t, "a visitor's good answer is proof enough", f.rounds(m, 2), "gw up")
	if f.asked != 0 {
		t.Errorf("sent %d requests although visitors told", f.asked)
	}
}

func TestHostMonitorResumesAfterRestart(t *testing.T) {
	f, m := newFakeMonitor("dead", "gw", "back")
	since := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	f.outages = map[string]time.Time{"dead": since, "gw": since, "back": since, "deleted": since}
	f.up["dead"], f.answering["back"] = false, true
	wantLog(t, "nothing is announced again, only what is really back", f.rounds(m, 4), "back up")
	down, _ := m.Down()
	if len(down) != 2 || !down[0].Since.Equal(since) || !down[1].Since.Equal(since) {
		t.Errorf("Down() = %+v", down)
	}
}

type memoryNotifyStore struct {
	notifyStore
	states map[string]string
	sent   []model.RenderedMessage
}

func (s *memoryNotifyStore) TablesExist(context.Context) (bool, error) { return true, nil }
func (s *memoryNotifyStore) GetState(_ context.Context, _, subject string) (string, error) {
	return s.states[subject], nil
}
func (s *memoryNotifyStore) SetState(_ context.Context, _, subject, _, state, _ string) error {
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
	store.sent = nil
	if err := s.EmitTransitions(ctx, eventHostDown, true, items("a", "e", "f", "g", "h")); err != nil || len(store.sent) != 1 {
		t.Fatalf("four together are one message: %d, %v", len(store.sent), err)
	}
	if text := store.sent[0].Text; !strings.Contains(text, "e.example.com +3") || strings.Contains(text, "a.example.com") || strings.Contains(text, model.HostDownConnect) {
		t.Errorf("message: %q", text)
	}
	store.sent = nil
	if err := s.EmitTransitions(ctx, eventHostDown, false, items("a", "never-seen")); err != nil || len(store.sent) != 1 || store.sent[0].Event != eventHostRecovered {
		t.Errorf("recovery: %+v, %v", store.sent, err)
	}
}
