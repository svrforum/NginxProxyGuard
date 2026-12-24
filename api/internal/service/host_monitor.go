package service

import (
	"context"
	"fmt"
	"log"
	"net"
	"sort"
	"strconv"
	"sync"
	"time"

	"nginx-proxy-guard/internal/model"
	"nginx-proxy-guard/internal/nginx"
)

const (
	eventHostDown      = "host.down"
	eventHostRecovered = "host.recovered"

	// One check a minute: three in a row say down, two say up again. A restart
	// of an app or a lost packet stays below that.
	HostMonitorInterval = time.Minute
	hostDownAfter       = 3
	hostUpAfter         = 2

	hostMonitorParallel = 8
)

type hostMonitorHosts interface {
	List(ctx context.Context, page, perPage int, search, sortBy, sortOrder string, filter model.ProxyHostListFilter) ([]model.ProxyHost, int, error)
}

type hostMonitorStore interface {
	MutedHostIDs(ctx context.Context) (map[string]bool, error)
	RecentAnswers(ctx context.Context) (map[string]model.HostAnswers, error)
	Outages(ctx context.Context) (map[string]time.Time, error)
}

type hostMonitorNotifier interface {
	EmitTransitions(ctx context.Context, eventKey string, failing bool, items []Transition) error
	ResolveQuietly(ctx context.Context, eventKey, subject string) error
}

// HostMonitor connects to the backend of every host once a minute and tells the
// notification channels when one stops answering and when it is back. It only
// opens a TCP connection: a request a minute would fill the backend's own log.
// The one exception is a host that accepts connections but answered nothing but
// 502 or 504: without visitors only a request can tell that it is back.
type HostMonitor struct {
	hosts       hostMonitorHosts
	store       hostMonitorStore
	upstreams   func(ctx context.Context, hostID string) ([]model.UpstreamServer, error)
	maintenance func(ctx context.Context) (map[string]bool, error)
	notifier    hostMonitorNotifier
	// dial reports whether the backend accepts a connection the way nginx makes
	// one; ready whether nginx runs, without which nothing can be said.
	dial  func(ctx context.Context, host string, port int) bool
	ready func(ctx context.Context) bool
	// answers reports whether an HTTP request gets anything but a 502 or 504.
	answers func(ctx context.Context, scheme, domain, host string, port int) bool

	mu     sync.RWMutex
	states map[string]*hostState
	rounds int
}

type hostState struct {
	domain, backend string
	fails, oks      int
	settled, down   bool
	reason          string
	since           time.Time // of the first failed check
	announced       bool      // the notifier took the current state
	recovered       bool      // up after an outage, not since the start
}

// HostMonitorDeps are what the monitor needs from the rest of the API.
type HostMonitorDeps struct {
	Hosts       hostMonitorHosts
	Store       hostMonitorStore
	Upstreams   func(ctx context.Context, hostID string) ([]model.UpstreamServer, error)
	Maintenance func(ctx context.Context) (map[string]bool, error)
	Notifier    hostMonitorNotifier
	Dial        func(ctx context.Context, host string, port int) bool
	Ready       func(ctx context.Context) bool
	Answers     func(ctx context.Context, scheme, domain, host string, port int) bool
}

func NewHostMonitor(d HostMonitorDeps) *HostMonitor {
	return &HostMonitor{
		hosts: d.Hosts, store: d.Store, upstreams: d.Upstreams, maintenance: d.Maintenance,
		notifier: d.Notifier, dial: d.Dial, ready: d.Ready, answers: d.Answers, states: map[string]*hostState{},
	}
}

// Tick runs one round of checks.
func (m *HostMonitor) Tick(ctx context.Context) {
	if !m.ready(ctx) {
		return // every backend behind nginx's network would look down
	}
	watched, err := m.watchedHosts(ctx)
	if err != nil {
		log.Printf("[HostMonitor] Skipped a round: %v", err)
		return
	}
	answers, err := m.store.RecentAnswers(ctx)
	if err != nil {
		log.Printf("[HostMonitor] Skipped a round: %v", err)
		return
	}
	if err := m.resume(ctx, watched); err != nil {
		log.Printf("[HostMonitor] Skipped a round: %v", err)
		return
	}
	up := m.connectAll(ctx, watched)
	for id, a := range answers {
		// Visitors get through, whatever the connection test says: the Advanced
		// Config may send them somewhere else.
		up[id] = up[id] || a.GoodJustNow
	}
	stillFailing := map[string]bool{}
	for id, w := range m.unconfirmed(watched, up, answers) {
		stillFailing[id] = !m.anyAnswers(ctx, w)
	}
	if ctx.Err() != nil {
		return
	}

	now := time.Now()
	m.mu.Lock()
	dropped := []string{}
	for id, s := range m.states {
		if _, ok := watched[id]; !ok {
			if s.down {
				dropped = append(dropped, id)
			}
			delete(m.states, id)
		}
	}
	for id, w := range watched {
		s := m.states[id]
		if s == nil {
			s = &hostState{}
			m.states[id] = s
		}
		s.domain, s.backend = w.domain, w.backend
		reason := ""
		if !up[id] {
			reason = model.HostDownConnect
		} else if answers[id].Failing || stillFailing[id] {
			reason = model.HostDownGateway
		}
		s.record(reason, now)
	}
	m.rounds++
	down, back := m.pending(true), m.pending(false)
	m.mu.Unlock()

	// Switched off, muted or put into maintenance: no longer down, and not back either.
	for _, id := range dropped {
		if err := m.notifier.ResolveQuietly(ctx, eventHostDown, id); err != nil {
			log.Printf("[HostMonitor] Could not close the failure of host %s: %v", id, err)
		}
	}
	m.announce(ctx, true, down)
	m.announce(ctx, false, back)
}

// resume takes over the outages announced before a restart, so that they keep
// their start and are not taken for new ones, nor for over without a look.
func (m *HostMonitor) resume(ctx context.Context, watched map[string]watchedHost) error {
	m.mu.RLock()
	started := m.rounds > 0
	m.mu.RUnlock()
	if started {
		return nil
	}
	outages, err := m.store.Outages(ctx)
	if err != nil {
		return err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	for id, since := range outages {
		if _, ok := watched[id]; ok {
			m.states[id] = &hostState{fails: hostDownAfter, settled: true, down: true, announced: true, since: since}
		}
	}
	return nil
}

// unconfirmed returns the hosts that are down although their backend accepts
// connections, and that no visitor has reached since.
func (m *HostMonitor) unconfirmed(watched map[string]watchedHost, up map[string]bool, answers map[string]model.HostAnswers) map[string]watchedHost {
	m.mu.RLock()
	defer m.mu.RUnlock()
	out := map[string]watchedHost{}
	for id, w := range watched {
		s := m.states[id]
		if s == nil || !s.down || s.reason == model.HostDownConnect || !up[id] || answers[id].Good || w.scheme == "" {
			continue
		}
		out[id] = w
	}
	return out
}

func (m *HostMonitor) anyAnswers(ctx context.Context, w watchedHost) bool {
	for _, target := range w.targets {
		host, portText, _ := net.SplitHostPort(target)
		port, _ := strconv.Atoi(portText)
		if m.answers(ctx, w.scheme, w.domain, host, port) {
			return true
		}
	}
	return false
}

func (s *hostState) record(reason string, now time.Time) {
	if reason == "" {
		s.fails, s.oks = 0, s.oks+1
		if s.oks >= hostUpAfter && (!s.settled || s.down) {
			s.recovered = s.down
			s.settled, s.down, s.announced, s.reason = true, false, false, ""
		}
		return
	}
	if s.fails == 0 && !s.down {
		s.since = now
	}
	s.fails, s.oks = s.fails+1, 0
	if s.down {
		s.reason = reason
	} else if s.fails >= hostDownAfter {
		s.settled, s.down, s.announced, s.reason = true, true, false, reason
	}
}

// pending returns the settled states the notifier has not taken yet. The
// caller holds the lock.
func (m *HostMonitor) pending(down bool) []Transition {
	var items []Transition
	for id, s := range m.states {
		if s.settled && !s.announced && s.down == down {
			items = append(items, Transition{Subject: id, Label: s.domain, Detail: s.backend, Reason: s.reason})
		}
	}
	sort.Slice(items, func(i, j int) bool { return items[i].Label < items[j].Label })
	return items
}

func (m *HostMonitor) announce(ctx context.Context, down bool, items []Transition) {
	if len(items) == 0 {
		return
	}
	// The notifier compares with what it recorded, so a host that was already
	// down before a restart is not announced twice, and its recovery is.
	if err := m.notifier.EmitTransitions(ctx, eventHostDown, down, items); err != nil {
		log.Printf("[HostMonitor] Could not record %d host state(s), trying again next round: %v", len(items), err)
		return
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, it := range items {
		s := m.states[it.Subject]
		if s == nil || s.down != down {
			continue
		}
		s.announced = true
		if down {
			log.Printf("[HostMonitor] %s does not answer (%s, %s)", it.Label, it.Detail, it.Reason)
		} else if s.recovered {
			log.Printf("[HostMonitor] %s answers again (%s)", it.Label, it.Detail)
		}
	}
}

type watchedHost struct {
	domain  string
	backend string // what a message calls the targets
	scheme  string // http or https; empty for a stream
	// host:port; one that answers is enough. None when the Advanced Config
	// replaces "location /": the forward address may then be a placeholder,
	// and only the visitors' answers count.
	targets []string
}

func (m *HostMonitor) watchedHosts(ctx context.Context) (map[string]watchedHost, error) {
	muted, err := m.store.MutedHostIDs(ctx)
	if err != nil {
		return nil, err
	}
	maintenance, err := m.maintenance(ctx)
	if err != nil {
		return nil, err
	}
	watched := map[string]watchedHost{}
	for page := 1; ; page++ {
		hosts, total, err := m.hosts.List(ctx, page, 200, "", "", "", model.ProxyHostListFilter{})
		if err != nil {
			return nil, err
		}
		for i := range hosts {
			h := &hosts[i]
			if !h.Enabled || muted[h.ID] || maintenance[h.ID] || len(h.DomainNames) == 0 {
				continue
			}
			if h.IsStream() && model.NormalizeStreamProtocol(h.StreamProtocol) != model.StreamProtocolTCP {
				continue // UDP has no connection to open
			}
			w := watchedHost{domain: h.DomainNames[0]}
			if !h.IsStream() {
				w.scheme = h.ForwardScheme
			}
			servers, err := m.upstreams(ctx, h.ID)
			if err != nil {
				return nil, err
			}
			for _, s := range servers {
				if !s.IsDown {
					w.targets = append(w.targets, net.JoinHostPort(model.NormalizeForwardHost(s.Address), strconv.Itoa(s.Port)))
				}
			}
			if len(w.targets) == 0 {
				w.targets = []string{net.JoinHostPort(model.NormalizeForwardHost(h.ForwardHost), strconv.Itoa(h.ForwardPort))}
			}
			if w.backend = w.targets[0]; len(w.targets) > 1 {
				w.backend = fmt.Sprintf("%s +%d", w.targets[0], len(w.targets)-1)
			}
			if !h.IsStream() && nginx.HasCustomLocationRootInConfig(h.AdvancedConfig) {
				w.targets = nil
			}
			watched[h.ID] = w
		}
		if len(hosts) == 0 || page*200 >= total {
			return watched, nil
		}
	}
}

// connectAll tries every distinct backend once and says which hosts have one
// that answers.
func (m *HostMonitor) connectAll(ctx context.Context, watched map[string]watchedHost) map[string]bool {
	answers := map[string]bool{}
	var mu sync.Mutex
	var wg sync.WaitGroup
	slots := make(chan struct{}, hostMonitorParallel)
	for _, w := range watched {
		for _, target := range w.targets {
			mu.Lock()
			_, seen := answers[target]
			if !seen {
				answers[target] = false
			}
			mu.Unlock()
			if seen {
				continue
			}
			wg.Add(1)
			slots <- struct{}{}
			go func() {
				defer func() { <-slots; wg.Done() }()
				host, portText, _ := net.SplitHostPort(target)
				port, _ := strconv.Atoi(portText)
				if m.dial(ctx, host, port) {
					mu.Lock()
					answers[target] = true
					mu.Unlock()
				}
			}()
		}
	}
	wg.Wait()

	up := map[string]bool{}
	for id, w := range watched {
		up[id] = len(w.targets) == 0
		for _, target := range w.targets {
			up[id] = up[id] || answers[target]
		}
	}
	return up
}

// Status returns what is known about one host.
func (m *HostMonitor) Status(hostID string) model.HostMonitor {
	out := model.HostMonitor{ProxyHostID: hostID}
	if m == nil {
		return out
	}
	m.mu.RLock()
	defer m.mu.RUnlock()
	if s := m.states[hostID]; s != nil && s.settled {
		out.Watched, out.Down, out.Reason = true, s.down, s.reason
		if s.down {
			since := s.since
			out.Since = &since
		}
	}
	return out
}

// Down returns the hosts that do not answer, the longest first, and whether
// the monitor has watched long enough to say so.
func (m *HostMonitor) Down() (hosts []model.DownHost, monitoring bool) {
	hosts = []model.DownHost{}
	if m == nil {
		return hosts, false
	}
	m.mu.RLock()
	defer m.mu.RUnlock()
	for id, s := range m.states {
		if s.settled && s.down {
			hosts = append(hosts, model.DownHost{ProxyHostID: id, Domain: s.domain, Backend: s.backend, Reason: s.reason, Since: s.since})
		}
	}
	sort.Slice(hosts, func(i, j int) bool { return hosts[i].Since.Before(hosts[j].Since) })
	return hosts, m.rounds >= hostDownAfter
}
