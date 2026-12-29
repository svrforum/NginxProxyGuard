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

	// proxySubject is what an outage of nginx itself is recorded under.
	proxySubject = "nginx"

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
	WatchedHostIDs(ctx context.Context) (map[string]bool, error)
	RecentAnswers(ctx context.Context) (map[string]model.HostAnswers, error)
	Outages(ctx context.Context) (map[string]time.Time, error)
}

type hostMonitorNotifier interface {
	EmitTransitions(ctx context.Context, eventKey string, failing bool, items []Transition) error
	ResolveQuietly(ctx context.Context, eventKey, subject string) error
}

// HostMonitorDeps are what the monitor needs from the rest of the API.
type HostMonitorDeps struct {
	Hosts     hostMonitorHosts
	Store     hostMonitorStore
	Notifier  hostMonitorNotifier
	Upstreams func(ctx context.Context, hostID string) (*model.Upstream, error)
	// ProxyRuns reports whether nginx runs; known is false when nobody can say.
	ProxyRuns func(ctx context.Context) (runs, known bool)
	// Dial reports whether the backend accepts a connection the way nginx makes one.
	Dial func(ctx context.Context, host string, port int) bool
	// Answers reports whether a request for the site gets anything but a 502 or
	// 504 from the backend.
	Answers func(ctx context.Context, scheme, domain, host string, port int) bool
}

// HostMonitor connects to the backend of every host once a minute and tells the
// notification channels when one stops answering and when it is back. It only
// opens a connection: a request a minute would fill the backend's own log. What
// visitors get outranks that test, both ways; only when their answers were all
// failures and do not say whether that is still so, one request is sent.
type HostMonitor struct {
	d HostMonitorDeps

	mu        sync.RWMutex
	states    map[string]*hostState
	proxy     hostState
	rounds    int
	lastRound time.Time
	blind     bool // nobody could say whether nginx runs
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

func NewHostMonitor(d HostMonitorDeps) *HostMonitor {
	return &HostMonitor{d: d, states: map[string]*hostState{}, proxy: hostState{domain: proxySubject}}
}

// Tick runs one round of checks.
func (m *HostMonitor) Tick(ctx context.Context) {
	if err := m.resume(ctx); err != nil {
		log.Printf("[HostMonitor] Skipped a round: %v", err)
		return
	}
	if !m.checkProxy(ctx) {
		return // every backend would look down from an nginx that is not there
	}
	watched, err := m.watchedHosts(ctx)
	if err != nil {
		log.Printf("[HostMonitor] Skipped a round: %v", err)
		return
	}
	answers, err := m.d.Store.RecentAnswers(ctx)
	if err != nil {
		log.Printf("[HostMonitor] Skipped a round: %v", err)
		return
	}
	connects := m.connectAll(ctx, watched)
	asked := m.askAll(ctx, m.doubtful(watched, connects, answers))
	if ctx.Err() != nil {
		log.Printf("[HostMonitor] Gave up on a round that took too long (%d hosts)", len(watched))
		return
	}

	now := time.Now()
	m.mu.Lock()
	var dropped []string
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
		a := answers[id]
		answered, wasAsked := asked[id]
		if w.placeholder && !a.Good && !failingForSure(a) && (a.Failing || s.down) {
			continue // there is no backend to ask, and nothing else says how it is now
		}
		switch {
		case !connects[id] && !a.GoodJustNow:
			s.record(model.HostDownConnect, now)
		case failingForSure(a) || wasAsked && !answered:
			s.record(model.HostDownGateway, now)
		default:
			s.record("", now)
		}
	}
	m.rounds++
	m.lastRound = now
	down, back := m.pending(true), m.pending(false)
	m.mu.Unlock()

	// Switched off or put into maintenance: no longer down, and not back either.
	for _, id := range dropped {
		if err := m.d.Notifier.ResolveQuietly(ctx, eventHostDown, id); err != nil {
			log.Printf("[HostMonitor] Could not close the failure of host %s: %v", id, err)
		}
	}
	m.announce(ctx, true, down)
	m.announce(ctx, false, back)
}

// failingForSure: visitors get nothing but 502 and 504 right now. A host whose
// log rules leave requests out may store its failures only.
func failingForSure(a model.HostAnswers) bool {
	return a.Failing && a.FailingJustNow && !a.Partial
}

// checkProxy records whether nginx runs and reports whether hosts can be
// checked.
func (m *HostMonitor) checkProxy(ctx context.Context) bool {
	runs, known := m.d.ProxyRuns(ctx)
	m.mu.Lock()
	if m.blind != !known {
		m.blind = !known
		if m.blind {
			log.Printf("[HostMonitor] Docker does not say whether nginx runs; hosts are not checked until it does")
		} else {
			log.Printf("[HostMonitor] Checking hosts again")
		}
	}
	if !known {
		m.mu.Unlock()
		return false
	}
	reason := ""
	if !runs {
		reason = model.HostDownProxy
	}
	m.proxy.record(reason, time.Now())
	var items []Transition
	down := m.proxy.down
	if m.proxy.settled && !m.proxy.announced {
		items = []Transition{{Subject: proxySubject, Label: proxySubject, Reason: m.proxy.reason}}
	}
	m.mu.Unlock()
	m.announce(ctx, down, items)
	return runs
}

// resume takes over the outages announced before a restart, so that they keep
// their start and are not taken for new ones, nor for over without a look.
func (m *HostMonitor) resume(ctx context.Context) error {
	m.mu.RLock()
	started := m.rounds > 0 || m.proxy.fails+m.proxy.oks > 0 || len(m.states) > 0
	m.mu.RUnlock()
	if started {
		return nil
	}
	outages, err := m.d.Store.Outages(ctx)
	if err != nil {
		return err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	for subject, since := range outages {
		s := hostState{fails: hostDownAfter, settled: true, down: true, announced: true, since: since}
		if subject == proxySubject {
			s.domain, s.reason = proxySubject, model.HostDownProxy
			m.proxy = s
		} else {
			m.states[subject] = &s
		}
	}
	return nil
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
	if err := m.d.Notifier.EmitTransitions(ctx, eventHostDown, down, items); err != nil {
		log.Printf("[HostMonitor] Could not record %d host state(s), trying again next round: %v", len(items), err)
		return
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, it := range items {
		s := m.states[it.Subject]
		if it.Subject == proxySubject {
			s = &m.proxy
		}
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
	domain      string
	probeDomain string // the name an HTTP check sends; domain is the one messages show
	backend     string // what a message calls the targets
	scheme      string // http or https; empty for a TCP host
	// host:port; one that answers is enough
	targets []string
	// placeholder: the Advanced Config answers visitors itself or sends them
	// elsewhere, so the targets are not tried and only their answers count.
	placeholder bool
}

func (m *HostMonitor) watchedHosts(ctx context.Context) (map[string]watchedHost, error) {
	ids, err := m.d.Store.WatchedHostIDs(ctx)
	if err != nil {
		return nil, err
	}
	watched := map[string]watchedHost{}
	for page := 1; ; page++ {
		hosts, total, err := m.d.Hosts.List(ctx, page, 200, "", "", "", model.ProxyHostListFilter{})
		if err != nil {
			return nil, err
		}
		for i := range hosts {
			h := &hosts[i]
			if !ids[h.ID] || len(h.DomainNames) == 0 {
				continue
			}
			if h.IsStream() && model.NormalizeStreamProtocol(h.StreamProtocol) != model.StreamProtocolTCP {
				continue // UDP has no connection to open
			}
			w := watchedHost{domain: h.DomainNames[0]}
			if !h.IsStream() {
				w.probeDomain = h.ProbeDomain()
				w.scheme = h.ForwardScheme
				w.placeholder = nginx.AdvancedConfigReplacesBackend(h.AdvancedConfig)
			}
			upstream, err := m.d.Upstreams(ctx, h.ID)
			if err != nil {
				return nil, err
			}
			if upstream != nil {
				for _, s := range upstream.Servers {
					if !s.IsDown {
						w.targets = append(w.targets, net.JoinHostPort(model.NormalizeForwardHost(s.Address), strconv.Itoa(s.Port)))
					}
				}
				if len(w.targets) > 0 && w.scheme != "" && upstream.Scheme != "" {
					w.scheme = upstream.Scheme
				}
			}
			if len(w.targets) == 0 {
				w.targets = []string{net.JoinHostPort(model.NormalizeForwardHost(h.ForwardHost), strconv.Itoa(h.ForwardPort))}
			}
			if w.backend = w.targets[0]; len(w.targets) > 1 {
				w.backend = fmt.Sprintf("%s +%d", w.targets[0], len(w.targets)-1)
			}
			watched[h.ID] = w
		}
		if len(hosts) == 0 || page*200 >= total {
			return watched, nil
		}
	}
}

// connectAll tries every distinct backend once and says which hosts have one
// that accepts a connection. A placeholder is not tried and counts as one.
func (m *HostMonitor) connectAll(ctx context.Context, watched map[string]watchedHost) map[string]bool {
	var checks []probe
	for _, w := range watched {
		if !w.placeholder {
			for _, target := range w.targets {
				checks = append(checks, probe{target: target})
			}
		}
	}
	accepts := runProbes(checks, func(p probe) bool {
		host, port := splitTarget(p.target)
		return m.d.Dial(ctx, host, port)
	})
	out := map[string]bool{}
	for id, w := range watched {
		out[id] = w.placeholder
		for _, target := range w.targets {
			out[id] = out[id] || accepts[probe{target: target}]
		}
	}
	return out
}

// doubtful returns the hosts whose backend accepts connections while the
// visitors' answers leave open whether it works: failures that are over a
// moment ago or are only part of the story, or an outage nobody visited since.
func (m *HostMonitor) doubtful(watched map[string]watchedHost, connects map[string]bool, answers map[string]model.HostAnswers) map[string]watchedHost {
	m.mu.RLock()
	defer m.mu.RUnlock()
	out := map[string]watchedHost{}
	for id, w := range watched {
		a, s := answers[id], m.states[id]
		if w.scheme == "" || w.placeholder || !connects[id] || a.Good || failingForSure(a) {
			continue
		}
		if a.Failing || s != nil && s.down && s.reason != model.HostDownConnect {
			out[id] = w
		}
	}
	return out
}

// askAll sends one request to the backends of the given hosts and says which
// hosts got an answer.
func (m *HostMonitor) askAll(ctx context.Context, hosts map[string]watchedHost) map[string]bool {
	var checks []probe
	for _, w := range hosts {
		for _, target := range w.targets {
			checks = append(checks, probe{w.scheme, w.probeDomain, target})
		}
	}
	works := runProbes(checks, func(p probe) bool {
		host, port := splitTarget(p.target)
		return m.d.Answers(ctx, p.scheme, p.domain, host, port)
	})
	out := map[string]bool{}
	for id, w := range hosts {
		out[id] = false
		for _, target := range w.targets {
			out[id] = out[id] || works[probe{w.scheme, w.probeDomain, target}]
		}
	}
	return out
}

type probe struct{ scheme, domain, target string }

// runProbes runs each distinct probe once, a few at a time.
func runProbes(probes []probe, run func(probe) bool) map[probe]bool {
	results := make(map[probe]bool, len(probes))
	var mu sync.Mutex
	var wg sync.WaitGroup
	slots := make(chan struct{}, hostMonitorParallel)
	for _, p := range probes {
		mu.Lock()
		_, seen := results[p]
		if !seen {
			results[p] = false
		}
		mu.Unlock()
		if seen {
			continue
		}
		wg.Add(1)
		slots <- struct{}{}
		go func() {
			defer func() { <-slots; wg.Done() }()
			if run(p) {
				mu.Lock()
				results[p] = true
				mu.Unlock()
			}
		}()
	}
	wg.Wait()
	return results
}

func splitTarget(target string) (host string, port int) {
	host, portText, _ := net.SplitHostPort(target)
	port, _ = strconv.Atoi(portText)
	return host, port
}

// Status returns what is known about one host.
func (m *HostMonitor) Status(hostID string) model.HostMonitor {
	out := model.HostMonitor{ProxyHostID: hostID}
	if m == nil {
		return out
	}
	m.mu.RLock()
	defer m.mu.RUnlock()
	if s := m.states[hostID]; s != nil && s.settled && m.fresh() {
		out.Watched, out.Down, out.Reason = true, s.down, s.reason
		if s.down {
			since := s.since
			out.Since = &since
		}
	}
	return out
}

// Down returns the hosts that do not answer, the longest first, whether that is
// known at present, and since when nginx itself does not run.
func (m *HostMonitor) Down() (hosts []model.DownHost, monitoring bool, proxyDown *time.Time) {
	hosts = []model.DownHost{}
	if m == nil {
		return hosts, false, nil
	}
	m.mu.RLock()
	defer m.mu.RUnlock()
	if m.proxy.down {
		since := m.proxy.since
		return hosts, false, &since
	}
	if !m.fresh() {
		return hosts, false, nil
	}
	for id, s := range m.states {
		if s.settled && s.down {
			hosts = append(hosts, model.DownHost{ProxyHostID: id, Domain: s.domain, Backend: s.backend, Reason: s.reason, Since: s.since})
		}
	}
	sort.Slice(hosts, func(i, j int) bool { return hosts[i].Since.Before(hosts[j].Since) })
	return hosts, m.rounds >= hostDownAfter, nil
}

// fresh reports whether the last round is recent enough to speak of the
// present. The caller holds the lock.
func (m *HostMonitor) fresh() bool {
	return time.Since(m.lastRound) < 5*HostMonitorInterval
}
