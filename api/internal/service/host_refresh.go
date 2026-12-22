package service

import (
	"context"
	"errors"
	"log"
	"sync"
	"sync/atomic"
	"time"

	"nginx-proxy-guard/internal/model"
	"nginx-proxy-guard/internal/nginx"
)

// hostRefreshDelay is how long a refresh waits for more requests before it
// renders. An attack brings bans in bursts, and one nginx -t and reload can
// carry all of them.
var hostRefreshDelay = time.Second

// hostRefreshTimeout bounds one refresh. It covers every host in one nginx -t,
// so it does not grow with the number of hosts the way a test per host did.
const hostRefreshTimeout = 5 * time.Minute

// A refresh that failed for a passing reason (nginx restarting, a database
// error) is tried again, first after hostRefreshRetryMin and then after
// twice as long each time. Nothing else would: the ban is already in the database, or
// already gone from it.
var (
	hostRefreshRetryMin = 5 * time.Second
	hostRefreshRetryMax = 5 * time.Minute
)

// hostSet names proxy hosts: every enabled one, or those in ids.
type hostSet struct {
	all bool
	ids map[string]struct{}
}

func (h *hostSet) add(id string) {
	if id == "" {
		h.all = true
		return
	}
	if h.ids == nil {
		h.ids = make(map[string]struct{})
	}
	h.ids[id] = struct{}{}
}

func (h *hostSet) empty() bool { return !h.all && len(h.ids) == 0 }

// hostRefreshQueue collects the hosts whose config must be rendered again.
// The zero value is ready for use.
type hostRefreshQueue struct {
	mu      sync.Mutex
	pending hostSet
	running bool
	retry   time.Duration // the wait before the last retry, 0 after a success

	// seq counts the requested changes. A render that began before a change
	// and is written after it holds the older ban list (watchRender).
	seq atomic.Uint64
}

// RequestHostRefresh renders a host's config again in the background, or every
// enabled host's when hostID is "", and reloads nginx. Every change to the ban
// list goes through here, after it is in the database.
//
// One worker does the rendering. With a goroutine per ban, one that read the
// list early could write its config last, and the newer ban was gone from
// nginx until something else saved the host.
func (s *ProxyHostService) RequestHostRefresh(hostID string) {
	s.hostRefresh.seq.Add(1)
	var h hostSet
	h.add(hostID)
	s.enqueueHostRefresh(h)
}

// watchRender returns a function to call once the config whose data is about
// to be read has been written. If a refresh was requested in between, the
// config may lack that change, and the host is rendered again.
func (s *ProxyHostService) watchRender(hostID string) func() {
	seq := s.hostRefresh.seq.Load()
	return func() {
		if s.hostRefresh.seq.Load() != seq {
			var h hostSet
			h.add(hostID)
			s.enqueueHostRefresh(h)
		}
	}
}

func (s *ProxyHostService) enqueueHostRefresh(h hostSet) {
	q := &s.hostRefresh
	q.mu.Lock()
	defer q.mu.Unlock()
	q.pending.all = q.pending.all || h.all
	for id := range h.ids {
		q.pending.add(id)
	}
	if !q.running && !q.pending.empty() {
		q.running = true
		go s.runHostRefresh()
	}
}

// runHostRefresh works the queue until it is empty.
func (s *ProxyHostService) runHostRefresh() {
	q := &s.hostRefresh
	for {
		time.Sleep(hostRefreshDelay)

		q.mu.Lock()
		hosts := q.pending
		q.pending = hostSet{}
		if hosts.empty() {
			q.running = false
			q.mu.Unlock()
			return
		}
		q.mu.Unlock()

		failed := s.refreshHosts(hosts)

		q.mu.Lock()
		if failed.empty() {
			q.retry = 0
		} else {
			q.retry = min(max(q.retry*2, hostRefreshRetryMin), hostRefreshRetryMax)
			time.AfterFunc(q.retry, func() { s.enqueueHostRefresh(failed) })
		}
		q.mu.Unlock()
	}
}

// refreshHosts renders the hosts again and reloads nginx. It returns the ones
// to try again. A host whose own config nginx refuses is not among them: only
// a change to that host helps, and saving one renders it.
func (s *ProxyHostService) refreshHosts(hosts hostSet) (failed hostSet) {
	// A panic here would take the API down, and leave the queue marked running.
	defer func() {
		if r := recover(); r != nil {
			log.Printf("[HostRefresh] panic while regenerating host configs: %v", r)
		}
	}()
	ctx, cancel := context.WithTimeout(context.Background(), hostRefreshTimeout)
	defer cancel()

	var rendered []model.ProxyHost // by the last build
	refused := make(map[string]bool)
	// Run under the nginx lock, so that a host that was saved, disabled or
	// deleted a moment ago is read as it is now, and not written back.
	build := func(ctx context.Context) []nginx.HostConfigRender {
		failed, rendered = hostSet{}, nil
		var renders []nginx.HostConfigRender
		current, err := s.hostsToRefresh(ctx, hosts)
		if err != nil {
			log.Printf("[HostRefresh] cannot read the proxy hosts, trying again later: %v", err)
			failed = hosts
			return nil
		}
		for i := range current {
			host := &current[i]
			if refused[host.ID] {
				continue
			}
			render, err := s.buildHostRender(ctx, host)
			if err != nil {
				log.Printf("[HostRefresh] cannot load the settings of host %s, trying again later: %v", host.ID, err)
				failed.add(host.ID)
				continue
			}
			renders = append(renders, render)
			rendered = append(rendered, *host)
		}
		return renders
	}

	for {
		err := s.nginx.RegenerateConfigsAtomicFunc(ctx, build, true)
		if err == nil {
			return failed
		}
		if errors.Is(err, nginx.ErrReloadRejected) {
			log.Printf("[HostRefresh] the ban or filter list change is written, but nginx refused to load it, trying again later: %v", err)
			return hosts
		}
		// One host nginx refuses must not keep the change from the others.
		bad := findHostByConfigError(rendered, err.Error())
		if bad == nil {
			log.Printf("[HostRefresh] the ban or filter list change is NOT applied to nginx yet, trying again later: %v", err)
			return hosts
		}
		log.Printf("[HostRefresh] nginx refuses the config of host %s, which keeps its previous one (without the latest bans) until the host is fixed: %v", bad.ID, err)
		refused[bad.ID] = true
	}
}

// hostsToRefresh returns the enabled hosts of the set as the database has them,
// and drops their cached ban lists: a render that read the list just before the
// change may have cached the old one just after it.
func (s *ProxyHostService) hostsToRefresh(ctx context.Context, set hostSet) ([]model.ProxyHost, error) {
	var hosts []model.ProxyHost
	if set.all {
		enabled, err := s.repo.GetAllEnabled(ctx)
		if err != nil {
			return nil, err
		}
		hosts = enabled
	} else {
		for id := range set.ids {
			host, err := s.repo.GetByID(ctx, id)
			if err != nil {
				return nil, err
			}
			if host != nil && host.Enabled {
				hosts = append(hosts, *host)
			}
		}
	}
	if s.rateLimitRepo != nil && len(hosts) > 0 {
		ids := make(map[string]struct{}, len(hosts))
		for i := range hosts {
			ids[hosts[i].ID] = struct{}{}
		}
		s.rateLimitRepo.InvalidateActiveBans(ctx, ids)
	}
	return hosts, nil
}

// derefString returns *p, or "" for nil.
func derefString(p *string) string {
	if p == nil {
		return ""
	}
	return *p
}
