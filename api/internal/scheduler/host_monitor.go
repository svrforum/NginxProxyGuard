package scheduler

import (
	"context"
	"log"
	"time"
)

type hostMonitorTicker interface {
	Tick(ctx context.Context)
}

// HostMonitorScheduler runs the host monitor's rounds.
type HostMonitorScheduler struct {
	monitor  hostMonitorTicker
	interval time.Duration
	cancel   context.CancelFunc
}

func NewHostMonitorScheduler(monitor hostMonitorTicker, interval time.Duration) *HostMonitorScheduler {
	return &HostMonitorScheduler{monitor: monitor, interval: interval}
}

// Start launches the rounds. The first waits one interval: after a restart of
// the whole stack the backends come up along with NPG.
func (s *HostMonitorScheduler) Start() {
	if s == nil || s.cancel != nil {
		return
	}
	ctx, cancel := context.WithCancel(context.Background())
	s.cancel = cancel
	go func() {
		ticker := time.NewTicker(s.interval)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				s.round(ctx)
			}
		}
	}()
	log.Printf("[Scheduler] Host monitor started (interval: %v)", s.interval)
}

func (s *HostMonitorScheduler) round(ctx context.Context) {
	defer func() {
		if r := recover(); r != nil {
			log.Printf("[Scheduler] Panic in host monitor: %v", r)
		}
	}()
	// A round that hangs must not hold back the next ones for good.
	ctx, cancel := context.WithTimeout(ctx, 5*s.interval)
	defer cancel()
	s.monitor.Tick(ctx)
}

// Stop ends the rounds.
func (s *HostMonitorScheduler) Stop() {
	if s != nil && s.cancel != nil {
		s.cancel()
		s.cancel = nil
	}
}
