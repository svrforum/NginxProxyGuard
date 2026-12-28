package service

import (
	"context"
	"fmt"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"nginx-proxy-guard/internal/model"
)

// A failed connection test starts a process in the proxy container, so all
// requests together get the few slots one round of the host monitor has.
func TestPoolChecksShareTheirSlots(t *testing.T) {
	var running, most atomic.Int32
	s := &SecurityService{}
	s.SetBackendDial(func(context.Context, string, int) bool {
		if n := running.Add(1); n > most.Load() {
			most.Store(n)
		}
		time.Sleep(5 * time.Millisecond)
		running.Add(-1)
		return false
	})
	var wg sync.WaitGroup
	for i := 0; i < 6; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			pool := &model.Upstream{}
			for j := 0; j < 8; j++ {
				pool.Servers = append(pool.Servers, model.UpstreamServer{Address: fmt.Sprintf("192.0.2.%d", j+1), Port: 80 + i})
			}
			if got := poolHealth(context.Background(), pool, s.backendAccepts, time.Now()); got.UnhealthyCount != 8 {
				t.Errorf("%+v", got)
			}
		}()
	}
	wg.Wait()
	if most.Load() > hostMonitorParallel {
		t.Errorf("%d tests ran at once, want at most %d", most.Load(), hostMonitorParallel)
	}
}
