package service

import (
	"context"
	"testing"
	"time"

	"nginx-proxy-guard/internal/model"
)

// The health of a pool is what its servers do now. It used to be read from
// columns nothing wrote, so a dead pool was healthy as well (#452).
func TestPoolHealth(t *testing.T) {
	pool := func(servers ...model.UpstreamServer) *model.Upstream {
		return &model.Upstream{ID: "u1", Name: "pool", IsHealthy: true, Servers: servers}
	}
	up := model.UpstreamServer{Address: "192.0.2.1", Port: 80, IsHealthy: true}
	dead := model.UpstreamServer{Address: "192.0.2.2", Port: 80, IsHealthy: true}
	backup := model.UpstreamServer{Address: "2001:db8::1", Port: 80, IsBackup: true, IsHealthy: true}
	off := model.UpstreamServer{Address: "192.0.2.3", Port: 80, IsDown: true, IsHealthy: true}
	socket := model.UpstreamServer{Address: "unix:/run/app.sock", Port: 80, IsHealthy: true}
	accepts := func(_ context.Context, host string, port int) bool {
		if host == "192.0.2.3" {
			t.Error("connected to a server that is marked down")
		}
		return port == 80 && (host == "192.0.2.1" || host == "2001:db8::1")
	}
	for name, tc := range map[string]struct {
		pool             *model.Upstream
		accepts          func(context.Context, string, int) bool
		healthy, checked bool
		good, bad        int
	}{
		"one of two":       {pool(up, dead), accepts, true, true, 1, 1},
		"only the standby": {pool(dead, backup), accepts, true, true, 1, 1},
		"none":             {pool(dead, dead), accepts, false, true, 0, 2},
		"marked down":      {pool(off, up), accepts, true, true, 1, 1},
		"all marked down":  {pool(off), accepts, false, false, 0, 1},
		"no servers":       {pool(), accepts, false, false, 0, 0},
		"UDP":              {pool(dead, off), nil, true, false, 1, 1},
		"a socket":         {pool(socket), accepts, true, false, 1, 0},
	} {
		got := poolHealth(context.Background(), tc.pool, tc.accepts, time.Now())
		if got.IsHealthy != tc.healthy || (got.LastCheckAt != nil) != tc.checked || got.HealthyCount != tc.good || got.UnhealthyCount != tc.bad || len(got.Servers) != len(tc.pool.Servers) {
			t.Errorf("%s: %+v", name, got)
		}
		for i, s := range got.Servers {
			tried := tc.accepts != nil && !tc.pool.Servers[i].IsDown && tc.pool.Servers[i].Address != socket.Address
			if (s.LastCheckAt != nil) != tried || (s.LastError != "") != (tried && !s.IsHealthy) {
				t.Errorf("%s, server %d: %+v", name, i, s)
			}
		}
	}
}
