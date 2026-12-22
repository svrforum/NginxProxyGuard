package service

import "testing"

// A config whose data was read before a ban and written after it lacks the
// ban, so its host is queued again. One with no ban in between is not.
func TestWatchRenderQueuesAHostRenderedAcrossABan(t *testing.T) {
	var s ProxyHostService
	s.hostRefresh.running = true // keep the worker from starting

	s.watchRender("a")()
	if !s.hostRefresh.pending.empty() {
		t.Fatal("a render with no ban in between was queued")
	}

	written := s.watchRender("a")
	s.RequestHostRefresh("b")
	written()
	if _, ok := s.hostRefresh.pending.ids["a"]; !ok || s.hostRefresh.pending.all {
		t.Fatalf("pending = %+v, want host a and b", s.hostRefresh.pending)
	}

	s.RequestHostRefresh("")
	if !s.hostRefresh.pending.all {
		t.Fatal("a global ban must queue every host")
	}
}
