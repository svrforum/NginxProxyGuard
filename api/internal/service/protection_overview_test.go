package service

import (
	"testing"

	"nginx-proxy-guard/internal/model"
	"nginx-proxy-guard/internal/repository"
)

// A cell of the overview says what runs: whether a host has its own settings,
// and what the default does for one that has none.
func TestOverviewState(t *testing.T) {
	for _, c := range []struct {
		name      string
		row       *repository.HostToggle
		defaultOn bool
		want      string
	}{
		{"no row, default on", nil, true, model.StateDefaultOn},
		{"no row, default off", nil, false, model.StateDefaultOff},
		{"an empty row is no decision", &repository.HostToggle{}, true, model.StateDefaultOn},
		{"its own settings", &repository.HostToggle{Enabled: true}, false, model.StateOn},
		{"off on this host", &repository.HostToggle{DisableGlobal: true}, true, model.StateOff},
		{"off here, and by default as well", &repository.HostToggle{DisableGlobal: true}, false, model.StateOff},
	} {
		if got := overviewState(toggleModeOf(c.row), c.defaultOn); got != c.want {
			t.Errorf("%s: %s, want %s", c.name, got, c.want)
		}
	}
}

func TestStreamsUploads(t *testing.T) {
	for _, c := range []struct {
		name, own, advanced, all string
		want                     bool
	}{
		{"nothing set", "", "", "", false},
		{"off for all", "", "", "off", true},
		{"on here", "on", "", "off", false},
		{"off here", "off", "", "on", true},
		{"in Advanced Config", "on", "client_max_body_size 0;\n  proxy_request_buffering off;\n", "", true},
		{"only mentioned there", "", "# proxy_request_buffering off;", "", false},
	} {
		if got := streamsUploads(&model.ProxyHost{ProxyRequestBuffering: c.own, AdvancedConfig: c.advanced}, c.all); got != c.want {
			t.Errorf("%s: %v", c.name, got)
		}
	}
}
