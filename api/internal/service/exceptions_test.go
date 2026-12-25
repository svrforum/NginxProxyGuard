package service

import (
	"slices"
	"testing"

	"nginx-proxy-guard/internal/model"
	"nginx-proxy-guard/internal/repository"
)

func TestListExceptions(t *testing.T) {
	host := func(id, waf string, exploits, enabled bool, rate string) model.ProtectionOverviewHost {
		return model.ProtectionOverviewHost{ID: id, Name: id + ".example.com", Enabled: enabled,
			Protection: &model.HostProtection{WAF: waf, BlockExploits: exploits},
			States:     map[string]string{"country": model.StateDefaultOff, "bots": model.StateDefaultOn, "rate_limit": rate}}
	}
	overview := &model.ProtectionOverview{Hosts: []model.ProtectionOverviewHost{
		host("blocks", model.WAFStateBlocking, true, true, model.StateDefaultOn),
		host("plain", model.WAFStateOff, false, true, model.StateOn),
		host("asleep", model.WAFStateBlocking, true, false, model.StateOff),
		{ID: "tcp", Name: "tcp", Enabled: true},
	}}
	settings := &model.SystemSettings{
		GlobalTrustedIPs:              "# home\n192.0.2.24\nnot an address\n",
		GlobalTrustedHostnames:        []string{"home.example.net"},
		GlobalBlockExploitsExceptions: "^/wp-json/\n^/mine/",
		GlobalTrustedIPsBypassWAF:     true,
	}
	row := func(on bool, e model.Exception) repository.ExceptionRow {
		return repository.ExceptionRow{Exception: e, On: on}
	}
	rows := []repository.ExceptionRow{
		row(true, model.Exception{Kind: model.ExceptionPriority, HostID: "blocks", Value: "198.51.100.7"}),
		row(true, model.Exception{Kind: model.ExceptionPriority, HostID: "tcp", Value: "198.51.100.8"}),
		row(true, model.Exception{Kind: model.ExceptionPriority, HostID: "blocks", Value: "old.example.net"}), // stored as an address
		row(true, model.Exception{Kind: model.ExceptionPriority, HostID: "blocks", Value: "new.example.net", IsName: true}),
		row(false, model.Exception{Kind: model.ExceptionCountry, Value: "203.0.113.0/24"}),
		row(true, model.Exception{Kind: model.ExceptionAccessList, Value: "192.0.2.1", RefID: "a", RefName: "Family"}),
		row(true, model.Exception{Kind: model.ExceptionAccessList, Value: "192.0.2.2", RefID: "b", RefName: "Office", Hosts: 2}),
		row(true, model.Exception{Kind: model.ExceptionRateLimit, Value: "192.0.2.3, 192.0.2.4\n# phone\n192.0.2.5 # tablet"}),
		row(true, model.Exception{Kind: model.ExceptionWAFRule, HostID: "blocks", RuleID: "941100"}),
		row(true, model.Exception{Kind: model.ExceptionWAFRule, HostID: "plain", RuleID: "941100"}),
		row(true, model.Exception{Kind: model.ExceptionWAFRule, HostID: "asleep", RuleID: "941100"}),
		row(true, model.Exception{Kind: model.ExceptionWAFRule, RuleID: "941310"}),
		row(true, model.Exception{Kind: model.ExceptionExploitPaths, HostID: "blocks", Value: "^/wp-json/\n^/api/v1/challenge/\n^/webapi/"}),
		row(true, model.Exception{Kind: model.ExceptionBot, Value: "GoodBot\nOther @ /feed"}),
	}
	everything := func(string) bool { return true }
	list := listExceptions(settings, rows, overview, everything)
	find := func(kind, value, host string) *model.Exception {
		i := slices.IndexFunc(list.Items, func(e model.Exception) bool {
			return e.Kind == kind && e.HostID == host && (value == "" || e.Value == value)
		})
		if i < 0 {
			return nil
		}
		return &list.Items[i]
	}
	for _, want := range []struct {
		kind, value, host, unused string
		hosts                     int
	}{
		{model.ExceptionTrusted, "192.0.2.24", "", "", 0},
		{model.ExceptionTrusted, "home.example.net", "", "", 0},
		{model.ExceptionPriority, "198.51.100.7", "blocks", "", 0},
		{model.ExceptionPriority, "old.example.net", "blocks", model.UnusedIgnored, 0},
		{model.ExceptionPriority, "new.example.net", "blocks", "", 0},
		{model.ExceptionCountry, "203.0.113.0/24", "", model.UnusedFeatureOff, 3},
		{model.ExceptionAccessList, "192.0.2.1", "", model.UnusedNoHost, 0},
		{model.ExceptionAccessList, "192.0.2.2", "", "", 2},
		{model.ExceptionRateLimit, "192.0.2.3", "", "", 1},
		{model.ExceptionRateLimit, "192.0.2.5", "", "", 1},
		{model.ExceptionWAFRule, "", "blocks", "", 0},
		{model.ExceptionWAFRule, "", "plain", model.UnusedFeatureOff, 0},
		{model.ExceptionWAFRule, "", "asleep", model.UnusedHostOff, 0},
		{model.ExceptionWAFRule, "", "", "", 2},
		{model.ExceptionExploitPaths, "^/mine/", "", "", 2},
		{model.ExceptionBot, "Other @ /feed", "", "", 3},
	} {
		e := find(want.kind, want.value, want.host)
		if e == nil {
			t.Errorf("%s %s %s is missing", want.kind, want.value, want.host)
		} else if e.Unused != want.unused || e.Hosts != want.hosts {
			t.Errorf("%s %s %s: unused %q, %d hosts; want %q, %d", want.kind, want.value, want.host, e.Unused, e.Hosts, want.unused, want.hosts)
		}
	}
	for _, gone := range []model.Exception{
		{Kind: model.ExceptionPriority, HostID: "tcp"},
		{Kind: model.ExceptionTrusted, Value: "not an address"},
		{Kind: model.ExceptionExploitPaths, Value: "^/wp-json/"},
		{Kind: model.ExceptionExploitPaths, HostID: "blocks"},
		{Kind: model.ExceptionRateLimit, Value: "#"},
	} {
		if e := find(gone.Kind, gone.Value, gone.HostID); e != nil {
			t.Errorf("%+v should not be listed", *e)
		}
	}
	if !list.TrustedSkipWAF || len(list.Hidden) != 0 {
		t.Errorf("skip %v, hidden %v", list.TrustedSkipWAF, list.Hidden)
	}

	// The built-in operator reads the WAF and hosts, not the settings.
	list = listExceptions(settings, rows, overview, func(p string) bool { return p == model.PermissionWAFRead || p == model.PermissionProxyRead })
	if e := find(model.ExceptionTrusted, "", ""); e != nil {
		t.Errorf("a role without settings:read sees %+v", *e)
	}
	if list.TrustedSkipWAF {
		t.Error("a role without settings:read is told what the settings say about the WAF")
	}
	if list.Hidden[model.PermissionSettingsRead] != 3 || list.Hidden["access:read"] != 2 {
		t.Errorf("hidden %v, want 3 for settings:read and 2 for access:read", list.Hidden)
	}
}
