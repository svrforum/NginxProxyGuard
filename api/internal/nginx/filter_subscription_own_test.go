package nginx

import (
	"bytes"
	"context"
	"strings"
	"testing"
)

// A host that leaves out some subscriptions reads its own lists, never the
// shared ones: those hold the entries it left out.
func TestOwnFilterSubscriptionRendersHostLists(t *testing.T) {
	host := baseHost("00000000-0000-0000-0000-0000000000f7", "127.0.0.1", true)
	id := strings.ReplaceAll(host.ID, "-", "_")
	var buf bytes.Buffer
	if err := renderProxyHostConfig(context.Background(), &buf, ProxyHostConfigData{
		Host:                  host,
		GlobalSettings:        baseGlobalSettings(),
		UseFilterSubscription: true,
		OwnFilterSubscription: &OwnFilterSubscription{IPs: []string{"198.51.100.0/24"}, UserAgents: []string{"evilbot"}},
	}); err != nil {
		t.Fatalf("render failed: %v", err)
	}
	out := buf.String()
	for _, want := range []string{
		"geo $filter_sub_ip_" + id + " {", "198.51.100.0/24 2;",
		"map $http_user_agent $filter_sub_ua_blocked_" + id + " {", `"~*evilbot" 1;`,
		"set $filter_ip_check $filter_sub_ip_" + id + ";", "${filter_sub_ua_blocked_" + id + "}",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q", want)
		}
	}
	for _, shared := range []string{"$filter_sub_ip;", "${filter_sub_ua_blocked}"} {
		if strings.Contains(out, shared) {
			t.Errorf("the shared list %q is still read", shared)
		}
	}
}
