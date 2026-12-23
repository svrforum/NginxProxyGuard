package nginx

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// A host that leaves out some subscriptions reads the lists without them, never
// the full ones, and the entries stay out of its own config.
func TestFilterSubscriptionSetRender(t *testing.T) {
	var buf bytes.Buffer
	if err := renderProxyHostConfig(context.Background(), &buf, ProxyHostConfigData{
		Host:                  baseHost("00000000-0000-0000-0000-0000000000f7", "127.0.0.1", true),
		GlobalSettings:        baseGlobalSettings(),
		UseFilterSubscription: true,
		FilterSubscriptionSet: "abc123",
	}); err != nil {
		t.Fatalf("render failed: %v", err)
	}
	out := buf.String()
	for _, want := range []string{"set $filter_ip_check $filter_sub_ip_abc123;", "${filter_sub_ua_blocked_abc123}"} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q", want)
		}
	}
	for _, full := range []string{"$filter_sub_ip;", "${filter_sub_ua_blocked}"} {
		if strings.Contains(out, full) {
			t.Errorf("the full list %q is still read", full)
		}
	}
}

func TestFilterSubscriptionSetFiles(t *testing.T) {
	m := &Manager{configPath: t.TempDir()}
	if err := m.ensureFilterSubSet("used"); err != nil {
		t.Fatal(err)
	}
	got, _ := os.ReadFile(m.filterSubSetPath("used"))
	for _, want := range []string{"geo $filter_sub_ip_used {", "map $http_user_agent $filter_sub_ua_blocked_used {"} {
		if !strings.Contains(string(got), want) {
			t.Errorf("placeholder misses %q", want)
		}
	}
	for _, key := range []string{"read", "gone"} {
		if err := m.ensureFilterSubSet(key); err != nil {
			t.Fatal(err)
		}
	}
	host := filepath.Join(m.configPath, "proxy_host_a_example_com.conf")
	if err := os.WriteFile(host, []byte("set $filter_ip_check $filter_sub_ip_read;"), 0o644); err != nil {
		t.Fatal(err)
	}
	m.removeUnusedFilterSubSets([]FilterSubscriptionSet{{Key: "used"}})
	for key, want := range map[string]bool{"used": true, "read": true, "gone": false} {
		if _, err := os.Stat(m.filterSubSetPath(key)); (err == nil) != want {
			t.Errorf("set %q kept = %v, want %v", key, err == nil, want)
		}
	}
}
