package nginx

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"nginx-proxy-guard/internal/model"
)

func TestStickyCookieUpstream(t *testing.T) {
	for _, https := range []bool{false, true} {
		data := fixtureUpstreamLB()
		data.Upstream.LoadBalance = model.LoadBalanceStickyCookie
		data.Upstream.Servers[2].IsBackup = true
		data.Host.SSLEnabled, data.Host.SSLForceHTTPS = https, https
		conf := renderForTest(t, data)
		cookie := "sticky cookie npg_server path=/ httponly samesite=lax;"
		if https {
			cookie = "sticky cookie npg_server path=/ httponly secure samesite=lax;"
		}
		first := stickyRoute(data.Host.ID, "10.0.0.1", 8080)
		for _, want := range []string{cookie, "server 10.0.0.1:8080 route=" + first + ";", "server 10.0.0.3:8080 backup route="} {
			if !strings.Contains(conf, want) {
				t.Errorf("https %v: missing %q", https, want)
			}
		}
	}
	if a, b := stickyRoute("a", "10.0.0.1", 80), stickyRoute("b", "10.0.0.1", 80); a == b || len(a) != 16 {
		t.Errorf("routes %s and %s", a, b)
	}
}

func TestStreamPicksTheServerByAddress(t *testing.T) {
	for _, c := range []struct {
		name    string
		method  string
		standby bool
		proxied bool
		want    string // "" when the servers take turns
	}{
		{"by address", "ip_hash", false, false, "hash $remote_addr consistent;"},
		{"behind another proxy", "ip_hash", false, true, "hash $proxy_protocol_addr consistent;"},
		{"a standby server stored earlier", "ip_hash", true, false, ""},
		{"cookies need HTTP", "sticky_cookie", false, false, ""},
		{"in turn", "round_robin", false, false, ""},
	} {
		tmp := t.TempDir()
		m := NewManager(filepath.Join(tmp, "nginx.conf"), filepath.Join(tmp, "certs"))
		host := &model.ProxyHost{ID: "0f0f0f0f-0000-4000-8000-000000000003", DomainNames: []string{"game"}, ProxyType: model.ProxyTypeStream, StreamProtocol: "tcp", StreamListenPort: 7000, ForwardHost: "192.0.2.1", ForwardPort: 7000, Enabled: true, StreamAcceptProxyProtocol: c.proxied}
		pool := &model.Upstream{LoadBalance: c.method, Servers: []model.UpstreamServer{{Address: "192.0.2.1", Port: 80, Weight: 1}, {Address: "192.0.2.2", Port: 80, Weight: 1, IsBackup: c.standby}}}
		if err := m.GenerateStreamConfig(nil, ProxyHostConfigData{Host: host, Upstream: pool}); err != nil {
			t.Fatal(err)
		}
		files, _ := filepath.Glob(filepath.Join(m.getStreamConfigPath(), "*.conf"))
		conf, _ := os.ReadFile(files[0])
		if got := strings.Contains(string(conf), "hash "); got != (c.want != "") || !strings.Contains(string(conf), c.want) || strings.Contains(string(conf), "sticky") {
			t.Errorf("%s:\n%s", c.name, conf)
		}
	}
}
