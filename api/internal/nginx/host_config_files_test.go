package nginx

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"nginx-proxy-guard/internal/model"
)

// Two hosts that may exist side by side must never share a config file: the one
// saved last would take the other offline.
func TestConfigFilenamesOfDifferentHostsDiffer(t *testing.T) {
	proxy := func(domain string) string {
		return GetConfigFilename(&model.ProxyHost{ID: "a", DomainNames: []string{domain}})
	}
	redirect := func(domain string) string {
		return GetRedirectConfigFilename(&model.RedirectHost{ID: "a", DomainNames: []string{domain}})
	}
	stream := func(domain, protocol string) string {
		return GetStreamConfigFilename(&model.ProxyHost{ID: "a", ProxyType: "stream", DomainNames: []string{domain}, StreamListenPort: 53, StreamProtocol: protocol})
	}
	for _, pair := range [][2]string{
		{proxy("example.com"), proxy("*.example.com")},
		{proxy("wildcard.example.com"), proxy("*.example.com")},
		{redirect("example.com"), redirect("*.example.com")},
		{stream("dns.example.com", "tcp"), stream("dns.example.com", "udp")},
		{stream("dns.example.com", "tcp"), stream("*.dns.example.com", "tcp")},
	} {
		if pair[0] == pair[1] {
			t.Errorf("two hosts share %s", pair[0])
		}
	}
	on := func(listen string) string {
		return GetStreamConfigFilename(&model.ProxyHost{ID: "a", ProxyType: "stream", DomainNames: []string{"dns.example.com"}, StreamListenHost: listen, StreamListenPort: 53})
	}
	if on("192.0.2.1") == on("192.0.2.2") || on("192.0.2.1") == on("") {
		t.Errorf("listen addresses share %s", on("192.0.2.1"))
	}
	// The names of ordinary hosts stay as they were.
	if got := proxy("app.example.com"); got != "proxy_host_app_example_com.conf" {
		t.Errorf("filename = %s", got)
	}
	if got := stream("dns.example.com", "tcp"); got != "stream_host_dns_example_com_53.conf" {
		t.Errorf("stream filename = %s", got)
	}
}

func refusingManager(t *testing.T) *Manager {
	t.Helper()
	m, cli := rejectingManager(t)
	cli.testErrs = []error{errors.New("nginx: [emerg] unknown directive")}
	return m
}

func streamHost() *model.ProxyHost {
	return &model.ProxyHost{
		ID: "00000000-0000-0000-0000-000000000203", ProxyType: "stream", DomainNames: []string{"ssh.example.com"},
		ForwardHost: "192.0.2.5", ForwardPort: 22, Enabled: true, StreamListenPort: 2222, StreamProtocol: "tcp",
	}
}

// A stream config nginx refuses must not stay in stream.d, where it would fail
// every later nginx -t, whichever host is saved.
func TestRefusedStreamConfigIsRolledBack(t *testing.T) {
	data := ProxyHostConfigData{Host: streamHost()}

	m := refusingManager(t)
	path := filepath.Join(m.getStreamConfigPath(), GetStreamConfigFilename(data.Host))
	if err := m.GenerateConfigAndReload(context.Background(), data, nil); err == nil {
		t.Fatal("the refused config was accepted")
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Errorf("a new host's refused config is still there (stat err %v)", err)
	}

	m = refusingManager(t)
	path = filepath.Join(m.getStreamConfigPath(), GetStreamConfigFilename(data.Host))
	writePrevious(t, path)
	if err := m.GenerateConfigAndReload(context.Background(), data, nil); err == nil {
		t.Fatal("the refused config was accepted")
	}
	if got, err := os.ReadFile(path); err != nil || string(got) != "# previous\n" {
		t.Errorf("the previous config was not restored: %q, %v", got, err)
	}
}

func TestStreamConfigDeniesBannedAddresses(t *testing.T) {
	m, _ := rejectingManager(t)
	data := ProxyHostConfigData{Host: streamHost(), BannedIPs: []model.BannedIP{
		{ID: "1", IPAddress: "198.51.100.7"}, {ID: "2", IPAddress: "2001:db8::/32"}, {ID: "3", IPAddress: "all"},
	}}
	if err := m.GenerateConfigFull(context.Background(), data); err != nil {
		t.Fatal(err)
	}
	body, err := os.ReadFile(filepath.Join(m.getStreamConfigPath(), GetStreamConfigFilename(data.Host)))
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"    deny 198.51.100.7;\n", "    deny 2001:db8::/32;\n"} {
		if !strings.Contains(string(body), want) {
			t.Errorf("no %q in:\n%s", want, body)
		}
	}
	if strings.Contains(string(body), "deny all") {
		t.Error("an address that is not one was rendered")
	}
}

func TestRenamedRedirectHostLeavesNoOldFile(t *testing.T) {
	host := &model.RedirectHost{
		ID: "r", DomainNames: []string{"new.example.com"}, Enabled: true,
		ForwardScheme: "https", ForwardDomainName: "target.example.com", RedirectCode: 301,
	}
	const oldName = "redirect_host_old_example_com.conf"

	m, _ := rejectingManager(t)
	old := filepath.Join(m.configPath, oldName)
	writePrevious(t, old)
	if err := m.GenerateRedirectConfigAndReload(context.Background(), host, oldName); !errors.Is(err, ErrReloadRejected) {
		t.Fatalf("err = %v", err)
	}
	if _, err := os.Stat(old); !os.IsNotExist(err) {
		t.Errorf("the old domain still redirects (stat err %v)", err)
	}

	// nginx refuses the new one: the old one is back.
	m = refusingManager(t)
	old = filepath.Join(m.configPath, oldName)
	writePrevious(t, old)
	if err := m.GenerateRedirectConfigAndReload(context.Background(), host, oldName); err == nil {
		t.Fatal("the refused config was accepted")
	}
	if _, err := os.Stat(old); err != nil {
		t.Errorf("the old config was not restored: %v", err)
	}
	if _, err := os.Stat(filepath.Join(m.configPath, GetRedirectConfigFilename(host))); !os.IsNotExist(err) {
		t.Errorf("the refused config is still there (stat err %v)", err)
	}
}

// The main site keeps its own limits when Advanced Config sets them for a
// location of its own.
func TestNestedDirectiveLeavesTheSiteItsLimits(t *testing.T) {
	m, _ := rejectingManager(t)
	data := fixtureHTTPOnly()
	host := *data.Host
	host.ClientMaxBodySize = "5000m"
	host.AllowWebsocketUpgrade = true
	host.AdvancedConfig = "location /api2 {\n    client_max_body_size 1m;\n    proxy_read_timeout 5s;\n    proxy_pass http://192.0.2.9;\n}"
	data.Host = &host
	if err := m.GenerateConfigFull(context.Background(), data); err != nil {
		t.Fatal(err)
	}
	body, err := os.ReadFile(filepath.Join(m.configPath, GetConfigFilename(&host)))
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"client_max_body_size 5000m;", "proxy_read_timeout 86400s;"} {
		if !strings.Contains(string(body), want) {
			t.Errorf("no %q for the site", want)
		}
	}
}

// A ForwardAuth bypass path has the site's limits, whether they come from the
// host or from Advanced Config at the server level.
func TestForwardAuthBypassPathHasTheSitesLimits(t *testing.T) {
	bypass := func(advanced string) string {
		m, _ := rejectingManager(t)
		data := fixtureHTTPOnly()
		host := *data.Host
		host.AuthBypassPaths = []string{"/hook"}
		host.ProxyReadTimeout = 600
		host.AdvancedConfig = advanced
		data.Host = &host
		data.GlobalSettings = &model.GlobalSettings{ClientMaxBodySize: "100m"}
		data.AuthProvider = &model.AuthProvider{ID: "p", Name: "sso", Type: "authelia", ProviderURL: "http://192.0.2.8:9091", TimeoutMs: 5000, Enabled: true}
		if err := m.GenerateConfigFull(context.Background(), data); err != nil {
			t.Fatal(err)
		}
		body, err := os.ReadFile(filepath.Join(m.configPath, GetConfigFilename(&host)))
		if err != nil {
			t.Fatal(err)
		}
		_, block, ok := strings.Cut(string(body), "location /hook {")
		if !ok {
			t.Fatalf("no bypass location in:\n%s", body)
		}
		block, _, _ = strings.Cut(block, "\n    }\n")
		return block
	}
	if block := bypass(""); !strings.Contains(block, "client_max_body_size 100m;") || !strings.Contains(block, "proxy_read_timeout 600s;") {
		t.Errorf("the limits are missing:\n%s", block)
	}
	if block := bypass("client_max_body_size 10g;\nlocation /x {\n    return 204;\n}"); strings.Contains(block, "client_max_body_size") || !strings.Contains(block, "proxy_read_timeout 600s;") {
		t.Errorf("the inherited upload limit is overridden, or another limit is missing:\n%s", block)
	}
}

// Renders built under the lock are written like any other, and Written tells
// the reader of the data when.
func TestRegenerateConfigsAtomicFunc(t *testing.T) {
	m, _ := rejectingManager(t)
	data := fixtureHTTPOnly()
	path := filepath.Join(m.configPath, GetConfigFilename(data.Host))
	written := false
	data.Written = func() {
		_, err := os.Stat(path)
		written = err == nil
	}
	err := m.RegenerateConfigsAtomicFunc(context.Background(), func(context.Context) []HostConfigRender {
		return []HostConfigRender{{Data: data}}
	}, true)
	if !errors.Is(err, ErrReloadRejected) || !written {
		t.Fatalf("err = %v, written = %v", err, written)
	}
	if err := m.RegenerateConfigsAtomicFunc(context.Background(), func(context.Context) []HostConfigRender { return nil }, true); err != nil {
		t.Fatalf("nothing to render: %v", err)
	}
}
