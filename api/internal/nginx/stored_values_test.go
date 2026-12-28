package nginx

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"nginx-proxy-guard/internal/model"
)

// Values saved before the API checked them, or put into the database another
// way, stay inside the directive they are written into.
func TestStoredValuesStayInTheirDirective(t *testing.T) {
	const out = `x; } server { listen 9999; } upstream y { server z`
	host := &model.ProxyHost{ID: "0f0f0f0f-0000-4000-8000-000000000001", DomainNames: []string{"app.example.com"}, ForwardScheme: "http", ForwardHost: "192.0.2.1", ForwardPort: 80, Enabled: true, CacheEnabled: true}
	for _, v := range host.NginxWords() {
		*v.Value = out
	}
	pool := &model.Upstream{Name: out, LoadBalance: "least_conn\n" + out, Servers: []model.UpstreamServer{{Address: out, Port: 80, Weight: 1}, {Address: "192.0.2.2", Port: 81, Weight: 1}, {Address: "-o/etc/nginx/nginx.conf", Port: 80}}}
	limit := &model.RateLimit{Enabled: true, RequestsPerSecond: 5, BurstSize: 5, ZoneSize: "1m;\n" + out, LimitBy: "ip", LimitResponse: 429}
	conf := generateForTest(t, ProxyHostConfigData{Host: host, GlobalSettings: baseGlobalSettings(), Upstream: pool, RateLimit: limit})
	if strings.Contains(conf, "9999") || strings.Contains(conf, "/etc/nginx/nginx.conf") {
		t.Errorf("a stored value left its directive:\n%s", conf)
	}
	for _, want := range []string{"server 192.0.2.2:81", ":10m rate=5r/s", "upstream upstream_0f0f0f0f"} {
		if !strings.Contains(conf, want) {
			t.Errorf("missing %q", want)
		}
	}
	if host.CacheTTL != out {
		t.Error("the guard changed the caller's host")
	}

	// Without a certificate the renderer turns HTTPS off, and the API answers
	// with the host it gave to the renderer.
	host = &model.ProxyHost{ID: host.ID, DomainNames: host.DomainNames, ForwardScheme: "http", ForwardHost: "192.0.2.1", ForwardPort: 80, Enabled: true, SSLEnabled: true, SSLForceHTTPS: true}
	generateForTest(t, ProxyHostConfigData{Host: host, GlobalSettings: baseGlobalSettings()})
	if host.SSLEnabled || host.SSLForceHTTPS {
		t.Error("the caller does not see that HTTPS is off")
	}

	// A value nginx reads as one argument is written as it is stored.
	host = &model.ProxyHost{ID: host.ID, DomainNames: host.DomainNames, ForwardScheme: "http", ForwardHost: "192.0.2.1", ForwardPort: 80, Enabled: true, ClientMaxBodySize: `"64m"`, ProxyBuffering: "off", ProxyMaxTempFileSize: "2g "}
	limit = &model.RateLimit{Enabled: true, RequestsPerSecond: 5, BurstSize: 5, ZoneSize: " 20m", LimitBy: "ip", LimitResponse: 429}
	pool = &model.Upstream{Name: "mine", LoadBalance: "ip_hash", Servers: []model.UpstreamServer{{Address: "backend_1.", Port: 80, Weight: 1}, {Address: "unix:/run/app.sock", Weight: 1}}}
	conf = generateForTest(t, ProxyHostConfigData{Host: host, GlobalSettings: baseGlobalSettings(), Upstream: pool, RateLimit: limit})
	for _, want := range []string{`client_max_body_size "64m";`, "proxy_buffering off;", "proxy_max_temp_file_size 2g ;", ":20m rate=5r/s", "upstream mine {", "ip_hash;", "server backend_1.:80", "server unix:/run/app.sock"} {
		if !strings.Contains(conf, want) {
			t.Errorf("missing %q in\n%s", want, conf)
		}
	}
}

func TestStoredValuesStayInTheirDirectiveOnStreams(t *testing.T) {
	tmp := t.TempDir()
	m := NewManager(filepath.Join(tmp, "nginx.conf"), filepath.Join(tmp, "certs"))
	host := &model.ProxyHost{ID: "0f0f0f0f-0000-4000-8000-000000000002", DomainNames: []string{"game"}, ProxyType: model.ProxyTypeStream, StreamProtocol: "tcp", StreamListenPort: 7000, ForwardHost: "192.0.2.1", ForwardPort: 7000, Enabled: true}
	pool := &model.Upstream{Servers: []model.UpstreamServer{{Address: "x; } server { listen 9999; } upstream y { server z", Port: 80, Weight: 1}, {Address: "192.0.2.2", Port: 81, Weight: 1}}}
	if err := m.GenerateStreamConfig(nil, ProxyHostConfigData{Host: host, Upstream: pool}); err != nil {
		t.Fatal(err)
	}
	files, _ := filepath.Glob(filepath.Join(m.getStreamConfigPath(), "*.conf"))
	if len(files) != 1 {
		t.Fatalf("files: %v", files)
	}
	conf, _ := os.ReadFile(files[0])
	if strings.Contains(string(conf), "9999") || !strings.Contains(string(conf), "server 192.0.2.2:81") {
		t.Errorf("%s", conf)
	}
}

// A pattern is written between double quotes and cannot end them.
func TestPatternsStayInTheirQuotes(t *testing.T) {
	escape := GetTemplateFuncMap("")["escapeNginxPattern"].(func(string) string)
	for _, p := range []string{`a\\" ) { return 418; }`, `a\\\\" b`, `a\`, `a\\\`, `"`, `\"`, "a\nb", `a" b "c`} {
		got := escape(p)
		if strings.ContainsAny(got, "\r\n") {
			t.Errorf("%q spans lines: %q", p, got)
		}
		for i := 0; i < len(got); i++ {
			if got[i] == '\\' {
				if i++; i == len(got) {
					t.Errorf("%q escapes the closing quote: %q", p, got)
				}
			} else if got[i] == '"' {
				t.Errorf("%q ends its quotes: %q", p, got)
			}
		}
	}
	// What nginx read as the pattern before stays the same, byte for byte.
	for _, p := range []string{`(\.\./|\.\.\\)`, `\.(php|asp)$`, `union\s+select`, `<script[^>]*>`, `["'<>]`, `\bselect\b`, `%0[ad]`, `\x22`} {
		old := strings.ReplaceAll(strings.ReplaceAll(p, `\"`, `"`), `"`, `\"`)
		if unquoteNginxString(escape(p)) != unquoteNginxString(old) {
			t.Errorf("%q: nginx reads %q, before %q", p, unquoteNginxString(escape(p)), unquoteNginxString(old))
		}
	}
}
