package bootstrap

import (
	"crypto/tls"
	"errors"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"os/exec"
	"slices"
	"testing"

	"nginx-proxy-guard/internal/model"
)

func TestUpstreamProbeHostName(t *testing.T) {
	for _, tc := range []struct {
		names []string
		want  string
	}{
		{[]string{"one.example.com", "two.example.com"}, "one.example.com"},
		{[]string{"*.example.com", "two.example.com"}, "two.example.com"},
		{[]string{"*.example.com"}, ""},
		{[]string{"bad\r\nHost: other.example.com"}, ""},
		{nil, ""},
	} {
		host := model.ProxyHost{DomainNames: tc.names}
		if got := host.ProbeDomain(); got != tc.want {
			t.Errorf("ProbeDomain(%q) = %q, want %q", tc.names, got, tc.want)
		}
	}
}

func TestUpstreamProbeVirtualHost(t *testing.T) {
	const domain = "app.example.com"
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodHead || r.Host != domain {
			// A default server that drops names it does not know.
			panic(http.ErrAbortHandler)
		}
		w.WriteHeader(http.StatusNoContent)
	}))
	defer backend.Close()

	for _, names := range [][]string{{"*.example.com"}, {"*.example.com", domain}, {domain}} {
		host := model.ProxyHost{DomainNames: names}
		name := host.ProbeDomain()
		req, err := upstreamProbeRequest(backend.URL, name)
		if err != nil {
			t.Fatal(err)
		}
		resp, err := backend.Client().Do(req)
		if err == nil {
			resp.Body.Close()
			if name == "" || resp.StatusCode != http.StatusNoContent {
				t.Errorf("unexpected response for Host=%q: %d", name, resp.StatusCode)
			}
		} else if name != "" {
			t.Fatal(err)
		}
		args := upstreamProbeCurlArgs(backend.URL, name)
		if args[len(args)-1] != backend.URL || !slices.Contains(args, "--head") ||
			slices.Contains(args, "--header") != (name != "") || (name != "" && !slices.Contains(args, "Host: "+name)) {
			t.Fatalf("unexpected curl args: %q", args)
		}
		if _, err := exec.LookPath("curl"); err == nil {
			out, err := exec.Command("curl", append([]string{"-q", "--noproxy", "*"}, args...)...).CombinedOutput()
			if (err == nil) != (name != "") || (err == nil && string(out) != "204") {
				t.Errorf("curl Host=%q: got %q, %v", name, out, err)
			}
		}
	}
}

// The same over HTTPS: such a backend may already hang up on a TLS handshake
// that does not name one of its sites.
func TestUpstreamProbeVirtualHostTLS(t *testing.T) {
	const domain = "app.example.com"
	backend := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Host != domain {
			panic(http.ErrAbortHandler)
		}
		w.WriteHeader(http.StatusNoContent)
	}))
	backend.TLS = &tls.Config{GetConfigForClient: func(hello *tls.ClientHelloInfo) (*tls.Config, error) {
		if hello.ServerName != domain {
			return nil, errors.New("unknown site")
		}
		return nil, nil
	}}
	backend.Config.ErrorLog = log.New(io.Discard, "", 0)
	backend.StartTLS()
	defer backend.Close()

	if _, err := exec.LookPath("curl"); err != nil {
		t.Skip("no curl")
	}
	for name, want := range map[string]string{domain: "204", "": "000"} {
		out, _ := exec.Command("curl", append([]string{"-q", "--noproxy", "*"}, upstreamProbeCurlArgs(backend.URL, name)...)...).Output()
		if string(out) != want {
			t.Errorf("curl naming %q: got %q, want %s", name, out, want)
		}
	}
	args := upstreamProbeCurlArgs("https://[2001:db8::1]:8443", domain)
	if !slices.Contains(args, "::[2001:db8::1]:8443") || args[len(args)-1] != "https://"+domain+"/" {
		t.Errorf("IPv6 backend: %q", args)
	}
}

// POST /test/proxy-host/:id, the list's health dot, probes this URL. An IPv6
// forward host must come out bracketed exactly once: net/url rejects both
// "http://2001:db8::1:8080" and "http://[[2001:db8::1]]:8080", and a host
// stored in brackets by an older version is the second case. (#314)
func TestUpstreamProbeURL(t *testing.T) {
	for _, tc := range []struct {
		scheme string
		host   string
		port   int
		want   string
	}{
		{"http", "2001:db8::1", 8080, "http://[2001:db8::1]:8080"},
		{"http", "[2001:db8::1]", 8080, "http://[2001:db8::1]:8080"},
		{"https", "192.0.2.10", 8443, "https://192.0.2.10:8443"},
		{"http", "backend.example.com", 80, "http://backend.example.com:80"},
	} {
		got := upstreamProbeURL(&model.ProxyHost{ForwardScheme: tc.scheme, ForwardHost: tc.host, ForwardPort: tc.port})
		if got != tc.want {
			t.Errorf("upstreamProbeURL(%q) = %q, want %q", tc.host, got, tc.want)
		}
		if _, err := http.NewRequest(http.MethodHead, got, nil); err != nil {
			t.Errorf("upstreamProbeURL(%q) = %q, not a usable URL: %v", tc.host, got, err)
		}
	}
}

// The API container's default network has IPv6 disabled, so a direct probe of
// any IPv6 upstream fails with "network unreachable". Those are retried from
// the host-network nginx container like a private IPv4 address; a public IPv4
// address or a hostname is not. (#314)
func TestProbeUpstreamFromNginx(t *testing.T) {
	for host, want := range map[string]bool{
		"2001:db8::1":         true,
		"[2001:db8::1]":       true,
		"::1":                 true,
		"172.18.0.2":          true,
		"192.0.2.10":          false,
		"::ffff:192.0.2.10":   false,
		"backend.example.com": false,
		"":                    false,
	} {
		if got := probeUpstreamFromNginx(host); got != want {
			t.Errorf("probeUpstreamFromNginx(%q) = %v, want %v", host, got, want)
		}
	}
}

// A loopback forward host is the machine nginx runs on. Dialled from the API
// container it reaches the API itself, so the probe skips that dial and asks
// nginx only. (#408)
func TestForwardHostIsLoopback(t *testing.T) {
	for host, want := range map[string]bool{
		"127.0.0.1":           true,
		"127.0.1.1":           true,
		"::1":                 true,
		"[::1]":               true,
		"localhost":           true,
		"LocalHost":           true,
		"0.0.0.0":             true,
		"172.18.0.2":          false,
		"192.0.2.10":          false,
		"backend.example.com": false,
		"":                    false,
	} {
		if got := forwardHostIsLoopback(host); got != want {
			t.Errorf("forwardHostIsLoopback(%q) = %v, want %v", host, got, want)
		}
	}
}
