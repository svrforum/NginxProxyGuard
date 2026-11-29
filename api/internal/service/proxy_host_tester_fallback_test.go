package service

import (
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"

	"github.com/lib/pq"

	"nginx-proxy-guard/internal/model"
)

// A domain the server cannot reach by its public address (no NAT loopback, a
// LAN-only name) is asked of nginx directly, with the domain as Host. (#408)
func TestProxyHostTester_TestHost_FallsBackToNginx(t *testing.T) {
	var gotHost string
	nginx := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotHost = r.Host
		w.WriteHeader(http.StatusFound)
	}))
	defer nginx.Close()

	tester := testerForNginx(t, nginx.Listener.Addr())
	host := &model.ProxyHost{DomainNames: pq.StringArray{"app.npg-test.invalid"}}

	result, err := tester.TestHost(context.Background(), host, "")
	if err != nil {
		t.Fatalf("TestHost returned error: %v", err)
	}
	if !result.Success || !result.ViaNginx || result.StatusCode != http.StatusFound {
		t.Fatalf("expected a 302 through nginx, got success=%v via_nginx=%v status=%d error=%q",
			result.Success, result.ViaNginx, result.StatusCode, result.Error)
	}
	if gotHost != "app.npg-test.invalid" {
		t.Fatalf("nginx saw Host %q, want the domain", gotHost)
	}
	if result.Error != "" || !strings.Contains(result.PublicURLError, "Cannot resolve") {
		t.Fatalf("expected the public failure in public_url_error only, got error=%q public_url_error=%q",
			result.Error, result.PublicURLError)
	}
}

// A URL the user typed is tested as given, and a failure stays a failure.
func TestProxyHostTester_TestHost_TargetURLHasNoFallback(t *testing.T) {
	nginx := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer nginx.Close()

	tester := testerForNginx(t, nginx.Listener.Addr())
	host := &model.ProxyHost{DomainNames: pq.StringArray{"app.npg-test.invalid"}}

	result, err := tester.TestHost(context.Background(), host, "http://other.npg-test.invalid/")
	if err != nil {
		t.Fatalf("TestHost returned error: %v", err)
	}
	if result.Success || result.ViaNginx || result.Error == "" {
		t.Fatalf("expected the typed URL to fail without fallback, got success=%v via_nginx=%v error=%q",
			result.Success, result.ViaNginx, result.Error)
	}
}

func testerForNginx(t *testing.T, addr net.Addr) *ProxyHostTester {
	t.Helper()
	h, p, err := net.SplitHostPort(addr.String())
	if err != nil {
		t.Fatal(err)
	}
	port, _ := strconv.Atoi(p)
	return &ProxyHostTester{proxyHost: h, proxyHTTP: port, proxyHTTPS: port}
}
