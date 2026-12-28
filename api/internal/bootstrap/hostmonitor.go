package bootstrap

import (
	"context"
	"crypto/tls"
	"fmt"
	"log"
	"net"
	"net/http"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"time"

	"nginx-proxy-guard/internal/service"
)

// newHostMonitor builds the monitor, or returns nil when it is switched off
// (NPG_HOST_MONITOR_DISABLED=1).
func newHostMonitor(repos *Repositories, notifier *service.NotificationService, nginxContainer string) *service.HostMonitor {
	if v := os.Getenv("NPG_HOST_MONITOR_DISABLED"); v == "1" || v == "true" {
		log.Printf("[HostMonitor] DISABLED via NPG_HOST_MONITOR_DISABLED")
		// A host recorded as down would stay in the daily summary for good.
		if err := repos.Notification.ForgetEvent(context.Background(), "host.down"); err != nil {
			log.Printf("[HostMonitor] Could not clear the recorded outages: %v", err)
		}
		return nil
	}
	return service.NewHostMonitor(service.HostMonitorDeps{
		Hosts:     repos.ProxyHost,
		Store:     repos.HostMonitor,
		Notifier:  notifier,
		Upstreams: repos.Upstream.GetByProxyHostID,
		ProxyRuns: func(ctx context.Context) (runs, known bool) {
			return containerRuns(ctx, nginxContainer)
		},
		Dial: backendAccepts(nginxContainer),
		Answers: func(ctx context.Context, scheme, domain, host string, port int) bool {
			url := fmt.Sprintf("%s://%s", scheme, net.JoinHostPort(host, strconv.Itoa(port)))
			code := 0
			if !forwardHostIsLoopback(host) {
				code = requestUpstream(ctx, url, domain)
			}
			if code == 0 {
				code = probeUpstreamViaNginx(ctx, nginxContainer, url, probeHostName(domain))
			}
			return code > 0 && code != http.StatusBadGateway && code != http.StatusGatewayTimeout
		},
	})
}

// backendAccepts reports whether a backend accepts a connection the way nginx
// makes one. It follows the rules of the host list's own check (#314, #408,
// #440), except that any failure is tried again from nginx: a false alarm costs
// more here than a second connection.
func backendAccepts(nginxContainer string) func(ctx context.Context, host string, port int) bool {
	return func(ctx context.Context, host string, port int) bool {
		portText := strconv.Itoa(port)
		if !forwardHostIsLoopback(host) {
			conn, err := (&net.Dialer{Timeout: 4 * time.Second}).DialContext(ctx, "tcp", net.JoinHostPort(host, portText))
			if err == nil {
				conn.Close()
				return true
			}
		}
		return probeStreamViaNginx(ctx, nginxContainer, host, portText)
	}
}

// containerRuns asks Docker about a container. known is false when Docker
// itself does not answer; a container that was removed does not run.
func containerRuns(ctx context.Context, name string) (runs, known bool) {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, "docker", "inspect", "-f", "{{.State.Running}}", name).CombinedOutput()
	text := strings.ToLower(string(out))
	if err != nil {
		return false, strings.Contains(text, "no such")
	}
	return strings.TrimSpace(text) == "true", true
}

// requestUpstream sends one GET request for the site's start page straight to
// the backend, with the site's name as proxy_pass does, and returns the status
// code, 0 when nothing answered.
func requestUpstream(ctx context.Context, url, domain string) int {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return 0
	}
	tlsConfig := &tls.Config{InsecureSkipVerify: true}
	if !strings.HasPrefix(domain, "*") {
		req.Host, tlsConfig.ServerName = domain, domain
	}
	client := &http.Client{
		Transport:     &http.Transport{DisableKeepAlives: true, TLSClientConfig: tlsConfig},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	resp, err := client.Do(req)
	if err != nil {
		return 0
	}
	resp.Body.Close()
	return resp.StatusCode
}
