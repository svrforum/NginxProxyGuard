package bootstrap

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"log"
	"net"
	"net/http"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"time"

	"nginx-proxy-guard/internal/model"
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
		Hosts:       repos.ProxyHost,
		Store:       repos.HostMonitor,
		Maintenance: repos.Maintenance.EnabledHostIDs,
		Notifier:    notifier,
		Upstreams: func(ctx context.Context, hostID string) ([]model.UpstreamServer, error) {
			u, err := repos.Upstream.GetByProxyHostID(ctx, hostID)
			if err != nil || u == nil {
				return nil, err
			}
			return u.Servers, nil
		},
		Dial: func(ctx context.Context, host string, port int) bool {
			portText := strconv.Itoa(port)
			// The rules of the host list's own check (#314, #408, #440), except
			// that any failure is tried again from nginx: a false alarm costs
			// more here than a second connection.
			if !forwardHostIsLoopback(host) {
				conn, err := (&net.Dialer{Timeout: 4 * time.Second}).DialContext(ctx, "tcp", net.JoinHostPort(host, portText))
				if err == nil {
					conn.Close()
					return true
				}
			}
			return probeStreamViaNginx(ctx, nginxContainer, host, portText)
		},
		Answers: func(ctx context.Context, scheme, domain, host string, port int) bool {
			url := fmt.Sprintf("%s://%s", scheme, net.JoinHostPort(host, strconv.Itoa(port)))
			if !forwardHostIsLoopback(host) {
				if code, alive := requestUpstream(ctx, url, domain); alive {
					return code != http.StatusBadGateway && code != http.StatusGatewayTimeout
				}
			}
			code := probeUpstreamViaNginx(ctx, nginxContainer, url)
			return code > 0 && code != http.StatusBadGateway && code != http.StatusGatewayTimeout
		},
		Ready: func(ctx context.Context) bool {
			ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
			defer cancel()
			return exec.CommandContext(ctx, "docker", "exec", nginxContainer, "true").Run() == nil
		},
	})
}

// requestUpstream sends one HEAD request under the site's name. alive is false
// when nothing answered; a server that refuses the TLS handshake did.
func requestUpstream(ctx context.Context, url, domain string) (code int, alive bool) {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodHead, url, nil)
	if err != nil {
		return 0, false
	}
	// As proxy_pass does: the site's name in the request and the TLS handshake.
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
		var alert tls.AlertError
		var notTLS tls.RecordHeaderError
		return 0, errors.As(err, &alert) || errors.As(err, &notTLS)
	}
	resp.Body.Close()
	return resp.StatusCode, true
}
