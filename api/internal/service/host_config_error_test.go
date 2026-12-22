package service

import (
	"testing"

	"nginx-proxy-guard/internal/model"
)

func TestFindHostByConfigError(t *testing.T) {
	hosts := []model.ProxyHost{
		{ID: "apex", DomainNames: []string{"example.com"}},
		{ID: "wildcard", DomainNames: []string{"*.example.com"}},
		{ID: "tcp", ProxyType: "stream", DomainNames: []string{"dns.example.com"}, StreamListenPort: 53, StreamProtocol: "tcp"},
		{ID: "udp", ProxyType: "stream", DomainNames: []string{"dns.example.com"}, StreamListenPort: 53, StreamProtocol: "udp"},
	}
	for msg, want := range map[string]string{
		`[emerg] unknown directive "x" in /etc/nginx/conf.d/proxy_host_example_com.conf:12`:              "apex",
		`[emerg] unknown directive "x" in /etc/nginx/conf.d/proxy_host_wildcard.example_com.conf:12`:     "wildcard",
		`[emerg] unknown directive "x" in /etc/nginx/stream.d/stream_host_dns_example_com_53.conf:4`:     "tcp",
		`[emerg] unknown directive "x" in /etc/nginx/stream.d/stream_host_dns_example_com_53_udp.conf:4`: "udp",
		`[emerg] unknown directive "x" in /etc/nginx/nginx.conf:4`:                                       "",
	} {
		got := ""
		if h := findHostByConfigError(hosts, msg); h != nil {
			got = h.ID
		}
		if got != want {
			t.Errorf("%s: host %q, want %q", msg, got, want)
		}
	}
}
