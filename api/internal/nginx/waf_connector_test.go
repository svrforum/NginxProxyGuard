package nginx

import (
	"strings"
	"testing"

	"nginx-proxy-guard/internal/model"
)

// ModSecurity-nginx 1.0.6 ends a request it refused again in a named location,
// with nginx's own page, unless the location itself has "modsecurity off". (#441)
func TestBlockedPageTurnsTheWAFOff(t *testing.T) {
	m := &Manager{dnsResolver: "127.0.0.11"}
	page := blockAt(string(m.hostCommonIncludeContent()), "location @blocked {")
	if !strings.Contains(page, "\n    modsecurity off;\n") {
		t.Errorf("@blocked does not turn the WAF off itself:\n%s", page)
	}
	if strings.Contains(page, "proxy_pass") {
		t.Errorf("@blocked runs without the WAF and must not reach a backend:\n%s", page)
	}
}

// ModSecurity-nginx 1.0.5 drops the client's Range, so nginx cannot cut a
// cached file into ranges on a host with the WAF on: such a request goes to
// the backend, and its partial answer is not stored. (#441)
func TestCachedHostRangeRequests(t *testing.T) {
	for _, mode := range gateTLSModes {
		for _, waf := range []bool{false, true} {
			for _, static := range []bool{false, true} {
				h := gateTestHost("00000000-0000-0000-0000-0000000000ee", mode.ssl, mode.force, "")
				h.CacheEnabled, h.CacheStaticOnly = true, static
				h.WAFEnabled, h.WAFMode = waf, "blocking"
				checked := 0
				for _, b := range splitServerBlocks(t, renderForTest(t, ProxyHostConfigData{Host: h, GlobalSettings: &model.GlobalSettings{}})) {
					root := blockAt(b, "location / {")
					if !strings.Contains(root, "proxy_cache proxy_cache;") {
						continue
					}
					checked++
					for _, want := range []string{
						"add_header Accept-Ranges $upstream_http_accept_ranges;",
						"proxy_set_header Range $http_range;",
						"proxy_set_header If-Range $http_if_range;",
						"proxy_no_cache $cache_bypass $http_authorization $http_range;",
						"proxy_cache_bypass $cache_bypass $http_pragma $http_authorization $http_range;",
					} {
						if strings.Contains(root, want) != waf {
							t.Errorf("%s waf=%v static=%v: %q present=%v", mode.name, waf, static, want, !waf)
						}
					}
				}
				if checked == 0 {
					t.Errorf("%s: no cached location rendered", mode.name)
				}
			}
		}
	}
}
