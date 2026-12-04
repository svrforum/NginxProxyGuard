package nginx

import (
	"strings"
	"testing"

	"nginx-proxy-guard/internal/model"
)

func withMaintenance(d ProxyHostConfigData) ProxyHostConfigData {
	d.Maintenance = &model.HostMaintenance{ProxyHostID: d.Host.ID, Enabled: true}
	return d
}

// A host in maintenance sends every request to the page at server level,
// before any location, with ACME left open (#419).
func TestMaintenanceRendersServerLevelPage(t *testing.T) {
	conf := renderForTest(t, withMaintenance(fixtureHTTPOnly()))
	for _, want := range []string{
		`if ($npg_maintenance_acme ~ "^http/\.well-known/acme-challenge/") {`,
		"rewrite ^ /__npg_maintenance last;",
		"error_page 503 /__npg_maintenance.html;",
		// error_page re-runs the server rewrites; the page must not loop back.
		"if ($uri = /__npg_maintenance.html) {\n        set $npg_maintenance 0;",
		// The operator's custom 503 page comes before the built-in one (#424).
		"root /etc/nginx/conf.d/includes;",
		"try_files /maintenance/" + fixtureHTTPOnly().Host.ID + ".html /maintenance/_shared.html /error_pages/503.html /maintenance/_builtin.html =503;",
		`add_header Retry-After "3600" always;`,
		"add_header Content-Security-Policy",
	} {
		if !strings.Contains(conf, want) {
			t.Errorf("config lacks %q", want)
		}
	}
	// Server level: the decision comes before the content location.
	if strings.Index(conf, "rewrite ^ /__npg_maintenance last;") > strings.Index(conf, "location / {") {
		t.Error("the maintenance rewrite comes after location /")
	}
}

// With HTTPS forced the plain server keeps redirecting and HTTPS shows the
// page; a host not in maintenance renders none of it.
func TestMaintenanceFollowsTheHTTPSRedirect(t *testing.T) {
	conf := renderForTest(t, withMaintenance(fixtureHTTPSForce()))
	if n := strings.Count(conf, "rewrite ^ /__npg_maintenance last;"); n != 1 {
		t.Fatalf("maintenance rendered in %d server blocks, want only the HTTPS one", n)
	}
	if strings.Index(conf, "rewrite ^ /__npg_maintenance last;") < strings.Index(conf, "ssl_certificate") {
		t.Error("maintenance rendered in the plain HTTP server, ahead of the HTTPS redirect")
	}
	if off := renderForTest(t, fixtureHTTPSForce()); strings.Contains(off, "__npg_maintenance") {
		t.Error("a host not in maintenance renders the maintenance block")
	}
}

// Global trusted IPs and domains get through, and the access list still
// guards the page as it guards the site: basic auth is not switched off.
func TestMaintenanceLetsTrustedInWithoutLogin(t *testing.T) {
	d := withBasicAuth(withMaintenance(fixtureHTTPOnly()), false)
	d.GlobalTrustedIPs = []string{"192.0.2.10"}
	conf := renderForTest(t, d)
	if !strings.Contains(conf, "if ($npg_trusted_"+sanitizeIDForTest(d.Host.ID)+" = 1) {\n        set $npg_maintenance 0;") {
		t.Errorf("trusted addresses are not let through:\n%s", conf)
	}
	if page := blockAt(conf, "location = /__npg_maintenance.html"); strings.Contains(page, "auth_basic off;") {
		t.Errorf("the maintenance page lets visitors past the access list's login:\n%s", page)
	}
}

func sanitizeIDForTest(id string) string {
	return strings.ReplaceAll(id, "-", "_")
}
