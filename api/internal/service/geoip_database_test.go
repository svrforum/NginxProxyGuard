package service

import (
	"context"
	"net/netip"
	"os"
	"path/filepath"
	"testing"

	"nginx-proxy-guard/internal/model"
)

// The country rules of all hosts are written again when nginx gets its first
// database or loses it, once for each change.
func TestCountryRulesFollowTheDatabase(t *testing.T) {
	geoipActiveConf = filepath.Join(t.TempDir(), "geoip-active.conf")
	t.Cleanup(func() { geoipActiveConf = "/etc/nginx/geoip/geoip-active.conf" })
	synced := 0
	s := NewGeoIPScheduler(nil, nil, nil)
	s.SetHostSync(func(context.Context) error { synced++; return nil })

	step := func(conf string, want int) {
		t.Helper()
		if err := os.WriteFile(geoipActiveConf, []byte(conf), 0o600); err != nil {
			t.Fatal(err)
		}
		s.followDatabase(context.Background())
		s.followDatabase(context.Background())
		if synced != want {
			t.Errorf("synced %d times, want %d", synced, want)
		}
	}
	const none = "map $remote_addr $geoip2_country_code {\n    default \"--\";\n}\n"
	step(none, 0)
	step("geoip2 /etc/nginx/geoip/GeoLite2-Country.mmdb {\n}\n", 1)
	step(none, 2)
}

// Without a database a rule that lets the local network in cannot tell anyone
// apart: nginx and the block lookup let everybody in, as before.
func TestCountryRuleWithoutDatabase(t *testing.T) {
	visitor := netip.MustParseAddr("198.51.100.7")
	for _, tc := range []struct {
		mode                string
		private, noDatabase bool
		pattern             string
		stops               bool
	}{
		{"whitelist", true, false, "KR", true},
		{"whitelist", true, true, "KR|--", false},
		{"whitelist", false, true, "KR", true},
		{"blacklist", true, true, "KR", false},
	} {
		g := &model.GeoRestriction{Enabled: true, Mode: tc.mode, Countries: []string{"KR"}, AllowPrivateIPs: tc.private, NoDatabase: tc.noDatabase}
		if p := g.CountryPattern(); p != tc.pattern || geoStops(g, geoUnknown, visitor) != tc.stops {
			t.Errorf("%+v: pattern %s, stops %v", tc, p, geoStops(g, geoUnknown, visitor))
		}
	}
}
