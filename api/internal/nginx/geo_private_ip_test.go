package nginx

import (
	"strings"
	"testing"

	"nginx-proxy-guard/internal/model"
)

func TestGeoPrivateExemptionUsesClientAddress(t *testing.T) {
	const id = "00000000-0000-0000-0000-000000000c21"
	const local = "$npg_geo_local_00000000_0000_0000_0000_000000000c21"

	for _, tc := range []struct {
		name      string
		priority  bool
		bots      bool
		challenge bool
	}{
		{name: "direct"},
		{name: "priority", priority: true},
		{name: "search bots", bots: true},
		{name: "challenge", challenge: true},
	} {
		for _, mode := range []string{"whitelist", "blacklist"} {
			t.Run(tc.name+"/"+mode, func(t *testing.T) {
				geo := &model.GeoRestriction{
					ProxyHostID: id, Enabled: true, Mode: mode, Countries: []string{"KR"},
					AllowPrivateIPs: true, AllowSearchBots: tc.bots, ChallengeMode: tc.challenge,
				}
				if tc.priority {
					geo.AllowedIPs = []string{"192.0.2.1"}
				}
				data := ProxyHostConfigData{Host: goldenBaseHost(id, "geo.example.com"), GlobalSettings: baseGlobalSettings(), GeoRestriction: geo}
				out := generateForTest(t, data)
				block := geoBlock(t, out, local)
				for _, want := range []string{"default 0;", "10.0.0.0/8 1;", "172.16.0.0/12 1;", "192.168.0.0/16 1;",
					"127.0.0.0/8 1;", "169.254.0.0/16 1;", "100.64.0.0/10 1;", "::1/128 1;", "fc00::/7 1;", "fe80::/10 1;"} {
					if !strings.Contains(block, want) {
						t.Errorf("local address classification missing %q", want)
					}
				}
				if !strings.Contains(out, "if ("+local+" = 1)") || !strings.Contains(out, `"^(KR)$"`) || strings.Contains(out, `$geoip2_country_code = "--"`) {
					t.Error("geo restriction must evaluate the country list and the local address independently")
				}

				geo.AllowPrivateIPs = false
				geo.Countries = []string{"KR", "--"}
				out = generateForTest(t, data)
				if strings.Contains(out, local) || !strings.Contains(out, `"^(KR|--)$"`) {
					t.Error("explicit unknown-country policy must work independently of the local exemption")
				}
			})
		}
	}
}
