package service

import (
	"net/netip"
	"testing"

	"nginx-proxy-guard/internal/model"
	"nginx-proxy-guard/internal/nginx"
	"nginx-proxy-guard/internal/repository"
)

func TestEvaluateBlocks(t *testing.T) {
	const ip = "198.51.100.7"
	host := func() nginx.ProxyHostConfigData {
		return nginx.ProxyHostConfigData{Host: &model.ProxyHost{ID: "h", Enabled: true}}
	}
	list := func(satisfyAny, users bool, items ...model.AccessListItem) *model.AccessList {
		l := &model.AccessList{ID: "l", Name: "office", SatisfyAny: satisfyAny, Items: items}
		if users {
			l.AuthUsers = []model.AccessListAuthUser{{Username: "demo"}}
		}
		return l
	}
	rule := func(directive, address string) model.AccessListItem {
		return model.AccessListItem{Directive: directive, Address: address}
	}
	hostID := "h"

	for _, tc := range []struct {
		name    string
		data    func(*nginx.ProxyHostConfigData)
		country string
		match   *repository.FilterMatch
		want    []string // kind:verdict
		domains bool
	}{
		{name: "nothing set", want: nil},
		{name: "banned by range on this host", data: func(d *nginx.ProxyHostConfigData) {
			d.BannedIPs = []model.BannedIP{{ID: "b", IPAddress: "198.51.100.0/24", ProxyHostID: &hostID}, {IPAddress: "203.0.113.1"}}
		}, want: []string{"banned_ip:blocks"}},
		{name: "a trusted address passes everything", data: func(d *nginx.ProxyHostConfigData) {
			d.GlobalTrustedIPs = []string{ip}
			d.BannedIPs = []model.BannedIP{{IPAddress: ip}}
			d.GeoRestriction = &model.GeoRestriction{Enabled: true, Mode: "whitelist", Countries: []string{"KR"}}
			d.AccessList = list(true, false, rule("deny", "all"))
		}, country: "CN", match: &repository.FilterMatch{}, want: nil},
		{name: "subscription", match: &repository.FilterMatch{SubscriptionName: "x"}, want: []string{"filter_subscription:blocks"}},
		{name: "country outside the allowed ones", data: func(d *nginx.ProxyHostConfigData) {
			d.GeoRestriction = &model.GeoRestriction{Enabled: true, Mode: "whitelist", Countries: []string{"KR"}}
		}, country: "CN", want: []string{"geo_block:blocks"}},
		{name: "blocked country with a challenge", data: func(d *nginx.ProxyHostConfigData) {
			d.GeoRestriction = &model.GeoRestriction{Enabled: true, Mode: "blacklist", Countries: []string{"CN"}, ChallengeMode: true}
		}, country: "CN", want: []string{"geo_block:challenges"}},
		{name: "priority allow skips geo and cloud, not a ban", data: func(d *nginx.ProxyHostConfigData) {
			d.GeoRestriction = &model.GeoRestriction{Enabled: true, Mode: "blacklist", Countries: []string{"CN"}, AllowedIPs: []string{ip}}
			d.BlockedCloudIPRanges = []string{"198.51.100.0/24"}
			d.BannedIPs = []model.BannedIP{{IPAddress: ip}}
		}, country: "CN", want: []string{"banned_ip:blocks"}},
		{name: "cloud range", data: func(d *nginx.ProxyHostConfigData) { d.BlockedCloudIPRanges = []string{"198.51.100.0/24"} }, want: []string{"cloud_provider_block:blocks"}},
		{name: "deny-only access list", data: func(d *nginx.ProxyHostConfigData) { d.AccessList = list(true, false, rule("deny", "203.0.113.9")) }, want: []string{"access_denied:blocks"}},
		{name: "first matching rule wins", data: func(d *nginx.ProxyHostConfigData) {
			d.AccessList = list(true, false, rule("allow", "198.51.100.0/24"), rule("deny", ip))
		}, want: nil},
		{name: "not on the list, may log in", data: func(d *nginx.ProxyHostConfigData) { d.AccessList = list(true, true, rule("allow", "203.0.113.9")) }, want: []string{"access_denied:login"}},
		{name: "on the list, still has to log in", data: func(d *nginx.ProxyHostConfigData) { d.AccessList = list(false, true, rule("allow", ip)) }, want: []string{"access_denied:login"}},
		{name: "a domain of the list may let it in", data: func(d *nginx.ProxyHostConfigData) {
			d.AccessList = list(true, false, model.AccessListItem{Directive: "deny", Address: "all", Hostname: "home.example.com"})
		}, want: []string{"access_denied:blocks"}, domains: true},
		{name: "host off", data: func(d *nginx.ProxyHostConfigData) { d.Host.Enabled = false }, want: []string{"host_disabled:blocks"}},
	} {
		d := host()
		if tc.data != nil {
			tc.data(&d)
		}
		_, domains, checks := evaluateBlocks(d, netip.MustParseAddr(ip), tc.country, tc.match)
		var got []string
		for _, c := range checks {
			got = append(got, c.Kind+":"+c.Verdict)
		}
		if len(got) != len(tc.want) || (len(got) > 0 && got[0] != tc.want[0]) || domains != tc.domains {
			t.Errorf("%s: got %v domains=%v, want %v domains=%v", tc.name, got, domains, tc.want, tc.domains)
		}
	}
}
