package service

import (
	"context"
	"net/netip"
	"testing"

	"nginx-proxy-guard/internal/model"
)

func TestPlanHTTPS(t *testing.T) {
	cf, duck := "p-cf", "p-duck"
	cert := func(id, provider string, dns *string, names ...string) model.Certificate {
		return model.Certificate{ID: id, Provider: provider, DNSProviderID: dns, DomainNames: names}
	}
	cloudflare := model.DNSProvider{ID: cf, Name: "Cloudflare", ProviderType: model.DNSProviderCloudflare}
	cloudflareDefault := cloudflare
	cloudflareDefault.IsDefault = true
	duckDNS := model.DNSProvider{ID: duck, Name: "Duck", ProviderType: model.DNSProviderDuckDNS}
	manual := model.DNSProvider{ID: "p-man", Name: "Manual", ProviderType: model.DNSProviderManual, IsDefault: true}
	le, self, own := model.CertProviderLetsEncrypt, model.CertProviderSelfSigned, model.CertProviderCustom

	for _, c := range []struct {
		name      string
		names     []string
		certs     []model.Certificate
		providers []model.DNSProvider
		reached   string
		method    string
		detail    string // the reason, the certificate or the DNS provider
	}{
		{"nothing there", []string{"app.example.com"}, nil, nil, reachedDirectly, model.HTTPSWeb, ""},
		{"covered by a wildcard", []string{"app.example.com"}, []model.Certificate{cert("c1", le, nil, "*.example.com")}, nil, reachedDirectly, model.HTTPSExisting, "c1"},
		{"covered by one's own", []string{"app.example.com"}, []model.Certificate{cert("c2", own, nil, "app.example.com")}, nil, reachedDirectly, model.HTTPSExisting, "c2"},
		{"the longest valid one", []string{"app.example.com"}, []model.Certificate{cert("c3", le, nil, "*.example.com"), cert("c4", le, nil, "app.example.com")}, nil, reachedDirectly, model.HTTPSExisting, "c3"},
		{"only one of two names covered", []string{"app.example.com", "example.com"}, []model.Certificate{cert("c1", le, nil, "*.example.com")}, nil, reachedDirectly, model.HTTPSWeb, ""},
		{"a self-signed one does not count", []string{"app.example.com"}, []model.Certificate{cert("c5", self, nil, "app.example.com")}, nil, reachedDirectly, model.HTTPSWeb, ""},
		{"but it does behind the tunnel", []string{"app.example.com"}, []model.Certificate{cert("c5", self, nil, "app.example.com")}, nil, reachedByTunnel, model.HTTPSExisting, "c5"},
		{"a home network's name", []string{"nas.local"}, nil, []model.DNSProvider{cloudflareDefault}, reachedDirectly, model.HTTPSNone, "not_public"},
		{"one name of two is private", []string{"app.example.com", "nas"}, nil, nil, reachedDirectly, model.HTTPSNone, "not_public"},
		{"a private name with its own certificate", []string{"nas.local"}, []model.Certificate{cert("c6", own, nil, "nas.local")}, nil, reachedDirectly, model.HTTPSExisting, "c6"},
		{"a wildcard without a DNS provider", []string{"*.example.com"}, nil, nil, reachedDirectly, model.HTTPSNone, "needs_dns_provider"},
		{"a wildcard with one", []string{"*.example.com"}, nil, []model.DNSProvider{cloudflareDefault}, reachedDirectly, model.HTTPSDNS, cf},
		{"a wildcard with the only one", []string{"*.example.com"}, nil, []model.DNSProvider{cloudflare}, reachedDirectly, model.HTTPSDNS, cf},
		{"a wildcard with two and no default", []string{"*.example.com"}, nil, []model.DNSProvider{cloudflare, duckDNS}, reachedDirectly, model.HTTPSNone, "needs_dns_provider"},
		{"a provider that cannot write records", []string{"*.example.com"}, nil, []model.DNSProvider{manual}, reachedDirectly, model.HTTPSNone, "needs_dns_provider"},
		// Whether the default provider holds this zone is not known.
		{"an ordinary name with a DNS provider", []string{"app.example.com"}, nil, []model.DNSProvider{cloudflareDefault}, reachedDirectly, model.HTTPSWeb, ""},
		{"a zone it issued for before", []string{"app.example.com"}, []model.Certificate{cert("c7", le, &duck, "old.example.com")}, []model.DNSProvider{cloudflareDefault, duckDNS}, reachedDirectly, model.HTTPSDNS, duck},
		{"another zone it issued for", []string{"app.example.net"}, []model.Certificate{cert("c7", le, &duck, "old.example.com")}, []model.DNSProvider{duckDNS, cloudflare}, reachedDirectly, model.HTTPSWeb, ""},
		{"a zone under a shared ending", []string{"b.example.co.kr"}, []model.Certificate{cert("c8", le, &cf, "other.co.kr")}, []model.DNSProvider{cloudflare, duckDNS}, reachedDirectly, model.HTTPSWeb, ""},
		{"behind the tunnel", []string{"app.example.com"}, nil, nil, reachedByTunnel, model.HTTPSSelfSigned, ""},
		{"behind the tunnel with a DNS provider", []string{"app.example.com"}, nil, []model.DNSProvider{cloudflareDefault}, reachedByTunnel, model.HTTPSDNS, cf},
		{"a wildcard behind the tunnel", []string{"*.example.com"}, nil, nil, reachedByTunnel, model.HTTPSSelfSigned, ""},
		{"a name of the home network", []string{"app.example.com"}, nil, nil, reachedAtHome, model.HTTPSNone, "private_address"},
		{"and with a DNS provider", []string{"app.example.com"}, nil, []model.DNSProvider{cloudflareDefault}, reachedAtHome, model.HTTPSDNS, cf},
		{"a test certificate does not count", []string{"app.example.com"}, []model.Certificate{{ID: "c9", Provider: le, Test: true, DomainNames: []string{"app.example.com"}}}, nil, reachedDirectly, model.HTTPSWeb, ""},
	} {
		plan := planHTTPS(c.names, c.certs, c.providers, c.reached)
		detail := plan.Reason
		if plan.Certificate != nil {
			detail = plan.Certificate.ID
		}
		if plan.DNSProvider != nil {
			detail = plan.DNSProvider.ID
		}
		if plan.Method != c.method || detail != c.detail || plan.Tunnel != (c.reached == reachedByTunnel) {
			t.Errorf("%s: %s %q (tunnel %v), want %s %q", c.name, plan.Method, detail, plan.Tunnel, c.method, c.detail)
		}
	}
}

func TestReached(t *testing.T) {
	addr := func(list ...string) (out []netip.Addr) {
		for _, a := range list {
			out = append(out, netip.MustParseAddr(a))
		}
		return out
	}
	dns := map[string][]netip.Addr{
		"direct.example.com": addr("8.8.4.4"),
		"cloud.example.com":  addr("104.16.0.1"),
		"home.example.com":   addr("192.168.0.10"),
		"tail.example.com":   addr("100.64.0.9"),
		"both.example.com":   addr("192.168.0.10", "8.8.4.4"),
		"none.example.com":   nil,
	}
	a := &AutoHTTPS{published: func(_ context.Context, name string) ([]netip.Addr, bool) {
		addrs, known := dns[name]
		return addrs, known
	}}
	for _, c := range []struct {
		names  []string
		tunnel bool
		want   string
	}{
		{[]string{"direct.example.com"}, false, reachedDirectly},
		{[]string{"home.example.com"}, false, reachedAtHome},
		{[]string{"tail.example.com"}, false, reachedAtHome},
		{[]string{"both.example.com"}, false, reachedDirectly},
		{[]string{"home.example.com", "direct.example.com"}, false, reachedDirectly},
		{[]string{"none.example.com"}, false, reachedDirectly},
		{[]string{"unknown.example.com"}, false, reachedDirectly},
		{[]string{"*.example.com"}, false, reachedDirectly},
		{[]string{"nas.local"}, false, reachedDirectly},
		// A tunnel is on, but not every site needs to use it.
		{[]string{"direct.example.com"}, true, reachedDirectly},
		{[]string{"cloud.example.com"}, true, reachedByTunnel},
		{[]string{"none.example.com"}, true, reachedByTunnel},
		{[]string{"unknown.example.com"}, true, reachedByTunnel},
		{[]string{"home.example.com"}, true, reachedAtHome},
		{[]string{"*.example.com"}, true, reachedByTunnel},
	} {
		if got := a.reached(context.Background(), c.names, c.tunnel); got != c.want {
			t.Errorf("%v (tunnel %v): %q, want %q", c.names, c.tunnel, got, c.want)
		}
	}
}

func TestCheckable(t *testing.T) {
	dns := map[string][]netip.Addr{
		"ok.example.com":   {netip.MustParseAddr("8.8.4.4")},
		"home.example.com": {netip.MustParseAddr("192.168.0.10")},
		"none.example.com": nil,
	}
	published := func(_ context.Context, name string) ([]netip.Addr, bool) {
		addrs, known := dns[name]
		return addrs, known
	}
	for name, code := range map[string]string{
		"ok.example.com": "", "unknown.example.com": "", "none.example.com": "dns_missing", "home.example.com": "private_address",
	} {
		err := checkable(context.Background(), published, []string{"ok.example.com", name})
		got := ""
		if err != nil {
			got = model.CertificateFailure(err.Error())
		}
		if got != code {
			t.Errorf("%s: %q (%v), want %q", name, got, err, code)
		}
	}
	if err := checkable(context.Background(), nil, []string{"none.example.com"}); err != nil {
		t.Errorf("an authority of one's own: %v", err)
	}
}
