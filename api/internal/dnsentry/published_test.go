package dnsentry

import (
	"context"
	"errors"
	"net/netip"
	"reflect"
	"testing"

	"github.com/miekg/dns"
)

func TestPublicZone(t *testing.T) {
	for name, want := range map[string]string{
		"app.example.com":        "example.com",
		"example.com":            "example.com",
		"a.b.example.co.kr":      "example.co.kr",
		"myhome.duckdns.org":     "duckdns.org", // the name below may not exist yet
		"app.myhome.duckdns.org": "duckdns.org",
	} {
		if got := publicZone(name); got != want {
			t.Errorf("publicZone(%q) = %q, want %q", name, got, want)
		}
	}
}

func TestPublished(t *testing.T) {
	answer := func(records ...string) *dns.Msg {
		m := &dns.Msg{MsgHdr: dns.MsgHdr{Authoritative: true}}
		for _, r := range records {
			rr, err := dns.NewRR(r)
			if err != nil {
				t.Fatal(err)
			}
			m.Answer = append(m.Answer, rr)
		}
		return m
	}
	refused := &dns.Msg{MsgHdr: dns.MsgHdr{Rcode: dns.RcodeRefused}}
	missing := &dns.Msg{MsgHdr: dns.MsgHdr{Rcode: dns.RcodeNameError, Authoritative: true}}
	// A resolver that answers in the name of the server.
	hijacked := &dns.Msg{MsgHdr: dns.MsgHdr{Rcode: dns.RcodeNameError}}
	// The same, with a record of its own for the home network.
	home := answer("app.example.com. 60 IN A 192.168.1.5")
	home.RecursionAvailable = true
	delegation := &dns.Msg{}
	for _, r := range []string{"home.example.com. 60 IN NS ns.home.example.com."} {
		rr, _ := dns.NewRR(r)
		delegation.Ns = append(delegation.Ns, rr)
	}
	glue, _ := dns.NewRR("ns.home.example.com. 60 IN A 192.0.2.53")
	delegation.Extra = []dns.RR{glue}

	for _, c := range []struct {
		name  string
		ask   map[string]*dns.Msg // "server name type"
		want  string
		known bool
	}{
		{"an address", map[string]*dns.Msg{"s1 app.example.com A": answer("app.example.com. 60 IN A 198.51.100.7"), "s1 app.example.com AAAA": answer()}, "198.51.100.7", true},
		{"only IPv6", map[string]*dns.Msg{"s1 app.example.com A": answer(), "s1 app.example.com AAAA": answer("app.example.com. 60 IN AAAA 2001:db8::7")}, "2001:db8::7", true},
		{"no such name", map[string]*dns.Msg{"s1 app.example.com A": missing, "s1 app.example.com AAAA": missing}, "", true},
		{"the first server refuses", map[string]*dns.Msg{"s1 app.example.com A": refused, "s2 app.example.com A": answer("app.example.com. 60 IN A 198.51.100.7"), "s1 app.example.com AAAA": refused, "s2 app.example.com AAAA": answer()}, "198.51.100.7", true},
		{"nobody answers", nil, "", false},
		{"a resolver in between", map[string]*dns.Msg{"s1 app.example.com A": hijacked, "s1 app.example.com AAAA": hijacked, "s2 app.example.com A": hijacked, "s2 app.example.com AAAA": hijacked}, "", false},
		{"a resolver in between with a record for the home network", map[string]*dns.Msg{"s1 app.example.com A": home, "s1 app.example.com AAAA": home, "s2 app.example.com A": home, "s2 app.example.com AAAA": home}, "", false},
		{"an alias in another zone", map[string]*dns.Msg{
			"s1 app.example.com A": answer("app.example.com. 60 IN CNAME myhome.duckdns.org."), "s1 app.example.com AAAA": answer("app.example.com. 60 IN CNAME myhome.duckdns.org."),
			"s1 myhome.duckdns.org A": answer("myhome.duckdns.org. 60 IN A 198.51.100.9"), "s1 myhome.duckdns.org AAAA": answer()}, "198.51.100.9", true},
		{"an alias to nothing", map[string]*dns.Msg{
			"s1 app.example.com A": answer("app.example.com. 60 IN CNAME gone.example.net."), "s1 app.example.com AAAA": answer("app.example.com. 60 IN CNAME gone.example.net."),
			"s1 gone.example.net A": missing, "s1 gone.example.net AAAA": missing}, "", true},
		{"an alias to itself", map[string]*dns.Msg{
			"s1 app.example.com A": answer("app.example.com. 60 IN CNAME app.example.com."), "s1 app.example.com AAAA": answer()}, "", false},
	} {
		addrs, known := publishedWith(context.Background(), "App.example.com.",
			func(context.Context, string) []string { return []string{"s1", "s2"} },
			func(_ context.Context, server, name string, qtype uint16) (*dns.Msg, error) {
				if m := c.ask[server+" "+name+" "+dns.TypeToString[qtype]]; m != nil {
					return m, nil
				}
				return nil, errors.New("timeout")
			})
		var want []netip.Addr
		if c.want != "" {
			want = []netip.Addr{netip.MustParseAddr(c.want)}
		}
		if !reflect.DeepEqual(addrs, want) || known != c.known {
			t.Errorf("%s: %v %v, want %v %v", c.name, addrs, known, want, c.known)
		}
	}

	// A subdomain handed to servers of its own.
	addrs, known := publishedWith(context.Background(), "app.home.example.com",
		func(context.Context, string) []string { return []string{"s1"} },
		func(_ context.Context, server, _ string, qtype uint16) (*dns.Msg, error) {
			if server == "s1" {
				return delegation, nil
			}
			if server == "192.0.2.53:53" && qtype == dns.TypeA {
				return answer("app.home.example.com. 60 IN A 198.51.100.8"), nil
			}
			return answer(), nil
		})
	if len(addrs) != 1 || !known {
		t.Errorf("a delegated subdomain: %v %v", addrs, known)
	}
}

func TestOutside(t *testing.T) {
	for ip, want := range map[string]bool{"198.51.100.53": true, "2001:db8::53": true, "192.168.0.5": false, "10.0.0.53": false, "127.0.0.11": false, "100.64.0.1": false, "": false} {
		if got := outside(ip); got != want {
			t.Errorf("outside(%q) = %v", ip, got)
		}
	}
}
