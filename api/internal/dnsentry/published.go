package dnsentry

import (
	"context"
	"net"
	"net/netip"
	"strings"
	"time"

	"github.com/miekg/dns"
	"golang.org/x/net/publicsuffix"

	"nginx-proxy-guard/internal/model"
)

const (
	publishedTimeout = 4 * time.Second // for all of it
	publishedQuery   = 1500 * time.Millisecond
	publishedServers = 3 // name servers asked per zone
	publishedSteps   = 4 // CNAMEs and delegations followed
)

// Published returns the addresses a name has in public DNS, asked of the name
// servers of its own zone. known is false when they gave no clear answer.
//
// The resolver this machine uses is not asked for the name: it remembers for
// minutes to hours that a name does not exist, so a look too early would keep a
// new site unreachable for everyone who uses the same resolver.
func Published(ctx context.Context, name string) (addrs []netip.Addr, known bool) {
	ctx, cancel := context.WithTimeout(ctx, publishedTimeout)
	defer cancel()
	return publishedWith(ctx, name, zoneServers, askServer)
}

type (
	serversFunc func(ctx context.Context, zone string) []string
	askFunc     func(ctx context.Context, server, name string, qtype uint16) (*dns.Msg, error)
)

func publishedWith(ctx context.Context, name string, servers serversFunc, ask askFunc) (addrs []netip.Addr, known bool) {
	name = strings.TrimSuffix(strings.ToLower(name), ".")
	from := servers(ctx, publicZone(name))
	for step := 0; step < publishedSteps && len(from) > 0; step++ {
		var target string
		var deeper []string
		for _, qtype := range []uint16{dns.TypeA, dns.TypeAAAA} {
			for _, server := range from {
				m, err := ask(ctx, server, name, qtype)
				if err != nil || m == nil || m.Rcode != dns.RcodeSuccess && m.Rcode != dns.RcodeNameError {
					continue // this one does not know; ask the next
				}
				if !m.Authoritative || m.RecursionAvailable {
					// A delegation to a deeper zone, or a resolver in between that
					// answers in the name of the server. One with records of its
					// own for the home network calls those authoritative, but it
					// offers recursion, which the servers of a public zone do not.
					deeper = delegatedTo(ctx, m, name)
					if len(deeper) == 0 {
						continue
					}
					break
				}
				known = true
				found, cname := addressesIn(m)
				addrs = append(addrs, found...)
				if target == "" {
					target = cname
				}
				break
			}
		}
		switch {
		case len(addrs) > 0:
			return addrs, true
		case target != "":
			// The other name may be in another zone.
			name, known = target, false
			from = servers(ctx, publicZone(name))
		case !known && len(deeper) > 0:
			from = deeper
		default:
			return nil, known
		}
	}
	return nil, false
}

func addressesIn(m *dns.Msg) (addrs []netip.Addr, cname string) {
	for _, rr := range m.Answer {
		switch rr := rr.(type) {
		case *dns.A:
			if a, ok := netip.AddrFromSlice(rr.A); ok {
				addrs = append(addrs, a.Unmap())
			}
		case *dns.AAAA:
			if a, ok := netip.AddrFromSlice(rr.AAAA); ok {
				addrs = append(addrs, a)
			}
		case *dns.CNAME:
			cname = strings.TrimSuffix(strings.ToLower(rr.Target), ".")
		}
	}
	return addrs, cname
}

// delegatedTo returns the servers an answer refers to for a zone the name is in.
func delegatedTo(ctx context.Context, m *dns.Msg, name string) []string {
	glue := map[string]string{}
	for _, rr := range m.Extra {
		if a, ok := rr.(*dns.A); ok {
			glue[strings.ToLower(a.Hdr.Name)] = a.A.String()
		}
	}
	var out []string
	for _, rr := range m.Ns {
		ns, ok := rr.(*dns.NS)
		if !ok || !dns.IsSubDomain(ns.Hdr.Name, dns.Fqdn(name)) || len(out) == publishedServers {
			continue
		}
		ip := glue[strings.ToLower(ns.Ns)]
		if ip == "" {
			ip = hostAddress(ctx, ns.Ns)
		}
		if outside(ip) {
			out = append(out, net.JoinHostPort(ip, "53"))
		}
	}
	return out
}

// publicZone returns the zone to start from: the domain somebody registered, or
// the shared one it is under (duckdns.org), which exists for certain.
func publicZone(name string) string {
	suffix, icann := publicsuffix.PublicSuffix(name)
	if !icann && strings.Contains(suffix, ".") {
		return suffix
	}
	if zone, err := publicsuffix.EffectiveTLDPlusOne(name); err == nil {
		return zone
	}
	return name
}

func zoneServers(ctx context.Context, zone string) []string {
	list, err := net.DefaultResolver.LookupNS(ctx, zone+".")
	if err != nil {
		return nil
	}
	var out []string
	for _, ns := range list {
		if ip := hostAddress(ctx, ns.Host); outside(ip) {
			out = append(out, net.JoinHostPort(ip, "53"))
		}
		if len(out) == publishedServers {
			break
		}
	}
	return out
}

// outside reports whether a name server is on the internet. One in the home
// network answers for the home network: what it says about a name is not what a
// certificate authority sees.
func outside(ip string) bool {
	a, err := netip.ParseAddr(ip)
	return err == nil && !model.IsHomeAddress(a)
}

// hostAddress returns an IPv4 address of a name server: the API container often
// has no IPv6.
func hostAddress(ctx context.Context, host string) string {
	addrs, err := net.DefaultResolver.LookupNetIP(ctx, "ip4", strings.TrimSuffix(host, ".")+".")
	if err != nil || len(addrs) == 0 {
		return ""
	}
	return addrs[0].Unmap().String()
}

func askServer(ctx context.Context, server, name string, qtype uint16) (*dns.Msg, error) {
	m := new(dns.Msg)
	m.SetQuestion(dns.Fqdn(name), qtype)
	m.RecursionDesired = false
	answer, _, err := (&dns.Client{Timeout: publishedQuery}).ExchangeContext(ctx, m, server)
	return answer, err
}
