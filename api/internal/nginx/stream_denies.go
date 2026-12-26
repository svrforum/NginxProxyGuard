package nginx

import (
	"net/netip"

	"nginx-proxy-guard/internal/model"
)

// streamDenies returns what a TCP/UDP host denies for its bans. nginx takes the
// first allow or deny line that fits, not the smallest range as the geo of a
// web host does, so a banned range is written as the ranges around the trusted
// addresses in it. An `allow` line in front would let them in as well, but past
// every other rule of the server.
func streamDenies(banned []model.BannedIP, trusted []string) []string {
	holes := make([]netip.Prefix, 0, len(trusted))
	for _, entry := range trusted {
		if p, ok := model.ParseIPRange(entry); ok {
			holes = append(holes, p)
		}
	}
	var denies []string
	for _, b := range banned {
		ban, ok := model.ParseIPRange(b.IPAddress)
		if !ok {
			denies = append(denies, b.IPAddress)
			continue
		}
		left, cut := []netip.Prefix{ban}, false
		for _, hole := range holes {
			if !ban.Overlaps(hole) {
				continue
			}
			cut = true
			var rest []netip.Prefix
			for _, p := range left {
				rest = append(rest, rangeWithout(p, hole)...)
			}
			left = rest
		}
		if !cut {
			denies = append(denies, b.IPAddress)
			continue
		}
		for _, p := range left {
			denies = append(denies, p.String())
		}
	}
	return denies
}

// rangeWithout returns the ranges that are left of p when hole is taken out.
func rangeWithout(p, hole netip.Prefix) []netip.Prefix {
	if !p.Overlaps(hole) {
		return []netip.Prefix{p}
	}
	if hole.Bits() <= p.Bits() {
		return nil
	}
	upper := p.Addr().AsSlice()
	upper[p.Bits()/8] |= 0x80 >> (p.Bits() % 8)
	second, _ := netip.AddrFromSlice(upper)
	return append(
		rangeWithout(netip.PrefixFrom(p.Addr(), p.Bits()+1), hole),
		rangeWithout(netip.PrefixFrom(second, p.Bits()+1), hole)...)
}
