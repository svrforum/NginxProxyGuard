package nginx

import (
	"net/netip"
	"reflect"
	"testing"

	"nginx-proxy-guard/internal/model"
)

func bansOf(ips ...string) []model.BannedIP {
	var out []model.BannedIP
	for _, ip := range ips {
		out = append(out, model.BannedIP{IPAddress: ip})
	}
	return out
}

func TestStreamDeniesKeepsBansThatTouchNoTrustedAddress(t *testing.T) {
	got := streamDenies(bansOf("192.0.2.1", "198.51.100.0/24", "2001:db8::/32"), []string{"203.0.113.9", "2001:db9::1"})
	if want := []string{"192.0.2.1", "198.51.100.0/24", "2001:db8::/32"}; !reflect.DeepEqual(got, want) {
		t.Errorf("got %v, want %v", got, want)
	}
	if got := streamDenies(bansOf("192.0.2.1", "198.51.100.0/24"), []string{"192.0.2.0/24", "198.51.100.0/24"}); got != nil {
		t.Errorf("bans within trusted ranges are written: %v", got)
	}
}

// Every address of a banned range is denied, except the trusted ones.
func TestStreamDeniesLeavesTrustedAddressesOutOfABannedRange(t *testing.T) {
	trusted := []string{"192.0.2.0", "192.0.2.77", "192.0.2.128/28", "2001:db8::5"}
	var denies []netip.Prefix
	for _, d := range streamDenies(bansOf("192.0.2.0/24", "2001:db8::/120"), trusted) {
		denies = append(denies, netip.MustParsePrefix(d))
	}
	denied := func(a netip.Addr) bool {
		for _, d := range denies {
			if d.Contains(a) {
				return true
			}
		}
		return false
	}
	for _, r := range []string{"192.0.2.0/24", "2001:db8::/120"} {
		p := netip.MustParsePrefix(r)
		for a := p.Addr(); p.Contains(a); a = a.Next() {
			isTrusted := a.String() == "192.0.2.0" || a.String() == "192.0.2.77" || a.String() == "2001:db8::5" ||
				netip.MustParsePrefix("192.0.2.128/28").Contains(a)
			if denied(a) == isTrusted {
				t.Fatalf("%s: denied=%v, trusted=%v (denies %v)", a, denied(a), isTrusted, denies)
			}
		}
	}
	if denied(netip.MustParseAddr("192.0.3.1")) {
		t.Error("an address outside the ban is denied")
	}
}
