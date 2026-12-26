package service

import (
	"reflect"
	"testing"

	"nginx-proxy-guard/internal/model"
)

// A trusted address lifts its own ban, not the ban of the range it lies in.
func TestTrustedAddressesLiftOnlyBansTheyCover(t *testing.T) {
	for name, c := range map[string]struct {
		trusted, banned, left []string
	}{
		"the same address":                       {[]string{"192.0.2.1"}, []string{"192.0.2.1", "192.0.2.2"}, []string{"192.0.2.2"}},
		"an address written as a range of one":   {[]string{"192.0.2.1"}, []string{"192.0.2.1/32"}, nil},
		"an address in a trusted range":          {[]string{"192.0.2.0/24"}, []string{"192.0.2.77", "198.51.100.1"}, []string{"198.51.100.1"}},
		"a range in a trusted range":             {[]string{"192.0.2.0/24"}, []string{"192.0.2.64/26"}, nil},
		"the same range":                         {[]string{"192.0.2.0/24"}, []string{"192.0.2.0/24"}, nil},
		"the first address of a banned range":    {[]string{"192.0.2.0"}, []string{"192.0.2.0/24"}, []string{"192.0.2.0/24"}},
		"a smaller range at the start of a ban":  {[]string{"192.0.2.0/28"}, []string{"192.0.2.0/24"}, []string{"192.0.2.0/24"}},
		"IPv6":                                   {[]string{"2001:db8::/32"}, []string{"2001:DB8:1::/48", "2001:db9::1"}, []string{"2001:db9::1"}},
		"an IPv4 range does not cover IPv6":      {[]string{"0.0.0.0/0"}, []string{"2001:db8::1", "192.0.2.1"}, []string{"2001:db8::1"}},
		"a ban nobody can read stays":            {[]string{"192.0.2.0/24"}, []string{"nonsense"}, []string{"nonsense"}},
		"a trusted entry nobody can read is out": {[]string{"nonsense", " 192.0.2.1 "}, []string{"192.0.2.1", "192.0.2.2"}, []string{"192.0.2.2"}},
	} {
		var bans []model.BannedIP
		for _, ip := range c.banned {
			bans = append(bans, model.BannedIP{IPAddress: ip})
		}
		var left []string
		for _, b := range filterBannedByTrustedIPs(bans, c.trusted) {
			left = append(left, b.IPAddress)
		}
		if !reflect.DeepEqual(left, c.left) {
			t.Errorf("%s: %v left banned, want %v", name, left, c.left)
		}
	}
}
