package model

import (
	"errors"
	"strings"
	"testing"
)

// ?search= on GET /banned-ips matches part of an address. Text no address can
// contain answers 400 rather than an empty page, so a caller learns its query
// was unusable.
func TestValidateBannedIPSearch(t *testing.T) {
	tests := []struct {
		name string
		in   string
		ok   bool
	}{
		{"empty means no search", "", true},
		{"an IPv4 prefix", "192.0.2.", true},
		{"a whole IPv4 address", "192.0.2.10", true},
		{"IPv6 in either case", "2001:DB8::a", true},
		{"a CIDR", "10.0.0.0/8", true},
		{"exactly the column width", strings.Repeat("1", BannedIPSearchMaxLen), true},
		{"one past the column width", strings.Repeat("1", BannedIPSearchMaxLen+1), false},
		{"a hostname", "host.example.com", false},
		{"a LIKE wildcard", "192.%", false},
		{"an underscore", "192_0", false},
		{"a backslash", `192\`, false},
		{"a space inside", "192. 0", false},
		{"a quote", "1' OR '1'='1", false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := ValidateBannedIPSearch(tt.in)
			if (err == nil) != tt.ok {
				t.Fatalf("ValidateBannedIPSearch(%q) = %v, want ok=%v", tt.in, err, tt.ok)
			}
			if err != nil && !errors.Is(err, ErrInvalidInput) {
				t.Errorf("error %v is not ErrInvalidInput", err)
			}
		})
	}
}
