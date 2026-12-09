package model

import (
	"errors"
	"strings"
	"testing"
)

// ?search= on GET /redirect-hosts is free text, but text the database cannot
// take (invalid UTF-8, NUL and other control characters) and over-long text
// answer 400 instead of reaching SQL and failing there.
func TestValidateRedirectHostSearch(t *testing.T) {
	tests := []struct {
		name string
		in   string
		ok   bool
	}{
		{"empty means no search", "", true},
		{"a domain", "old.example.com", true},
		{"a target as the list shows it", "https://new.example.com/path?x=1", true},
		{"LIKE wildcards are just text", "50%_off", true},
		{"non-ASCII", "예시.example", true},
		{"exactly the limit, in characters", strings.Repeat("가", RedirectHostSearchMaxLen), true},
		{"one past the limit", strings.Repeat("a", RedirectHostSearchMaxLen+1), false},
		{"a NUL byte", "a\x00b", false},
		{"a line break", "a\nb", false},
		{"invalid UTF-8", "a\xffb", false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := ValidateRedirectHostSearch(tt.in)
			if (err == nil) != tt.ok {
				t.Fatalf("ValidateRedirectHostSearch(%q) = %v, want ok=%v", tt.in, err, tt.ok)
			}
			if err != nil && !errors.Is(err, ErrInvalidInput) {
				t.Errorf("error %v is not ErrInvalidInput", err)
			}
		})
	}
}
