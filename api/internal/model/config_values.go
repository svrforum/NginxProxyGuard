package model

import (
	"fmt"
	"net"
	"strings"
	"unicode"
)

// Several free-text fields end up on a single line of the generated nginx
// config, most of them inside a "#" comment: an access list's name and its
// rule descriptions, a ban reason, a Block Exploits rule name, a URI block
// rule description. nginx ends a comment at the first line break and reads
// what follows as configuration, so such text must stay on one line. The API
// refuses a value that would not (ValidateSingleLine), and the renderer folds
// rows saved before that check existed onto one line (SingleLine).

// HasLineBreakOrControl reports whether s holds a line break or another
// control character: C0 and C1 controls, DEL, and the Unicode line and
// paragraph separators.
func HasLineBreakOrControl(s string) bool {
	for _, r := range s {
		if isLineBreakOrControl(r) {
			return true
		}
	}
	return false
}

func isLineBreakOrControl(r rune) bool {
	return unicode.IsControl(r) || r == '\u2028' || r == '\u2029'
}

// ValidateSingleLine refuses a value with a line break or a control character
// in it, and one longer than maxLen bytes (0 means no limit). field names the
// value in the error.
func ValidateSingleLine(field, value string, maxLen int) error {
	if HasLineBreakOrControl(value) {
		return fmt.Errorf("%w: %s must not contain line breaks or control characters", ErrInvalidInput, field)
	}
	if maxLen > 0 && len(value) > maxLen {
		return fmt.Errorf("%w: %s exceeds maximum length of %d", ErrInvalidInput, field, maxLen)
	}
	return nil
}

// IsNginxWord reports whether s, written into a directive as it stands, is part
// of one word there: nothing in it ends the word or the directive, opens or
// closes a block or a quote, starts a comment or escapes what follows.
func IsNginxWord(s string) bool {
	return s != "" && !strings.ContainsFunc(s, func(r rune) bool {
		return unicode.IsSpace(r) || isLineBreakOrControl(r) || strings.ContainsRune(`;{}"'\#`, r)
	})
}

// NginxTrim takes away the whitespace around a value, which nginx skips: a
// stored "10g " works as well as "10g".
func NginxTrim(s string) string { return strings.Trim(s, " \t\r\n") }

// ValidateNginxWord refuses a value that is not one word (IsNginxWord). An empty
// value stands for the default. field names it in the error.
func ValidateNginxWord(field, value string) error {
	if value = NginxTrim(value); value != "" && !IsNginxWord(value) {
		return fmt.Errorf("%w: %s must be a single value, without spaces, quotes, backslashes or any of ; { } #", ErrInvalidInput, field)
	}
	return nil
}

// ValidateNginxWords is ValidateNginxWord for a directive that takes several
// values, separated by spaces or line breaks.
func ValidateNginxWords(field, value string) error {
	for _, word := range strings.Fields(value) {
		if !IsNginxWord(word) {
			return fmt.Errorf("%w: %s must not contain quotes, backslashes or any of ; { } #", ErrInvalidInput, field)
		}
	}
	return nil
}

// IsNginxArgument reports whether nginx reads s, with a ";" after it, as exactly
// one argument. Unlike IsNginxWord it accepts a quoted one.
func IsNginxArgument(s string) bool {
	arg, ok := RenderableURIBlockPattern(s)
	return ok && arg == s && !strings.HasSuffix(s, `\`)
}

// IsBackendAddress reports whether s can be written as the address of a server
// in a pool: a name, an IP address or a socket ("unix:/run/app.sock"). Whether
// there is such a server is for nginx to say. A leading "-" is no address, but
// an option to a command that is given one.
func IsBackendAddress(s string) bool {
	return IsNginxWord(s) && s[0] != '-'
}

// SingleLine replaces each run of line breaks and control characters in s
// with one space. Text without any comes back unchanged.
func SingleLine(s string) string {
	if !HasLineBreakOrControl(s) {
		return s
	}
	var b strings.Builder
	b.Grow(len(s))
	inRun := false
	for _, r := range s {
		if isLineBreakOrControl(r) {
			if !inRun {
				b.WriteByte(' ')
				inRun = true
			}
			continue
		}
		inRun = false
		b.WriteRune(r)
	}
	return b.String()
}

// IsIPOrCIDR reports whether s is an IP address or a CIDR range, written with
// nothing around it.
func IsIPOrCIDR(s string) bool {
	if net.ParseIP(s) != nil {
		return true
	}
	_, _, err := net.ParseCIDR(s)
	return err == nil
}
