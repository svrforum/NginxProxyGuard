package model

import (
	"fmt"
	"unicode"
	"unicode/utf8"
)

// RedirectHostSearchMaxLen bounds ?search= on GET /redirect-hosts: a domain
// name (253) with room to spare, past anything typed to find one redirect.
const RedirectHostSearchMaxLen = 255

// ValidateRedirectHostSearch refuses a redirect host search the database
// could not take as text (invalid UTF-8, a NUL or another control character)
// or longer than RedirectHostSearchMaxLen characters, so it answers 400
// rather than 500. An empty search means no search.
func ValidateRedirectHostSearch(s string) error {
	if !utf8.ValidString(s) {
		return fmt.Errorf("%w: search is not valid UTF-8 text", ErrInvalidInput)
	}
	if n := utf8.RuneCountInString(s); n > RedirectHostSearchMaxLen {
		return fmt.Errorf("%w: search is %d characters, at most %d are accepted", ErrInvalidInput, n, RedirectHostSearchMaxLen)
	}
	for _, r := range s {
		if unicode.IsControl(r) {
			return fmt.Errorf("%w: search holds a control character", ErrInvalidInput)
		}
	}
	return nil
}
