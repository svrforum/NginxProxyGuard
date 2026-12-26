package model

import (
	"errors"
	"fmt"
	"strings"
)

// NginxDirective is one directive of nginx text somebody wrote by hand.
type NginxDirective struct {
	Name  string // as nginx reads it: without quotes and escapes
	Depth int    // blocks around it
	Start int    // offset of its first byte
	End   int    // offset after its ";", or after the "}" of its block
}

var (
	errNginxTextLeaves = errors.New("has an unbalanced '}' that would break out of the managed server block")
	errNginxTextOpen   = errors.New("has a '{' without its '}'")
	errNginxTextEnd    = errors.New("ends inside a directive: a ';' or a closing quote is missing")
)

// ParseNginxText returns the directives of text in the order they begin, read
// the way nginx reads them (ngx_conf_read_token): "#" begins a comment and a
// quote a string only where a word could begin, "\" keeps the byte after it,
// and the "{" of "${" opens no block. A check that reads the text any other way
// checks something else than nginx runs.
//
// Without an error the text is whole: it stays inside the block it is put
// into, and what follows it there is read as if the text were not there.
func ParseNginxText(text string) ([]NginxDirective, error) {
	var (
		found []NginxDirective
		open  []int // the blocks around this place, as indexes of found

		name        string
		words       int // of the directive being read
		begin, from int // where it and its current word begin

		betweenWords                         = true
		comment, escaped, variable, unquoted bool
		quote                                byte
	)
	endWord := func(at int) {
		if words == 0 {
			name = unescapeNginxWord(text[from:at])
		}
		words++
	}
	endDirective := func(at int) {
		found = append(found, NginxDirective{Name: name, Depth: len(open), Start: begin, End: at + 1})
		if text[at] == '{' {
			open = append(open, len(found)-1)
		}
		words, betweenWords, unquoted = 0, true, false
	}

	for i := 0; i < len(text); i++ {
		c := text[i]
		if c == '\n' {
			comment = false
		}
		if comment {
			continue
		}
		if escaped {
			escaped = false
			continue
		}
		space := c == ' ' || c == '\t' || c == '\r' || c == '\n'

		if unquoted { // right after a closing quote
			switch {
			case space:
				betweenWords, unquoted = true, false
				continue
			case c == ';' || c == '{':
				endDirective(i)
				continue
			case c == ')':
				betweenWords, unquoted = true, false
			default:
				return nil, fmt.Errorf("has an unexpected %q after a quoted text", c)
			}
		}

		if betweenWords {
			switch {
			case space:
				continue
			case c == ';' || c == '{':
				if words == 0 {
					return nil, fmt.Errorf("has an unexpected %q", c)
				}
				endDirective(i)
				continue
			case c == '}':
				if words > 0 {
					return nil, fmt.Errorf("has an unexpected %q", c)
				}
				if len(open) == 0 {
					return nil, errNginxTextLeaves
				}
				found[open[len(open)-1]].End = i + 1
				open = open[:len(open)-1]
				continue
			case c == '#':
				comment = true
				continue
			}
			betweenWords, from = false, i
			if words == 0 {
				begin = i
			}
			switch c {
			case '\\':
				escaped = true
			case '$':
				variable = true
			case '"', '\'':
				quote, from = c, i+1
			}
			continue
		}

		if c == '{' && variable {
			continue
		}
		variable = false
		switch {
		case c == '\\':
			escaped = true
		case c == '$':
			variable = true
		case quote != 0:
			if c == quote {
				endWord(i)
				quote, unquoted = 0, true
			}
		case space:
			endWord(i)
			betweenWords = true
		case c == ';' || c == '{':
			endWord(i)
			endDirective(i)
		}
	}

	if words > 0 || !betweenWords {
		return nil, errNginxTextEnd
	}
	if len(open) > 0 {
		return nil, errNginxTextOpen
	}
	return found, nil
}

// unescapeNginxWord is a word as nginx stores it.
func unescapeNginxWord(word string) string {
	if !strings.Contains(word, `\`) {
		return word
	}
	return strings.NewReplacer(`\"`, `"`, `\'`, `'`, `\\`, `\`, `\t`, "\t", `\r`, "\r", `\n`, "\n").Replace(word)
}
