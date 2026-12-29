package handler

import (
	"context"
	"fmt"
	"testing"
)

func TestParseBackend(t *testing.T) {
	for typed, want := range map[string]string{
		"192.0.2.10:8080":                 "http 192.0.2.10 8080 ok",
		"192.0.2.10":                      "http 192.0.2.10 80 ok",
		" https://nas.example.com ":       "https nas.example.com 443 ok given",
		"HTTPS://nas.example.com:8443/":   "https nas.example.com 8443 ok given",
		"[2001:db8::1]:3000":              "http 2001:db8::1 3000 ok",
		"http://[2001:db8::1]":            "http 2001:db8::1 80 ok given",
		"app:3000":                        "http app 3000 ok",
		"localhost:3000":                  "http localhost 3000 ok",
		"192.0.2.10:70000":                "http 192.0.2.10 70000 bad",
		"192.0.2.10:0":                    "http 192.0.2.10 0 bad",
		"http://192.0.2.10:8080/app":      "bad",
		"http://192.0.2.10:8080?x=1":      "bad",
		"http://user@192.0.2.10":          "bad",
		"ftp://192.0.2.10":                "bad",
		"192.0.2.10:80; return 200":       "bad",
		"http://192.0.2.10:8080 server_x": "bad",
		"":                                "bad",
	} {
		b, given := parseBackend(typed)
		got := "bad"
		if b.Valid || b.Host != "" && want != "bad" {
			got = fmt.Sprintf("%s %s %d %s", b.Scheme, b.Host, b.Port, map[bool]string{true: "ok", false: "bad"}[b.Valid])
			if given {
				got += " given"
			}
		}
		if got != want {
			t.Errorf("parseBackend(%q) = %q, want %q", typed, got, want)
		}
	}
}

func TestCheckBackend(t *testing.T) {
	// what a server answers to http and https; 0 is nothing
	for _, c := range []struct {
		name, typed string
		http, https int
		scheme      string
		answers     bool
	}{
		{"plain", "192.0.2.10:8080", 200, 0, "http", true},
		{"an error page is an answer", "192.0.2.10:8080", 502, 0, "http", true},
		{"only https", "192.0.2.10:8443", 0, 200, "https", true},
		{"nginx on an https port", "192.0.2.10:8443", 400, 200, "https", true},
		{"400 for another reason", "192.0.2.10:8080", 400, 0, "http", true},
		{"nothing", "192.0.2.10:8080", 0, 0, "http", false},
		{"the typed scheme is kept", "http://192.0.2.10:8443", 400, 200, "http", true},
	} {
		h := &ProxyHostHandler{probe: func(_ context.Context, scheme, _, _ string, _ int) int {
			return map[string]int{"http": c.http, "https": c.https}[scheme]
		}}
		if b := h.checkBackend(context.Background(), c.typed, ""); b.Scheme != c.scheme || b.Answers != c.answers {
			t.Errorf("%s: %s %v, want %s %v", c.name, b.Scheme, b.Answers, c.scheme, c.answers)
		}
	}
}
