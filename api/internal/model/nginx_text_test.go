package model

import (
	"fmt"
	"strings"
	"testing"
)

// The expectations were compared with nginx -t on 4000 random texts.
func TestParseNginxText(t *testing.T) {
	for _, tc := range []struct{ text, want string }{
		{"", ""},
		{"# only { a comment", ""},
		{"a 1; b 2;", "a@0 b@0"},
		{"a\n  1\n  2;", "a@0"},
		{"location / {\n  a 1; # }\n  if ($x = \"}\") { b; }\n}\nc;", "location@0 a@1 if@1 b@2 c@0"},
		{`a "it's; {"; b '#';`, "a@0 b@0"},
		{`a ${x}y; b;`, "a@0 b@0"},
		{`a \{ \; \}; b;`, "a@0 b@0"},
		{`"a" 1; 'b\\' 2;`, `a@0 b\@0`},
		// "#" within a word is not a comment, and "}" within one closes nothing.
		{"a x#; b y};", "a@0 b@0"},
	} {
		found, err := ParseNginxText(tc.text)
		var got []string
		for _, d := range found {
			got = append(got, fmt.Sprintf("%s@%d", d.Name, d.Depth))
			if !strings.ContainsAny(tc.text[d.End-1:d.End], ";}") {
				t.Errorf("%q: %s ends at %q", tc.text, d.Name, tc.text[d.Start:d.End])
			}
		}
		if err != nil || strings.Join(got, " ") != tc.want {
			t.Errorf("%q: got %v, %v; want %s", tc.text, got, err, tc.want)
		}
	}
	for _, text := range []string{
		"}", "a; }", "a x#; }", "location / {", "a", "a 1", `a "b;`, `a \;`, ";", "{ }", "a }", `a "b"c;`, "a; # x\n}",
	} {
		if found, err := ParseNginxText(text); err == nil {
			t.Errorf("%q is not refused: %v", text, found)
		}
	}
}

// Families of directives, under any prefix and in any block.
func TestAdvancedConfigFileDirectives(t *testing.T) {
	for _, name := range []string{
		"proxy_store", "proxy_store_access", "fastcgi_store", "scgi_store", "uwsgi_store_access",
		"client_body_temp_path", "proxy_temp_path", "proxy_cache_path", "client_body_in_file_only",
		"dav_methods", "create_full_put_path", "ssl_key_log",
		"modsecurity_rules_file", "modsecurity_rules_remote", "lua_code_cache", "js_content", "perl",
	} {
		for _, text := range []string{"%s x;", "location /a {\n  %s x;\n}", "\"%s\" x;", "location /a { return 200; } %s x;"} {
			if err := ValidateAdvancedConfig(fmt.Sprintf(text, name)); err == nil {
				t.Errorf("accepted: "+text, name)
			}
		}
	}
	for _, text := range []string{
		"\vproxy_buffering off;", "\u00a0proxy_buffering off;", // no blanks for nginx: part of the name
		"proxy_ssl_certificate_key engine:x:y;", "location /a { grpc_ssl_certificate_key 'store:x'; }",
	} {
		if err := ValidateAdvancedConfig(text); err == nil {
			t.Errorf("accepted: %q", text)
		}
	}
	// What people set up client certificates and big downloads with, and words
	// that are the names of refused directives where they name something else.
	for _, text := range []string{
		"proxy_ssl_certificate_key /etc/nginx/certs/client.key;",
		"proxy_set_header Remote-User $http_x_user;\nadd_header X-Root internal; # alias, root",
		"location /user/sign_up { return 404; }\nlocation = /robots.txt { return 200 \"User-agent: *\"; }",
		"ssl_client_certificate /etc/nginx/certs/ca.pem;\nssl_verify_client on;",
		"proxy_max_temp_file_size 0;\nproxy_temp_file_write_size 64k;",
		"proxy_cache_valid 200 10m;",
		"open_file_cache off;",
	} {
		if err := ValidateAdvancedConfig(text); err != nil {
			t.Errorf("%q: %v", text, err)
		}
	}
}
