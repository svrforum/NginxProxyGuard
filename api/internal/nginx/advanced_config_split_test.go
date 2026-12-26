package nginx

import (
	"strings"
	"testing"
)

// Whole directives move, however they are spread over lines, and nothing nginx
// would read is trimmed.
func TestSplitAdvancedConfigKeepsDirectivesWhole(t *testing.T) {
	for _, tc := range []struct{ text, server, location string }{
		{"ssl_ciphers\n  A:\n  B;\nproxy_buffering off;", "ssl_ciphers\n  A:\n  B;", "proxy_buffering off;"},
		{"if ($a) {\n  set $b 1; }\nssl_stapling off;\n# note", "ssl_stapling off;", "if ($a) {\n  set $b 1; }\n# note"},
		{"add_header X \"\nssl_stapling off;\n\";", "", "add_header X \"\nssl_stapling off;\n\";"},
		{"\u00a0x 1;\n", "", "\u00a0x 1;"},
	} {
		if server, location := splitAdvancedConfigByContext(tc.text); server != tc.server || location != tc.location {
			t.Errorf("%q: got server %q, location %q", tc.text, server, location)
		}
	}
}

// A host with advanced settings serves no file of the container by default,
// unless an old text sets a folder itself: nginx takes "root" once.
func TestAdvancedConfigServesNoLocalFiles(t *testing.T) {
	const id = "00000000-0000-0000-0000-000000000c31"
	for text, want := range map[string]int{
		"":                            0,
		"location /a { return 204; }": 1,
		"proxy_buffering off;":        1,
		"root /old;\nlocation /a { return 204; }": 0,
	} {
		host := goldenBaseHost(id, "files.example.com")
		host.AdvancedConfig = text
		out := generateForTest(t, ProxyHostConfigData{Host: host, GlobalSettings: baseGlobalSettings()})
		if got := strings.Count(out, "\n    root /nonexistent;\n"); got != want {
			t.Errorf("%q: %d times, want %d", text, got, want)
		}
	}
}
