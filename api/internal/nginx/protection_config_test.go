package nginx

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"nginx-proxy-guard/internal/model"
)

// What the panel calls a host's protection is computed apart from the file the
// generator writes. Every odd value a script may have stored must read the same
// in both.
func TestProtectionMatchesTheGeneratedConfig(t *testing.T) {
	for _, mode := range []string{"detection", "blocking", "DetectionOnly", "On", ""} {
		for _, sensitivity := range []int{-1, 0, 1, 2, 4, 5, 9} {
			for _, score := range []int{-3, 0, 1, 5, 40} {
				host := &model.ProxyHost{ID: "p1", DomainNames: []string{"a.example.com"}, BlockExploits: true,
					WAFEnabled: true, WAFMode: mode, WAFParanoiaLevel: sensitivity, WAFAnomalyThreshold: score}
				p := model.ProtectionOf(nil, host)
				m := NewManager(t.TempDir(), t.TempDir())
				m.modsecPath = t.TempDir()
				if err := m.GenerateHostWAFConfig(context.Background(), host, nil, nil); err != nil {
					t.Fatal(err)
				}
				b, err := os.ReadFile(filepath.Join(m.modsecPath, "host_p1.conf"))
				if err != nil {
					t.Fatal(err)
				}
				engine := map[string]string{model.WAFStateBlocking: "On", model.WAFStateLogOnly: "DetectionOnly"}[p.WAF]
				for _, want := range []string{
					"SecRuleEngine " + engine + "\n",
					fmt.Sprintf("setvar:tx.blocking_paranoia_level=%d", p.Sensitivity),
					fmt.Sprintf("setvar:tx.inbound_anomaly_score_threshold=%d,", p.Score),
				} {
					if !strings.Contains(string(b), want) {
						t.Fatalf("mode %q, sensitivity %d, score %d is shown as %+v, but the file has no %q", mode, sensitivity, score, *p, want)
					}
				}
			}
		}
	}
}
