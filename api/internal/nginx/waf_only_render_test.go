package nginx

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"nginx-proxy-guard/internal/model"
)

// A rule switch writes the WAF file of a host and leaves its other file alone:
// that one may hold the last settings nginx took.
func TestWAFOnlyRenderLeavesTheHostFileAlone(t *testing.T) {
	m, _ := newRequestPathTestManager(t)
	host := &model.ProxyHost{ID: "00000000-0000-0000-0000-0000000000d1", DomainNames: []string{"a.example.com"}, Enabled: true,
		ForwardScheme: "http", ForwardHost: "192.0.2.10", ForwardPort: 80, WAFEnabled: true, WAFMode: "blocking", AdvancedConfig: "no_such_directive on;"}
	file := filepath.Join(m.configPath, GetConfigFilename(host))
	if err := os.WriteFile(file, []byte("last good"), 0644); err != nil {
		t.Fatal(err)
	}
	render := HostConfigRender{Data: ProxyHostConfigData{Host: host}, WAFExclusions: []model.WAFRuleExclusion{{RuleID: 942100, ScopeType: model.WAFScopeHost}}, WAFOnly: true}
	if err := m.RegenerateConfigsAtomic(context.Background(), []HostConfigRender{render}, true); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(file); string(b) != "last good" {
		t.Error("the host's config was written again")
	}
	if b, err := os.ReadFile(filepath.Join(m.modsecPath, "host_"+host.ID+".conf")); err != nil || !contains(string(b), "SecRuleRemoveById 942100") {
		t.Errorf("the rule is still on: %v", err)
	}
}
