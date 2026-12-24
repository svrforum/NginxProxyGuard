package handler

import (
	"encoding/json"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// auditTexts returns what the audit screen calls each action and each kind of
// target in one language.
func auditTexts(t *testing.T, lang string) (actions, resources map[string]string) {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("..", "..", "..", "ui", "src", "i18n", "locales", lang, "logs.json"))
	if err != nil {
		t.Fatal(err)
	}
	var file struct {
		Audit struct {
			Actions   map[string]string `json:"actions"`
			Resources map[string]string `json:"resources"`
		} `json:"audit"`
	}
	if err := json.Unmarshal(raw, &file); err != nil {
		t.Fatal(err)
	}
	return file.Audit.Actions, file.Audit.Resources
}

// action_label and the labels of /audit-logs/actions and /resource-types are
// the Korean words of the audit screen.
func TestAuditLabelsMatchTheScreen(t *testing.T) {
	actions, resources := auditTexts(t, "ko")
	for action, want := range actions {
		if got := formatActionLabel(action); got != want {
			t.Errorf("formatActionLabel(%q) = %q, the screen says %q", action, got, want)
		}
	}
	for resource, want := range resources {
		if got := formatResourceTypeLabel(resource); got != want {
			t.Errorf("formatResourceTypeLabel(%q) = %q, the screen says %q", resource, got, want)
		}
	}
}

// Whatever the code writes into the audit log has words on the screen in both
// languages: a missing one shows as a raw code, or in the wrong language.
func TestEveryAuditRowHasWords(t *testing.T) {
	var source strings.Builder
	for _, dir := range []string{".", "../service", "../middleware"} {
		files, err := filepath.Glob(filepath.Join(dir, "*.go"))
		if err != nil {
			t.Fatal(err)
		}
		for _, file := range files {
			if strings.HasSuffix(file, "_test.go") {
				continue
			}
			raw, err := os.ReadFile(file)
			if err != nil {
				t.Fatal(err)
			}
			source.Write(raw)
		}
	}
	find := func(pattern string) [][]string {
		found := regexp.MustCompile(pattern).FindAllStringSubmatch(source.String(), -1)
		if len(found) == 0 {
			t.Fatalf("nothing in the code matches %s: the audit calls look different now", pattern)
		}
		return found
	}

	actions := map[string]bool{"proxy_host_enabled": true, "proxy_host_disabled": true, "api_call": true, "api_call_error": true}
	resources := map[string]bool{}
	names := map[string]bool{}
	for _, call := range []string{
		`logEntry\(ctx, "([a-z0-9_]+)", "([a-z0-9_]+)"`,
		`logEntryWithUser\(ctx, "", [^"]*"([a-z0-9_]+)", "([a-z0-9_]+)"`,
		`Action:\s+"([a-z0-9_]+)",\s+Resource:\s+"([a-z0-9_]+)"`,
	} {
		for _, m := range find(call) {
			actions[m[1]], resources[m[2]] = true, true
		}
	}
	for _, m := range find(`\.LogSecurityFeatureUpdate\([^"]*"([a-z0-9_]+)"`) {
		actions[m[1]+"_enabled"], actions[m[1]+"_disabled"], resources[m[1]] = true, true, true
	}
	for _, call := range []string{
		`logEntry\(ctx, "[a-z0-9_]+", "([a-z0-9_]+)", "", "([^"]+)"`,
		`\.LogSecurityFeatureUpdate\([^"]*"([a-z0-9_]+)", "([^"]+)"`,
	} {
		for _, m := range find(call) {
			names[m[1]+"/"+m[2]] = true
		}
	}
	for _, m := range find(`\.LogSettingsUpdate\([^"]*"([^"]+)"`) {
		names["settings/"+m[1]] = true
	}
	for _, m := range find(`\.LogFail2banUpdate\([^"\n]*"([^"]+)"`) {
		names["fail2ban/"+m[1]] = true
	}
	delete(names, "settings/Cloudflare Tunnel") // a name in every language

	for _, lang := range []string{"ko", "en"} {
		knownActions, knownResources := auditTexts(t, lang)
		for action := range actions {
			if knownActions[action] == "" {
				t.Errorf("%s: no text audit.actions.%s", lang, action)
			}
		}
		for resource := range resources {
			if knownResources[resource] == "" {
				t.Errorf("%s: no text audit.resources.%s", lang, resource)
			}
		}
	}
	screen, err := os.ReadFile(filepath.Join("..", "..", "..", "ui", "src", "utils", "auditText.ts"))
	if err != nil {
		t.Fatal(err)
	}
	for name := range names {
		if !strings.Contains(string(screen), "'"+name+"':") {
			t.Errorf("auditText.ts has no words for the stored name %q", name)
		}
	}
}
