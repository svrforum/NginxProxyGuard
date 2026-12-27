package handler

import (
	"encoding/json"
	"testing"

	"nginx-proxy-guard/internal/repository"
)

// Versions before 3.0 stored the whole address of a blocklist in the audit log.
func TestAuditEntriesOfListsCarryNoKey(t *testing.T) {
	const raw = "https://lists.example.com/bad.txt?a=1&apikey=DEMOKEY"
	entry := func(resource string) repository.AuditLog {
		name := raw
		return repository.AuditLog{ResourceType: &resource, ResourceName: &name, Details: json.RawMessage(`{"url": "` + raw + `", "name": "` + raw + `"}`)}
	}

	list := entry("filter_subscription")
	hideListKeys(&list)
	const clean = "https://lists.example.com/bad.txt?a=[redacted]&apikey=[redacted]"
	var details map[string]string
	if err := json.Unmarshal(list.Details, &details); err != nil {
		t.Fatalf("details are no longer JSON: %v (%s)", err, list.Details)
	}
	if *list.ResourceName != clean || details["url"] != clean || details["name"] != clean {
		t.Errorf("name %q, details %v", *list.ResourceName, details)
	}

	other := entry("proxy_host")
	hideListKeys(&other)
	if *other.ResourceName != raw {
		t.Errorf("an entry about something else changed: %q", *other.ResourceName)
	}
	empty := repository.AuditLog{}
	hideListKeys(&empty)
}
