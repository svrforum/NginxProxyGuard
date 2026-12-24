package handler

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func wafTest(t *testing.T, h *WAFTestHandler, all bool, body string) (int, []WAFTestResult) {
	t.Helper()
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/", strings.NewReader(body))
	if all {
		h.TestAll(rec, req)
	} else {
		h.Test(rec, req)
	}
	if rec.Code != http.StatusOK {
		return rec.Code, nil
	}
	raw := rec.Body.String()
	if !all {
		raw = "[" + raw + "]"
	}
	var results []WAFTestResult
	if err := json.Unmarshal([]byte(raw), &results); err != nil {
		t.Fatal(err)
	}
	return rec.Code, results
}

// A test that reached nobody is not a blocked attack.
func TestWAFTestWithoutAnAnswer(t *testing.T) {
	h := NewWAFTestHandler()
	_, one := wafTest(t, h, false, `{"target_url":"http://127.0.0.1:1","attack_type":"xss_script"}`)
	if one[0].Blocked || one[0].Error == "" || one[0].StatusCode != 0 {
		t.Errorf("a refused connection reads as %+v", one[0])
	}
	_, all := wafTest(t, h, true, `{"target_url":"http://127.0.0.1:1"}`)
	if len(all) != len(attackPatterns) {
		t.Fatalf("%d results for %d attacks", len(all), len(attackPatterns))
	}
	for _, r := range all {
		if r.Blocked || r.Error == "" {
			t.Errorf("%s reads as %+v", r.AttackType, r)
		}
	}
}

// Naming a host is enough: NPG's own nginx is asked, over HTTPS when it has a
// certificate for the name.
func TestWAFTestAsksNginxForTheHost(t *testing.T) {
	seen := map[string]string{}
	answer := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		scheme := "http"
		if r.TLS != nil {
			scheme = "https " + r.TLS.ServerName
		}
		seen[scheme] = r.Host
		if strings.Contains(r.RequestURI, "script") {
			w.WriteHeader(http.StatusForbidden)
		}
	})
	plain, secure := httptest.NewServer(answer), httptest.NewTLSServer(answer)
	defer plain.Close()
	defer secure.Close()
	h := &WAFTestHandler{nginxHTTP: plain.Listener.Addr().String(), nginxHTTPS: secure.Listener.Addr().String()}

	_, r := wafTest(t, h, false, `{"host_header":"photos.example.com","attack_type":"xss_script"}`)
	if !r[0].Blocked || r[0].StatusCode != 403 || seen["https photos.example.com"] != "photos.example.com" {
		t.Errorf("with a certificate: %+v, nginx saw %v", r[0], seen)
	}
	h.nginxHTTPS = "127.0.0.1:1"
	_, r = wafTest(t, h, false, `{"host_header":"photos.example.com","attack_type":"scanner_nikto"}`)
	if r[0].Blocked || r[0].StatusCode != 200 || seen["http"] != "photos.example.com" {
		t.Errorf("without one: %+v, nginx saw %v", r[0], seen)
	}
	if code, _ := wafTest(t, h, false, `{"attack_type":"xss_script"}`); code != http.StatusBadRequest {
		t.Errorf("neither a host nor an address: %d, want 400", code)
	}
}

// nginx refuses a request line with a space in it before the WAF sees it.
func TestWAFTestPatternsAreValidRequests(t *testing.T) {
	for name, pattern := range attackPatterns {
		if pattern.Query == "" && pattern.Header == "" {
			t.Errorf("%s sends nothing", name)
		}
		if i := strings.IndexFunc(pattern.Query, func(r rune) bool { return r <= ' ' || r > '~' }); i >= 0 {
			t.Errorf("%s has %q in its query", name, pattern.Query[i])
		}
	}
}
