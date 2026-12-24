package handler

import (
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"nginx-proxy-guard/internal/service"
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

// A site that refuses NPG's own address, by an access list or a ban, says
// nothing about its WAF.
func TestWAFTestOnASiteThatRefusesAnyway(t *testing.T) {
	var asked int
	site := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		asked++
		w.WriteHeader(http.StatusForbidden)
	}))
	defer site.Close()
	h := NewWAFTestHandler()
	_, all := wafTest(t, h, true, `{"target_url":"`+site.URL+`"}`)
	if len(all) != len(attackPatterns) || asked != 1 {
		t.Fatalf("%d results, asked %d times", len(all), asked)
	}
	for _, r := range all {
		if r.Blocked || r.Code != "refuses_anyway" || r.StatusCode != http.StatusForbidden {
			t.Errorf("%s reads as %+v", r.AttackType, r)
		}
	}
	if _, one := wafTest(t, h, false, `{"target_url":"`+site.URL+`","attack_type":"xss_script"}`); one[0].Blocked || one[0].Code != "refuses_anyway" {
		t.Errorf("one attack reads as %+v", one[0])
	}
}

// Every request carries the mark that keeps it from counting towards a ban, the
// scanner attacks with a User-Agent of their own included.
func TestWAFTestRequestsAreMarked(t *testing.T) {
	site := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !service.IsAttackTest(r.Referer()) {
			t.Errorf("%s (%s) has no mark: %q", r.URL, r.UserAgent(), r.Referer())
		}
	}))
	defer site.Close()
	if _, all := wafTest(t, NewWAFTestHandler(), true, `{"target_url":"`+site.URL+`"}`); len(all) != len(attackPatterns) {
		t.Fatalf("%d results", len(all))
	}
	if service.IsAttackTest("https://npg-test-SOMETHING.invalid/") || service.IsAttackTest("") {
		t.Error("anybody can make a mark")
	}
}

// What stands at an address somebody typed is not told.
func TestWAFTestDoesNotDescribeOtherServers(t *testing.T) {
	h := NewWAFTestHandler()
	silent, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer silent.Close()
	go func() {
		for {
			c, err := silent.Accept()
			if err != nil {
				return
			}
			c.Write([]byte("SSH-2.0-Example_9.9\r\n"))
			c.Close()
		}
	}()
	var texts []string
	for _, address := range []string{"http://127.0.0.1:1", "http://" + silent.Addr().String()} {
		_, one := wafTest(t, h, false, `{"target_url":"`+address+`","attack_type":"xss_script"}`)
		if one[0].Code != "no_answer" || strings.Contains(one[0].Error, "Example") {
			t.Errorf("%s reads as %+v", address, one[0])
		}
		texts = append(texts, one[0].Error)
	}
	if texts[0] != texts[1] {
		t.Errorf("a closed port and another service read differently: %q", texts)
	}
}
