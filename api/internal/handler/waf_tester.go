package handler

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/url"
	"os"
	"slices"
	"time"

	"nginx-proxy-guard/internal/service"
)

type WAFTestHandler struct {
	// Where NPG's own nginx answers, for a test that names a host and no address.
	nginxHTTP, nginxHTTPS string
}

func NewWAFTestHandler() *WAFTestHandler {
	port := func(variable, fallback string) string {
		if p := os.Getenv(variable); p != "" {
			return p
		}
		return fallback
	}
	return &WAFTestHandler{
		nginxHTTP:  net.JoinHostPort("host.docker.internal", port("NGINX_HTTP_PORT", "80")),
		nginxHTTPS: net.JoinHostPort("host.docker.internal", port("NGINX_HTTPS_PORT", "443")),
	}
}

type WAFTestRequest struct {
	TargetURL   string `json:"target_url"`
	AttackType  string `json:"attack_type"`
	CustomValue string `json:"custom_value,omitempty"`
	// HostHeader is the site to ask for. Without target_url NPG's own nginx is asked.
	HostHeader  string `json:"host_header,omitempty"`
}

type WAFTestResult struct {
	AttackType  string `json:"attack_type"`
	TestURL     string `json:"test_url"`
	StatusCode  int    `json:"status_code"`
	Blocked     bool   `json:"blocked"`
	ResponseTime int64  `json:"response_time_ms"`
	Description string `json:"description"`
	// Error is why the test says nothing about the WAF: no answer came, or the
	// site refuses a harmless request too (Code no_answer, refuses_anyway).
	Error string `json:"error,omitempty"`
	Code  string `json:"code,omitempty"`
}

type attackPattern struct {
	Query       string
	Header      string
	HeaderValue string
	Description string
}

// attackPatterns are requests the WAF blocks at its lowest sensitivity. Queries
// are written the way they go over the wire: nginx answers 400 to a space in
// the request line, before the WAF has seen the request.
var attackPatterns = map[string]attackPattern{
	"sql_injection": {
		Query:       "id=1%27%20OR%20%271%27=%271",
		Description: "SQL Injection - Classic OR-based bypass",
	},
	"sql_injection_union": {
		Query:       "id=1%20UNION%20SELECT%20*%20FROM%20users--",
		Description: "SQL Injection - UNION-based attack",
	},
	"xss_script": {
		Query:       "q=%3Cscript%3Ealert(%27XSS%27)%3C/script%3E",
		Description: "XSS - Script tag injection",
	},
	"xss_event": {
		Query:       "q=%3Cimg%20src=x%20onerror=alert(1)%3E",
		Description: "XSS - Event handler injection",
	},
	"path_traversal": {
		Query:       "file=../../../../etc/passwd",
		Description: "Path Traversal - Directory traversal attack",
	},
	"path_traversal_encoded": {
		Query:       "file=..%2f..%2f..%2f..%2fetc%2fpasswd",
		Description: "Path Traversal - URL encoded",
	},
	"command_injection": {
		Query:       "cmd=%3Bcat%20/etc/passwd",
		Description: "Command Injection - Shell command",
	},
	"command_injection_pipe": {
		Query:       "cmd=%7Cls%20-la",
		Description: "Command Injection - Pipe command",
	},
	"scanner_sqlmap": {
		Header:      "User-Agent",
		HeaderValue: "sqlmap/1.0-dev",
		Description: "Scanner Detection - SQLMap user agent",
	},
	"scanner_nikto": {
		Header:      "User-Agent",
		HeaderValue: "Nikto/2.1.6",
		Description: "Scanner Detection - Nikto user agent",
	},
	"rce_php": {
		Query:       "file=php://filter/convert.base64-encode/resource=index.php",
		Description: "RCE - PHP wrapper attack",
	},
	"protocol_attack": {
		Query:       "q=%0d%0aSet-Cookie:%20x=1",
		Description: "Protocol Attack - Response header injection",
	},

}

// target is where the attacks go: the address of the request or, when it only
// names a host, NPG's own nginx, over HTTPS if it has a certificate for that name.
type wafTestTarget struct {
	base   *url.URL
	own    bool   // NPG's own nginx
	host   string // Host header; empty for the one of base
	mark   string // keeps the requests from getting NPG banned
	client *http.Client
}

const wafTestTimeout = 10 * time.Second

func (h *WAFTestHandler) target(ctx context.Context, address, host string) (*wafTestTarget, error) {
	tlsConfig := &tls.Config{InsecureSkipVerify: true} // self-signed certificates
	t := &wafTestTarget{host: host, own: address == "", mark: service.NewAttackTestMark()}
	if t.own {
		tlsConfig.ServerName = host
		t.base = &url.URL{Scheme: "http", Host: h.nginxHTTP}
		dialer := tls.Dialer{NetDialer: &net.Dialer{Timeout: 5 * time.Second}, Config: tlsConfig}
		if conn, err := dialer.DialContext(ctx, "tcp", h.nginxHTTPS); err == nil {
			conn.Close()
			t.base = &url.URL{Scheme: "https", Host: h.nginxHTTPS}
		}
	} else {
		base, err := url.Parse(address)
		if err != nil {
			return nil, err
		}
		t.base = base
	}
	t.client = &http.Client{
		Timeout:   wafTestTimeout,
		Transport: &http.Transport{TLSClientConfig: tlsConfig},
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse // Don't follow redirects
		},
	}
	return t, nil
}

// fire sends one attack and reports what became of it.
func (t *wafTestTarget) fire(ctx context.Context, attackType string, pattern attackPattern) (*WAFTestResult, error) {
	testURL := t.base.String()
	if pattern.Query != "" {
		testURL += "?" + pattern.Query
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, testURL, nil)
	if err != nil {
		return nil, err
	}
	if t.host != "" {
		req.Host = t.host
	}
	req.Header.Set("User-Agent", "NPG attack test")
	req.Header.Set("Referer", "https://"+t.mark+".invalid/")
	if pattern.Header != "" && pattern.HeaderValue != "" {
		req.Header.Set(pattern.Header, pattern.HeaderValue)
	}

	start := time.Now()
	resp, err := t.client.Do(req)
	result := &WAFTestResult{
		AttackType:   attackType,
		TestURL:      testURL,
		ResponseTime: time.Since(start).Milliseconds(),
		Description:  pattern.Description,
	}
	if err != nil {
		// What stands at an address somebody typed is not for everybody who may
		// change the WAF: a closed port and a machine that is not there read alike.
		result.Code, result.Error = "no_answer", "No answer from this address"
		if t.own {
			result.Error = SafeErrorDetail(err)
		} else {
			log.Printf("[WAFTest] No answer: %v", err)
		}
		return result, nil
	}
	defer resp.Body.Close()
	io.Copy(io.Discard, io.LimitReader(resp.Body, 1024))
	result.StatusCode = resp.StatusCode
	result.Blocked = resp.StatusCode == 403 || resp.StatusCode == 406 || resp.StatusCode == 429
	return result, nil
}

// silent sends a harmless request first and returns why attacks would tell
// nothing about the WAF, nil when they would.
func (t *wafTestTarget) silent(ctx context.Context) (*WAFTestResult, error) {
	first, err := t.fire(ctx, "", attackPattern{})
	if err != nil || first.Error == "" && !first.Blocked {
		return nil, err
	}
	if first.Blocked {
		first.Blocked, first.Code = false, "refuses_anyway"
		first.Error = fmt.Sprintf("The site answers a harmless request from NPG with %d as well", first.StatusCode)
	}
	return first, nil
}

// unanswered is the result of an attack that was not sent.
func (t *wafTestTarget) unanswered(attackType string, why *WAFTestResult) *WAFTestResult {
	return &WAFTestResult{AttackType: attackType, TestURL: t.base.String(), Description: attackPatterns[attackType].Description, StatusCode: why.StatusCode, Error: why.Error, Code: why.Code}
}

func (h *WAFTestHandler) Test(w http.ResponseWriter, r *http.Request) {
	var req WAFTestRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		httpJSONError(w, "Invalid request body", http.StatusBadRequest)
		return
	}

	if req.TargetURL == "" && req.HostHeader == "" {
		httpJSONError(w, "target_url is required", http.StatusBadRequest)
		return
	}

	pattern, exists := attackPatterns[req.AttackType]
	if !exists {
		httpJSONError(w, "Invalid attack_type", http.StatusBadRequest)
		return
	}
	target, err := h.target(r.Context(), req.TargetURL, req.HostHeader)
	if err != nil {
		httpJSONError(w, fmt.Sprintf("Invalid target URL: %v", err), http.StatusBadRequest)
		return
	}
	var result *WAFTestResult
	why, err := target.silent(r.Context())
	if err == nil {
		if why != nil {
			result = target.unanswered(req.AttackType, why)
		} else {
			result, err = target.fire(r.Context(), req.AttackType, pattern)
		}
	}
	if err != nil {
		httpJSONErrorWithDetails(w, "Failed to create request", http.StatusInternalServerError, SafeErrorDetail(err))
		return
	}

	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(result)
}

func (h *WAFTestHandler) ListPatterns(w http.ResponseWriter, r *http.Request) {
	type PatternInfo struct {
		ID          string `json:"id"`
		Category    string `json:"category"`
		Description string `json:"description"`
	}

	patterns := []PatternInfo{
		{ID: "sql_injection", Category: "SQL Injection", Description: "Classic OR-based bypass"},
		{ID: "sql_injection_union", Category: "SQL Injection", Description: "UNION-based attack"},
		{ID: "xss_script", Category: "XSS", Description: "Script tag injection"},
		{ID: "xss_event", Category: "XSS", Description: "Event handler injection"},
		{ID: "path_traversal", Category: "Path Traversal", Description: "Directory traversal attack"},
		{ID: "path_traversal_encoded", Category: "Path Traversal", Description: "URL encoded traversal"},
		{ID: "command_injection", Category: "Command Injection", Description: "Shell command injection"},
		{ID: "command_injection_pipe", Category: "Command Injection", Description: "Pipe command injection"},
		{ID: "scanner_sqlmap", Category: "Scanner Detection", Description: "SQLMap user agent"},
		{ID: "scanner_nikto", Category: "Scanner Detection", Description: "Nikto user agent"},
		{ID: "rce_php", Category: "RCE", Description: "PHP wrapper attack"},
		{ID: "protocol_attack", Category: "Protocol Attack", Description: "Response header injection"},
	}

	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(patterns)
}

func (h *WAFTestHandler) TestAll(w http.ResponseWriter, r *http.Request) {
	var req struct {
		TargetURL  string `json:"target_url"`
		HostHeader string `json:"host_header,omitempty"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		httpJSONError(w, "Invalid request body", http.StatusBadRequest)
		return
	}

	if req.TargetURL == "" && req.HostHeader == "" {
		httpJSONError(w, "target_url is required", http.StatusBadRequest)
		return
	}
	target, err := h.target(r.Context(), req.TargetURL, req.HostHeader)
	if err != nil {
		httpJSONError(w, fmt.Sprintf("Invalid target URL: %v", err), http.StatusBadRequest)
		return
	}

	types := make([]string, 0, len(attackPatterns))
	for attackType := range attackPatterns {
		types = append(types, attackType)
	}
	slices.Sort(types)
	results := make([]*WAFTestResult, 0, len(types))
	why, err := target.silent(r.Context())
	if err != nil {
		httpJSONErrorWithDetails(w, "Failed to create request", http.StatusInternalServerError, SafeErrorDetail(err))
		return
	}
	for _, attackType := range types {
		if why != nil {
			results = append(results, target.unanswered(attackType, why))
			continue
		}
		if result, err := target.fire(r.Context(), attackType, attackPatterns[attackType]); err == nil {
			results = append(results, result)
		}
	}


	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(results)
}
