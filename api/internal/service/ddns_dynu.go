package service

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"nginx-proxy-guard/internal/model"
)

// dynuUpdater syncs a managed DDNS record to Dynu via its REST API v2
// (https://api.dynu.com/v2) using the API-Key header. Credentials carry only an
// API key (model.DynuCredentials); the domain is resolved from the hostname, so
// the flow is: GET /dns (list domains) -> match -> GET /dns/{id} -> POST /dns/{id}
// with the domain's own settings and the new ipv4Address.
type dynuUpdater struct {
	client  *http.Client
	apiBase string // default https://api.dynu.com/v2
}

func newDynuUpdater() *dynuUpdater {
	return &dynuUpdater{client: &http.Client{Timeout: 15 * time.Second}, apiBase: "https://api.dynu.com/v2"}
}

type dynuDomain struct {
	ID   int64  `json:"id"`
	Name string `json:"name"`
}

func (u *dynuUpdater) do(ctx context.Context, method, url, apiKey string, body []byte) ([]byte, int, error) {
	var rdr io.Reader
	if body != nil {
		rdr = bytes.NewReader(body)
	}
	req, err := http.NewRequestWithContext(ctx, method, url, rdr)
	if err != nil {
		return nil, 0, err
	}
	req.Header.Set("API-Key", apiKey)
	req.Header.Set("Accept", "application/json")
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := u.client.Do(req)
	if err != nil {
		return nil, 0, err
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	return raw, resp.StatusCode, nil
}

// matchDynuDomain returns the account domain whose name equals the hostname, or
// (subdomain case) the longest domain name that is a suffix of the hostname.
func matchDynuDomain(domains []dynuDomain, hostname string) (dynuDomain, bool) {
	var best dynuDomain
	found := false
	for _, d := range domains {
		if d.Name == hostname {
			return d, true
		}
		if strings.HasSuffix(hostname, "."+d.Name) && len(d.Name) > len(best.Name) {
			best = d
			found = true
		}
	}
	return best, found
}

func (u *dynuUpdater) Update(ctx context.Context, rec model.DDNSRecord, rawCreds json.RawMessage, ip string) error {
	var c model.DynuCredentials
	if err := json.Unmarshal(rawCreds, &c); err != nil {
		return fmt.Errorf("dynu: bad credentials: %w", err)
	}
	if strings.TrimSpace(c.APIKey) == "" {
		// A key of only spaces gets past the save-time check; either way the
		// stored provider is the operator's to fix: 400, not 500 (#312).
		return fmt.Errorf("%w: dynu: missing api_key", model.ErrInvalidCredentials)
	}

	// 1. List the account's domains and match one to this hostname.
	raw, code, err := u.do(ctx, http.MethodGet, u.apiBase+"/dns", c.APIKey, nil)
	if err != nil {
		return err
	}
	if code != http.StatusOK {
		// Dynu answers a wrong API key with 401 here; ddnsStatusError tags it
		// so the sync handler can answer 400 instead of 500 (#312).
		return ddnsStatusError(code, "dynu: list domains failed (%d): %s", code, strings.TrimSpace(string(raw)))
	}
	var list struct {
		Domains []json.RawMessage `json:"domains"`
	}
	if err := json.Unmarshal(raw, &list); err != nil {
		return fmt.Errorf("dynu: bad domains response: %s", strings.TrimSpace(string(raw)))
	}
	domains := make([]dynuDomain, 0, len(list.Domains))
	listed := make(map[int64]json.RawMessage, len(list.Domains))
	for _, r := range list.Domains {
		var d dynuDomain
		if json.Unmarshal(r, &d) == nil {
			domains = append(domains, d)
			listed[d.ID] = r
		}
	}
	dom, ok := matchDynuDomain(domains, rec.Hostname)
	if !ok {
		return fmt.Errorf("%w: dynu: no domain in this Dynu account matches %q", model.ErrInvalidInput, rec.Hostname)
	}

	// 2. Update the domain's IPv4 address (Dynu's DDNS-managed A record).
	// POST /dns/{id} replaces the whole domain: a field left out goes back to
	// its default. Sending only name+ipv4Address turned the operator's
	// wildcard off on every sync and reset TTL and IPv6 the same way (#435).
	// Start from the domain as Dynu has it and change only the address.
	fields := u.domainSettings(ctx, c.APIKey, dom, listed[dom.ID])
	fields["name"], _ = json.Marshal(dom.Name)
	fields["ipv4Address"], _ = json.Marshal(ip)
	body, _ := json.Marshal(fields)
	raw, code, err = u.do(ctx, http.MethodPost, fmt.Sprintf("%s/dns/%d", u.apiBase, dom.ID), c.APIKey, body)
	if err != nil {
		return err
	}
	if code != http.StatusOK {
		return ddnsStatusError(code, "dynu: update failed (%d): %s", code, strings.TrimSpace(string(raw)))
	}
	return nil
}

// dynuReadOnlyFields are returned by GET /dns but are not settings: they are
// left out of the update body.
var dynuReadOnlyFields = []string{"statusCode", "id", "unicodeName", "token", "state", "createdOn", "updatedOn"}

// domainSettings returns the domain's current fields for the update body.
// GET /dns/{id} is the full record; when it fails or does not describe this
// domain, the entry from the list is used instead, which carries the same
// settings for the fields it has.
func (u *dynuUpdater) domainSettings(ctx context.Context, apiKey string, dom dynuDomain, listed json.RawMessage) map[string]json.RawMessage {
	pick := func(raw []byte) map[string]json.RawMessage {
		var m map[string]json.RawMessage
		if json.Unmarshal(raw, &m) != nil {
			return nil
		}
		var d dynuDomain
		if json.Unmarshal(raw, &d) != nil || d.ID != dom.ID {
			return nil
		}
		for _, k := range dynuReadOnlyFields {
			delete(m, k)
		}
		return m
	}
	if raw, code, err := u.do(ctx, http.MethodGet, fmt.Sprintf("%s/dns/%d", u.apiBase, dom.ID), apiKey, nil); err == nil && code == http.StatusOK {
		if m := pick(raw); m != nil {
			return m
		}
	}
	if m := pick(listed); m != nil {
		return m
	}
	return map[string]json.RawMessage{}
}
