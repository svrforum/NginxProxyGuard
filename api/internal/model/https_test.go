package model

import (
	"reflect"
	"testing"
	"time"
)

func TestCertificateCovers(t *testing.T) {
	names := []string{"*.example.com", "Example.org"}
	for host, want := range map[string]bool{
		"app.example.com":   true,
		"APP.example.com":   true,
		"app.example.com.":  true,
		"*.example.com":     true,
		"example.com":       false, // a wildcard does not cover its own domain
		"a.b.example.com":   false, // nor two labels
		"*.app.example.com": false,
		"example.org":       true,
		"www.example.org":   false,
		"com":               false,
	} {
		if got := CertificateCovers(names, host); got != want {
			t.Errorf("CertificateCovers(%q) = %v, want %v", host, got, want)
		}
	}
}

func TestIsPublicName(t *testing.T) {
	for name, want := range map[string]bool{
		"example.com": true, "*.example.co.kr": true, "app.example.xn--3e0b707e": true, "example.com.": true,
		"nas": false, "nas.local": false, "nas.LAN": false, "router.home.arpa": false, "192.0.2.1": false,
		"2001:db8::1": false, "db.internal": false, "*.home": false, "a.1": false, "": false,
	} {
		if got := IsPublicName(name); got != want {
			t.Errorf("IsPublicName(%q) = %v, want %v", name, got, want)
		}
	}
}

// The texts are what Let's Encrypt, lego and NPG store for a failed order.
func TestCertificateFailure(t *testing.T) {
	for want, messages := range map[string][]string{
		"": {""},
		"rate_limited": {
			`acme: error: 429 :: POST :: https://acme.example/new-order :: urn:ietf:params:acme:error:rateLimited :: too many certificates (5) already issued for this exact set of identifiers`,
		},
		"dns_missing": {
			`error: one or more domains had a problem: [app.example.com] acme: error: 400 :: urn:ietf:params:acme:error:dns :: DNS problem: NXDOMAIN looking up A for app.example.com - check that a DNS record exists for this domain`,
			`acme: error: 400 :: urn:ietf:params:acme:error:dns :: no valid A records found for app.example.com`,
		},
		"unreachable": {
			`acme: error: 400 :: urn:ietf:params:acme:error:connection :: 192.0.2.10: Fetching http://app.example.com/.well-known/acme-challenge/x: Timeout during connect (likely firewall problem)`,
			`acme: error: 400 :: urn:ietf:params:acme:error:connection :: 192.0.2.10: Fetching http://app.example.com/.well-known/acme-challenge/x: Connection refused`,
		},
		"front_https": {
			`acme: error: 400 :: urn:ietf:params:acme:error:connection :: 192.0.2.10: Fetching https://app.example.com/.well-known/acme-challenge/x: Error getting validation data`,
		},
		"wrong_server": {
			`acme: error: 403 :: urn:ietf:params:acme:error:unauthorized :: 192.0.2.10: Invalid response from http://app.example.com/.well-known/acme-challenge/x: 404`,
		},
		"caa":         {`acme: error: 403 :: urn:ietf:params:acme:error:caa :: CAA record for example.com prevents issuance`},
		"not_allowed": {`acme: error: 400 :: urn:ietf:params:acme:error:rejectedIdentifier :: The ACME server refuses to issue a certificate for this domain name, because it is forbidden by policy`},
		"interrupted": {`Issuance interrupted by API restart`},
		"authority_unreachable": {
			`failed to create ACME client: get directory at 'https://acme.example/directory': dial tcp: lookup acme.example: no such host`,
		},
		"other": {`something nobody has seen yet`},
	} {
		for _, m := range messages {
			if got := CertificateFailure(m); got != want {
				t.Errorf("CertificateFailure(%.80q) = %q, want %q", m, got, want)
			}
		}
	}
}

func TestNewHostHTTPS(t *testing.T) {
	now := time.Now()
	message := "acme: error: 400 :: urn:ietf:params:acme:error:dns :: no valid A records found"
	failed := &Certificate{Status: CertStatusError, Provider: CertProviderLetsEncrypt, ErrorMessage: &message, CreatedAt: now, RenewalAttemptedAt: &now}
	for _, c := range []struct {
		name  string
		cert  *Certificate
		state string
		code  string
	}{
		{"no certificate", nil, HTTPSFailed, "no_certificate"},
		{"pending", &Certificate{Status: CertStatusPending, Provider: CertProviderLetsEncrypt}, HTTPSWaiting, ""},
		{"failed", failed, HTTPSFailed, "dns_missing"},
		{"issued", &Certificate{Status: CertStatusIssued, IssuedAt: &now, CertificatePEM: "PEM"}, HTTPSActive, ""},
		{"restored from a backup, which has no issued_at", &Certificate{Status: CertStatusIssued, CertificatePEM: "PEM"}, HTTPSActive, ""},
		{"being renewed", &Certificate{Status: CertStatusRenewing, CertificatePEM: "PEM"}, HTTPSActive, ""},
		// A failed renewal does not take a working certificate away.
		{"failed renewal", &Certificate{Status: CertStatusError, IssuedAt: &now, ErrorMessage: &message, CertificatePEM: "PEM"}, HTTPSActive, ""},
		{"said to be issued, but there is none", &Certificate{Status: CertStatusIssued, Provider: CertProviderLetsEncrypt}, HTTPSFailed, "no_certificate"},
	} {
		h := NewHostHTTPS(c.cert)
		if h.State != c.state || h.Code != c.code {
			t.Errorf("%s: %s/%s, want %s/%s", c.name, h.State, h.Code, c.state, c.code)
		}
	}
	if NewHostHTTPS(failed).NextRetry == nil {
		t.Error("a failed certificate does not say when it is tried again")
	}
}

func TestTakenDomains(t *testing.T) {
	owners := map[string]DomainOwner{
		"app.example.com": {Kind: DomainOwnerProxy, ID: "1"},
		"www.example.com": {Kind: DomainOwnerRedirect, ID: "2"},
	}
	names := []string{"App.example.com", "www.example.com", "new.example.com"}
	if got, want := TakenDomains(names, nil, owners), []string{"App.example.com", "www.example.com (redirect host)"}; !reflect.DeepEqual(got, want) {
		t.Errorf("got %v, want %v", got, want)
	}
	if got := TakenDomains(names, []string{"app.EXAMPLE.com", "www.example.com"}, owners); got != nil {
		t.Errorf("a host cannot keep the names it had: %v", got)
	}
}
