package model

import (
	"crypto/x509"
	"encoding/pem"
	"net"
	"regexp"
	"strings"
	"time"
)

// States of a web host's HTTPS.
const (
	HTTPSActive  = "active"  // served over HTTPS
	HTTPSWaiting = "waiting" // the certificate is being obtained; HTTP until then
	HTTPSFailed  = "failed"  // it could not be obtained; HTTP
)

// HostHTTPS is how a web host's HTTPS stands.
type HostHTTPS struct {
	State      string     `json:"state"`
	ExpiresAt  *time.Time `json:"expires_at,omitempty"`
	SelfSigned bool       `json:"self_signed,omitempty"`
	Test       bool       `json:"test,omitempty"` // from Let's Encrypt's test service
	// Why it failed (see CertificateFailure) or, while waiting, dns_missing when
	// the name has no address yet; the authority's own words; and when it is
	// tried again by itself.
	Code      string     `json:"code,omitempty"`
	Message   string     `json:"message,omitempty"`
	NextRetry *time.Time `json:"next_retry,omitempty"`
	// RedirectPending: whether visitors are sent from HTTP to HTTPS is decided
	// when the certificate arrives.
	RedirectPending bool `json:"redirect_pending,omitempty"`
}

// NewHostHTTPS describes the HTTPS of a host with SSL switched on and this
// certificate, nil when the host has none.
func NewHostHTTPS(cert *Certificate) *HostHTTPS {
	switch {
	case cert == nil:
		return &HostHTTPS{State: HTTPSFailed, Code: "no_certificate"}
	case cert.CertificatePEM != "": // whatever its status and dates say: a restored one has no issued_at
		return &HostHTTPS{State: HTTPSActive, ExpiresAt: cert.ExpiresAt, SelfSigned: cert.Provider == CertProviderSelfSigned, Test: cert.Test}
	case cert.Status == CertStatusError:
		h := &HostHTTPS{State: HTTPSFailed, NextRetry: cert.NextRetry()}
		if cert.ErrorMessage != nil {
			h.Message = *cert.ErrorMessage
		}
		h.Code = CertificateFailure(h.Message)
		return h
	case cert.Status == CertStatusIssued, cert.Status == CertStatusExpired:
		// Nothing there and nobody orders it: before 2.79 a failed retry of a
		// certificate that was never issued left it "issued".
		return &HostHTTPS{State: HTTPSFailed, Code: "no_certificate"}
	default:
		return &HostHTTPS{State: HTTPSWaiting}
	}
}

// How a new web host gets HTTPS.
const (
	HTTPSExisting   = "existing"    // a certificate that covers its names is there
	HTTPSWeb        = "web"         // Let's Encrypt, which checks the site over port 80
	HTTPSDNS        = "dns"         // Let's Encrypt, which checks a DNS record NPG writes
	HTTPSSelfSigned = "self_signed" // behind the Cloudflare tunnel, which does not look at it
	HTTPSNone       = "none"        // not possible, see Reason
)

// HTTPSPlan is how a host with given names would get HTTPS, and why not.
type HTTPSPlan struct {
	Method string `json:"method"`
	// Reason of HTTPSNone: not_public (no authority knows such a name),
	// needs_dns_provider (a wildcard can only be checked through DNS),
	// private_address (the name leads into the home network, where only a check
	// through DNS works) or needs_permission (the caller may not order one).
	Reason string `json:"reason,omitempty"`
	// Certificate is the one that would be used.
	Certificate *HTTPSPlanCertificate `json:"certificate,omitempty"`
	// DNSProvider writes the record for HTTPSDNS.
	DNSProvider *HTTPSPlanProvider `json:"dns_provider,omitempty"`
	// Tunnel: visitors come through NPG's Cloudflare tunnel.
	Tunnel bool `json:"tunnel,omitempty"`
	// Staging: Let's Encrypt's test service is on, whose certificates browsers
	// do not trust.
	Staging bool `json:"staging,omitempty"`
}

type HTTPSPlanCertificate struct {
	ID        string     `json:"id"`
	Name      string     `json:"name"`
	ExpiresAt *time.Time `json:"expires_at,omitempty"`
}

type HTTPSPlanProvider struct {
	ID   string `json:"id"`
	Name string `json:"name"`
}

// CertificateCovers reports whether a certificate for names is valid for host,
// which may itself be a wildcard.
func CertificateCovers(names []string, host string) bool {
	host = strings.ToLower(strings.TrimSuffix(host, "."))
	_, parent, _ := strings.Cut(host, ".")
	for _, name := range names {
		name = strings.ToLower(strings.TrimSuffix(name, "."))
		if name == host || parent != "" && name == "*."+parent {
			return true
		}
	}
	return false
}

// Endings no public certificate authority issues for.
var privateEndings = map[string]bool{
	"local": true, "localhost": true, "localdomain": true, "lan": true, "home": true, "internal": true,
	"intranet": true, "corp": true, "private": true, "test": true, "invalid": true, "arpa": true, "onion": true,
}

// IsPublicName reports whether a public certificate authority could issue for
// name: a domain with a public ending, not an address or a home network name.
func IsPublicName(name string) bool {
	name = strings.ToLower(strings.TrimPrefix(strings.TrimSuffix(name, "."), "*."))
	last := name[strings.LastIndexByte(name, '.')+1:]
	return net.ParseIP(name) == nil && last != name && !privateEndings[last] && strings.ContainsFunc(last, func(r rune) bool { return r < '0' || r > '9' })
}

// certificateFailures maps what a certificate authority, or NPG itself, says
// about a failed order to a code the panel has words for. The first match wins.
var certificateFailures = []struct {
	pattern *regexp.Regexp
	code    string
}{
	{regexp.MustCompile(`(?i)ratelimited|too many (certificates|failed|new|registrations)`), "rate_limited"},
	{regexp.MustCompile(`(?i)acme:error:caa|\bCAA record`), "caa"},
	{regexp.MustCompile(`(?i)dns provider|DNS-01`), "dns_provider"},
	{regexp.MustCompile(`(?i)only private addresses`), "private_address"},
	{regexp.MustCompile(`(?i)NXDOMAIN|no valid A records|acme:error:dns|no address in DNS`), "dns_missing"},
	{regexp.MustCompile(`(?i)Fetching https://`), "front_https"},
	{regexp.MustCompile(`(?i)acme:error:connection|timeout during connect|connection refused|connection reset`), "unreachable"},
	{regexp.MustCompile(`(?i)invalid response from \S+ 403`), "blocked"},
	{regexp.MustCompile(`(?i)acme:error:unauthorized|invalid response from|key authorization file`), "wrong_server"},
	{regexp.MustCompile(`(?i)rejectedIdentifier|forbidden by policy`), "not_allowed"},
	{regexp.MustCompile(`(?i)interrupted by API restart`), "interrupted"},
	{regexp.MustCompile(`(?i)dial tcp|no such host|i/o timeout|context deadline`), "authority_unreachable"},
}

// CertificateFailure returns the code for a certificate's error message,
// "other" when nothing is known about it and "" without one.
func CertificateFailure(message string) string {
	if message == "" {
		return ""
	}
	for _, f := range certificateFailures {
		if f.pattern.MatchString(message) {
			return f.code
		}
	}
	return "other"
}

// IsTestCertificate reports whether a certificate comes from Let's Encrypt's
// test service, which browsers do not trust.
func IsTestCertificate(certificatePEM string) bool {
	cert := parseCertificate(certificatePEM)
	return cert != nil && strings.Contains(cert.Issuer.String(), "(STAGING)")
}

// CertificateIssuedAt returns from when a certificate is valid, nil when it
// cannot be read.
func CertificateIssuedAt(certificatePEM string) *time.Time {
	if cert := parseCertificate(certificatePEM); cert != nil {
		return &cert.NotBefore
	}
	return nil
}

func parseCertificate(certificatePEM string) *x509.Certificate {
	block, _ := pem.Decode([]byte(certificatePEM))
	if block == nil {
		return nil
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return nil
	}
	return cert
}

// Kinds of DomainOwner.
const (
	DomainOwnerProxy    = "proxy"
	DomainOwnerRedirect = "redirect"
)

// DomainOwner is the host that answers to a domain name.
type DomainOwner struct {
	Kind string `json:"kind"`
	ID   string `json:"id"`
}

// TakenDomains returns those of names that owners (by lower-cased name) have,
// except the ones in held: a host whose name another host has as well, from
// before this was checked, can still be saved with it.
func TakenDomains(names, held []string, owners map[string]DomainOwner) []string {
	own := map[string]bool{}
	for _, n := range held {
		own[strings.ToLower(n)] = true
	}
	var taken []string
	for _, n := range names {
		key := strings.ToLower(n)
		owner, ok := owners[key]
		if !ok || own[key] {
			continue
		}
		if owner.Kind == DomainOwnerRedirect {
			n += " (redirect host)"
		}
		taken = append(taken, n)
	}
	return taken
}
