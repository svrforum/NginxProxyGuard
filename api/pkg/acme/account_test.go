package acme

import (
	"errors"
	"fmt"
	"testing"

	legoacme "github.com/go-acme/lego/v4/acme"

	"nginx-proxy-guard/internal/model"
)

// A failed order must not cost a registration: Let's Encrypt allows ten in
// three hours, and a certificate that cannot be issued yet is tried again.
func TestAccountOfAFailedOrderIsUsedAgain(t *testing.T) {
	ca := newIssuingACME(t, "new.example.com")
	svc := &Service{caURL: ca.srv.URL + "/directory", certsDir: t.TempDir(), webrootDir: t.TempDir()}
	order := func(user *ACMEUser) (*CertificateResult, *ACMEUser, error) {
		return svc.ObtainCertificateHTTP("admin@example.com", []string{"new.example.com"}, user, model.CertKeyTypeEC256)
	}

	ca.refuse = []string{"urn:ietf:params:acme:error:rateLimited", "too many failed authorizations recently"}
	_, user, err := order(nil)
	if err == nil || user == nil || user.Registration == nil {
		t.Fatalf("a refused order returned account %+v, error %v", user, err)
	}
	if IsUnknownAccount(err) {
		t.Errorf("a rate limit was taken for an unknown account: %v", err)
	}

	stored, err := user.ToJSON()
	if err != nil {
		t.Fatal(err)
	}
	var again ACMEUser
	if err := again.FromJSON(stored); err != nil || !svc.AccountMatchesDirectory(&again) {
		t.Fatalf("the stored account cannot be used again: %v", err)
	}
	ca.refuse = nil
	if _, _, err := order(&again); err != nil {
		t.Fatalf("second try: %v", err)
	}
	if ca.accounts != 1 {
		t.Errorf("registered %d accounts, want 1", ca.accounts)
	}
}

func TestIsUnknownAccount(t *testing.T) {
	ca := newIssuingACME(t, "new.example.com")
	svc := &Service{caURL: ca.srv.URL + "/directory", certsDir: t.TempDir(), webrootDir: t.TempDir()}
	for _, c := range []struct {
		problem, detail string
		want            bool
	}{
		{"urn:ietf:params:acme:error:accountDoesNotExist", "no such account", true},
		{"urn:ietf:params:acme:error:unauthorized", "Account is not valid, has status \"deactivated\"", true},
		{"urn:ietf:params:acme:error:unauthorized", "Invalid response from http://new.example.com/", false},
		{"urn:ietf:params:acme:error:rejectedIdentifier", "forbidden by policy", false},
	} {
		ca.refuse = []string{c.problem, c.detail}
		_, _, err := svc.ObtainCertificateHTTP("admin@example.com", []string{"new.example.com"}, nil, model.CertKeyTypeEC256)
		if err == nil || IsUnknownAccount(err) != c.want {
			t.Errorf("%s (%s): IsUnknownAccount(%v) = %v, want %v", c.problem, c.detail, err, !c.want, c.want)
		}
	}
	if IsUnknownAccount(errors.New("connection refused")) {
		t.Error("a network error was taken for an unknown account")
	}
	// The result of a failed check holds the domain name.
	check := &legoacme.ProblemDetails{Type: "urn:ietf:params:acme:error:unauthorized", Detail: "Invalid response from http://accounts.example.com/.well-known/acme-challenge/x: 404"}
	if IsUnknownAccount(fmt.Errorf("invalid authorization: %w", check)) {
		t.Error("a domain with the word account in it was taken for an unknown account")
	}
}
