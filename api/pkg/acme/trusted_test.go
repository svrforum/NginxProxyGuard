package acme

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"testing"
	"time"
)

// An uploaded certificate counts for a public site only when browsers trust it:
// Cloudflare's origin certificates are for the way between Cloudflare and here.
func TestTrustedBy(t *testing.T) {
	type pair struct {
		cert *x509.Certificate
		key  *ecdsa.PrivateKey
		pem  string
	}
	issue := func(name string, ca bool, by *pair) *pair {
		t.Helper()
		key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		c := &x509.Certificate{SerialNumber: big.NewInt(time.Now().UnixNano()), Subject: pkix.Name{CommonName: name}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), IsCA: ca, BasicConstraintsValid: true}
		if ca {
			c.KeyUsage = x509.KeyUsageCertSign
		} else {
			c.DNSNames = []string{name}
		}
		parent, signer := c, key
		if by != nil {
			parent, signer = by.cert, by.key
		}
		der, err := x509.CreateCertificate(rand.Reader, c, parent, &key.PublicKey, signer)
		if err != nil {
			t.Fatal(err)
		}
		cert, err := x509.ParseCertificate(der)
		if err != nil {
			t.Fatal(err)
		}
		return &pair{cert, key, string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))}
	}
	root := issue("Root", true, nil)
	between := issue("Between", true, root)
	site := issue("app.example.com", false, between)
	private := issue("app.example.com", false, issue("Private", true, nil))
	roots := x509.NewCertPool()
	roots.AddCert(root.cert)

	for _, c := range []struct {
		name, pem, issuer string
		want              bool
	}{
		{"with its chain in one file", site.pem + between.pem, "", true},
		{"with its chain beside it", site.pem, between.pem, true},
		{"without its chain", site.pem, "", false},
		{"of an authority of one's own", private.pem, "", false},
		{"not a certificate", "PEM", "", false},
		{"nothing", "", "", false},
	} {
		if got := trustedBy(roots, c.pem, c.issuer); got != c.want {
			t.Errorf("%s: %v", c.name, got)
		}
	}
	if PubliclyTrusted(private.pem, "") {
		t.Error("the system trusts a certificate made here")
	}
}
