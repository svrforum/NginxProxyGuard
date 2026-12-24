package acme

import (
	"cmp"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	legoacme "github.com/go-acme/lego/v4/acme"
	"github.com/go-acme/lego/v4/certcrypto"
	"github.com/go-acme/lego/v4/certificate"
	"github.com/go-acme/lego/v4/challenge"
	"github.com/go-acme/lego/v4/lego"
	"github.com/go-acme/lego/v4/providers/dns/cloudflare"
	"github.com/go-acme/lego/v4/providers/dns/duckdns"
	"github.com/go-acme/lego/v4/providers/dns/dynu"
	"github.com/go-acme/lego/v4/providers/dns/ionos"
	"github.com/go-acme/lego/v4/providers/dns/ovh"
	"github.com/go-acme/lego/v4/providers/dns/route53"
	"github.com/go-acme/lego/v4/registration"

	"nginx-proxy-guard/internal/model"
)

// validateCertID validates that the certificate ID is safe for use in file paths
// This prevents path traversal attacks
func validateCertID(certID string) error {
	if certID == "" {
		return fmt.Errorf("certificate ID cannot be empty")
	}

	// Check for path traversal attempts
	if strings.Contains(certID, "..") || strings.Contains(certID, "/") || strings.Contains(certID, "\\") {
		return fmt.Errorf("certificate ID contains invalid characters")
	}

	// Check for null bytes
	if strings.Contains(certID, "\x00") {
		return fmt.Errorf("certificate ID contains null bytes")
	}

	// Only allow UUID format or alphanumeric with hyphens
	// UUID format: xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx
	uuidPattern := regexp.MustCompile(`^[a-fA-F0-9]{8}-[a-fA-F0-9]{4}-[a-fA-F0-9]{4}-[a-fA-F0-9]{4}-[a-fA-F0-9]{12}$`)
	alphanumPattern := regexp.MustCompile(`^[a-zA-Z0-9_-]+$`)

	if !uuidPattern.MatchString(certID) && !alphanumPattern.MatchString(certID) {
		return fmt.Errorf("certificate ID must be a UUID or alphanumeric string")
	}

	// Limit length to prevent abuse
	if len(certID) > 100 {
		return fmt.Errorf("certificate ID is too long")
	}

	return nil
}

// ACME directory URLs
const (
	LetsEncryptProduction = "https://acme-v02.api.letsencrypt.org/directory"
	LetsEncryptStaging    = "https://acme-staging-v02.api.letsencrypt.org/directory"
)

// ACMEUser implements the registration.User interface
type ACMEUser struct {
	Email        string                 `json:"email"`
	Registration *registration.Resource `json:"registration"`
	Key          crypto.PrivateKey      `json:"-"`
	KeyPEM       string                 `json:"key_pem"`
}

func (u *ACMEUser) GetEmail() string {
	return u.Email
}

func (u *ACMEUser) GetRegistration() *registration.Resource {
	return u.Registration
}

func (u *ACMEUser) GetPrivateKey() crypto.PrivateKey {
	return u.Key
}

// ToJSON serializes the user to JSON (for storing in DB)
func (u *ACMEUser) ToJSON() ([]byte, error) {
	return json.Marshal(u)
}

// FromJSON deserializes the user from JSON
func (u *ACMEUser) FromJSON(data []byte) error {
	if err := json.Unmarshal(data, u); err != nil {
		return err
	}

	// Parse the key PEM
	if u.KeyPEM != "" {
		block, _ := pem.Decode([]byte(u.KeyPEM))
		if block == nil {
			return fmt.Errorf("failed to decode key PEM")
		}
		key, err := x509.ParseECPrivateKey(block.Bytes)
		if err != nil {
			return fmt.Errorf("failed to parse EC private key: %w", err)
		}
		u.Key = key
	}

	return nil
}

// Service handles ACME certificate operations
type Service struct {
	caURL      string
	certsDir   string
	webrootDir string
}

// DirectoryURLVariable names the environment variable with the directory of
// another certificate authority.
const DirectoryURLVariable = "ACME_DIRECTORY_URL"

// NewService creates a new ACME service. ACME_DIRECTORY_URL replaces Let's
// Encrypt with another ACME authority, such as one on the local network.
func NewService(useStaging bool, certsDir string) *Service {
	caURL := LetsEncryptProduction
	if useStaging {
		caURL = LetsEncryptStaging
	}
	caURL = cmp.Or(strings.TrimSpace(os.Getenv(DirectoryURLVariable)), caURL)

	// Default webroot directory for HTTP-01 challenge
	// Use path within nginx_data volume so both API and nginx containers can access it
	webrootDir := "/etc/nginx/acme-challenge"

	return &Service{
		caURL:      caURL,
		certsDir:   certsDir,
		webrootDir: webrootDir,
	}
}

// SetWebrootDir sets the webroot directory for HTTP-01 challenges
func (s *Service) SetWebrootDir(dir string) {
	s.webrootDir = dir
}

// AccountMatchesDirectory reports whether the stored ACME account belongs to
// this service's current CA directory (production vs staging). ACME account
// URLs are hosted under the directory's own host (e.g.
// acme-v02.api.letsencrypt.org vs acme-staging-v02.api.letsencrypt.org), so a
// host mismatch means the account was registered against a different CA.
//
// Reusing an account from the old CA against a new CADirURL fails every order:
// lego skips registration when Registration != nil, so the account is never
// created on the new directory. Callers use this to decide whether the stored,
// already-registered account can be reused (same directory → rate-limit-friendly
// reuse) or must be discarded so a fresh registration happens on the current CA.
func (s *Service) AccountMatchesDirectory(user *ACMEUser) bool {
	if user == nil || user.Registration == nil || user.Registration.URI == "" {
		return false
	}
	accountURL, err := url.Parse(user.Registration.URI)
	if err != nil {
		return false
	}
	dirURL, err := url.Parse(s.caURL)
	if err != nil {
		return false
	}
	return accountURL.Host == dirURL.Host
}

// IsUnknownAccount reports whether the CA refused an order because it does not
// know the account, or no longer accepts it.
func IsUnknownAccount(err error) bool {
	var problem *legoacme.ProblemDetails
	if !errors.As(err, &problem) {
		return false
	}
	if problem.Type == "urn:ietf:params:acme:error:accountDoesNotExist" {
		return true
	}
	// "Account is not valid, has status ..." is the answer to a request, which
	// lego names. The result of a failed check is "unauthorized" too, and holds
	// the domain name, which may have the word in it.
	return problem.Type == "urn:ietf:params:acme:error:unauthorized" && problem.URL != "" &&
		strings.Contains(strings.ToLower(problem.Detail), "account is not valid")
}

// PubliclyTrusted reports whether a certificate, with the intermediates that
// come with it, leads to an authority the system trusts.
func PubliclyTrusted(certificatePEM, issuerPEM string) bool {
	return trustedBy(nil, certificatePEM, issuerPEM)
}

func trustedBy(roots *x509.CertPool, certificatePEM, issuerPEM string) bool {
	var leaf *x509.Certificate
	between := x509.NewCertPool()
	for rest := []byte(certificatePEM + "\n" + issuerPEM); ; {
		var block *pem.Block
		if block, rest = pem.Decode(rest); block == nil {
			break
		}
		cert, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			continue
		}
		if leaf == nil {
			leaf = cert
		} else {
			between.AddCert(cert)
		}
	}
	if leaf == nil {
		return false
	}
	_, err := leaf.Verify(x509.VerifyOptions{Roots: roots, Intermediates: between})
	return err == nil
}

// CertificateResult contains the issued certificate data
type CertificateResult struct {
	CertificatePEM       string
	PrivateKeyPEM        string
	IssuerCertificatePEM string
	ExpiresAt            time.Time
}

// legoKeyType maps a certificate's key type (model.CertKeyType*) onto lego's
// (#364). Anything else is RSA 2048, the type every certificate had before. A
// renewal keeps the certificate's key, so this is the type of a key lego has
// to make: a first issuance, or the new order a failed renewal falls back to.
func legoKeyType(keyType string) certcrypto.KeyType {
	switch keyType {
	case model.CertKeyTypeEC256:
		return certcrypto.EC256
	case model.CertKeyTypeEC384:
		return certcrypto.EC384
	}
	return certcrypto.RSA2048
}

// ObtainCertificateHTTP requests a new certificate using HTTP-01 challenge (no DNS API needed)
func (s *Service) ObtainCertificateHTTP(email string, domains []string, existingUser *ACMEUser, keyType string) (*CertificateResult, *ACMEUser, error) {
	var user *ACMEUser
	var err error

	// Use existing user or create new one
	if existingUser != nil && existingUser.Key != nil {
		user = existingUser
	} else {
		user, err = s.createUser(email)
		if err != nil {
			return nil, nil, fmt.Errorf("failed to create ACME user: %w", err)
		}
	}

	// Configure lego client
	config := lego.NewConfig(user)
	config.CADirURL = s.caURL
	config.Certificate.KeyType = legoKeyType(keyType)

	client, err := lego.NewClient(config)
	if err != nil {
		return nil, nil, fmt.Errorf("failed to create lego client: %w", err)
	}

	// Ensure webroot directory exists
	challengePath := filepath.Join(s.webrootDir, ".well-known", "acme-challenge")
	if err := os.MkdirAll(challengePath, 0755); err != nil {
		return nil, nil, fmt.Errorf("failed to create webroot directory: %w", err)
	}

	// Set up HTTP-01 provider using webroot
	err = client.Challenge.SetHTTP01Provider(&webrootProvider{path: s.webrootDir})
	if err != nil {
		return nil, nil, fmt.Errorf("failed to set HTTP provider: %w", err)
	}

	// Register user if not already registered
	if user.Registration == nil {
		reg, err := client.Registration.Register(registration.RegisterOptions{TermsOfServiceAgreed: true})
		if err != nil {
			return nil, nil, fmt.Errorf("failed to register ACME account: %w", err)
		}
		user.Registration = reg
	}

	// Obtain certificate
	request := certificate.ObtainRequest{
		Domains: domains,
		Bundle:  true,
	}

	certificates, err := client.Certificate.Obtain(request)
	if err != nil {
		// The account is registered now: the next try can use it.
		return nil, user, fmt.Errorf("failed to obtain certificate: %w", err)
	}

	// Parse certificate to get expiry
	expiresAt, err := getCertificateExpiry(certificates.Certificate)
	if err != nil {
		return nil, nil, fmt.Errorf("failed to parse certificate: %w", err)
	}

	result := &CertificateResult{
		CertificatePEM:       string(certificates.Certificate),
		PrivateKeyPEM:        string(certificates.PrivateKey),
		IssuerCertificatePEM: string(certificates.IssuerCertificate),
		ExpiresAt:            expiresAt,
	}

	return result, user, nil
}

// webrootProvider implements the HTTP-01 challenge using webroot
type webrootProvider struct {
	path string
}

func (w *webrootProvider) Present(domain, token, keyAuth string) error {
	challengePath := filepath.Join(w.path, ".well-known", "acme-challenge")
	if err := os.MkdirAll(challengePath, 0755); err != nil {
		return err
	}

	filePath := filepath.Join(challengePath, token)
	return os.WriteFile(filePath, []byte(keyAuth), 0644)
}

func (w *webrootProvider) CleanUp(domain, token, keyAuth string) error {
	filePath := filepath.Join(w.path, ".well-known", "acme-challenge", token)
	return os.Remove(filePath)
}

// ObtainCertificate requests a new certificate from Let's Encrypt using DNS-01
func (s *Service) ObtainCertificate(email string, domains []string, provider *model.DNSProvider, existingUser *ACMEUser, keyType string) (*CertificateResult, *ACMEUser, error) {
	var user *ACMEUser
	var err error

	// Use existing user or create new one
	if existingUser != nil && existingUser.Key != nil {
		user = existingUser
	} else {
		user, err = s.createUser(email)
		if err != nil {
			return nil, nil, fmt.Errorf("failed to create ACME user: %w", err)
		}
	}

	// Configure lego client
	config := lego.NewConfig(user)
	config.CADirURL = s.caURL
	config.Certificate.KeyType = legoKeyType(keyType)

	client, err := lego.NewClient(config)
	if err != nil {
		return nil, nil, fmt.Errorf("failed to create lego client: %w", err)
	}

	// Set up DNS provider
	dnsProvider, err := s.newDNS01Provider(provider)
	if err != nil {
		return nil, nil, fmt.Errorf("failed to create DNS provider: %w", err)
	}

	err = client.Challenge.SetDNS01Provider(dnsProvider, dns01ChallengeOptions(provider.ProviderType)...)
	if err != nil {
		return nil, nil, fmt.Errorf("failed to set DNS provider: %w", err)
	}

	// Register user if not already registered
	if user.Registration == nil {
		reg, err := client.Registration.Register(registration.RegisterOptions{TermsOfServiceAgreed: true})
		if err != nil {
			return nil, nil, fmt.Errorf("failed to register ACME account: %w", err)
		}
		user.Registration = reg
	}

	// Obtain certificate
	request := certificate.ObtainRequest{
		Domains: domains,
		Bundle:  true,
	}

	certificates, err := client.Certificate.Obtain(request)
	if err != nil {
		// The account is registered now: the next try can use it.
		return nil, user, fmt.Errorf("failed to obtain certificate: %w", err)
	}

	// Parse certificate to get expiry
	expiresAt, err := getCertificateExpiry(certificates.Certificate)
	if err != nil {
		return nil, nil, fmt.Errorf("failed to parse certificate: %w", err)
	}

	result := &CertificateResult{
		CertificatePEM:       string(certificates.Certificate),
		PrivateKeyPEM:        string(certificates.PrivateKey),
		IssuerCertificatePEM: string(certificates.IssuerCertificate),
		ExpiresAt:            expiresAt,
	}

	return result, user, nil
}

// RenewCertificate renews an existing certificate using DNS-01 challenge
func (s *Service) RenewCertificate(certPEM, keyPEM string, provider *model.DNSProvider, user *ACMEUser, keyType string) (*CertificateResult, error) {
	config := lego.NewConfig(user)
	config.CADirURL = s.caURL
	config.Certificate.KeyType = legoKeyType(keyType)

	client, err := lego.NewClient(config)
	if err != nil {
		return nil, fmt.Errorf("failed to create lego client: %w", err)
	}

	// Set up DNS provider
	dnsProvider, err := s.newDNS01Provider(provider)
	if err != nil {
		return nil, fmt.Errorf("failed to create DNS provider: %w", err)
	}

	err = client.Challenge.SetDNS01Provider(dnsProvider, dns01ChallengeOptions(provider.ProviderType)...)
	if err != nil {
		return nil, fmt.Errorf("failed to set DNS provider: %w", err)
	}

	// Register user if not already registered
	if user.Registration == nil {
		reg, err := client.Registration.Register(registration.RegisterOptions{TermsOfServiceAgreed: true})
		if err != nil {
			return nil, fmt.Errorf("failed to register ACME account for renewal: %w", err)
		}
		user.Registration = reg
	}

	// Build certificate resource with domain info for lego
	domains, _, _ := ValidateCertificate(certPEM)
	domain := ""
	if len(domains) > 0 {
		domain = domains[0]
	}
	certResource := certificate.Resource{
		Domain:      domain,
		Certificate: []byte(certPEM),
		PrivateKey:  []byte(keyPEM),
	}

	certificates, err := client.Certificate.Renew(certResource, true, false, "")
	if err != nil {
		return nil, fmt.Errorf("failed to renew certificate: %w", err)
	}

	expiresAt, err := getCertificateExpiry(certificates.Certificate)
	if err != nil {
		return nil, fmt.Errorf("failed to parse renewed certificate: %w", err)
	}

	result := &CertificateResult{
		CertificatePEM:       string(certificates.Certificate),
		PrivateKeyPEM:        string(certificates.PrivateKey),
		IssuerCertificatePEM: string(certificates.IssuerCertificate),
		ExpiresAt:            expiresAt,
	}

	return result, nil
}

// RenewCertificateHTTP renews an existing certificate using HTTP-01 challenge
func (s *Service) RenewCertificateHTTP(certPEM, keyPEM string, user *ACMEUser, keyType string) (*CertificateResult, error) {
	config := lego.NewConfig(user)
	config.CADirURL = s.caURL
	config.Certificate.KeyType = legoKeyType(keyType)

	client, err := lego.NewClient(config)
	if err != nil {
		return nil, fmt.Errorf("failed to create lego client: %w", err)
	}

	// Ensure webroot directory exists
	challengePath := filepath.Join(s.webrootDir, ".well-known", "acme-challenge")
	if err := os.MkdirAll(challengePath, 0755); err != nil {
		return nil, fmt.Errorf("failed to create webroot directory: %w", err)
	}

	// Set up HTTP-01 provider using webroot
	err = client.Challenge.SetHTTP01Provider(&webrootProvider{path: s.webrootDir})
	if err != nil {
		return nil, fmt.Errorf("failed to set HTTP provider: %w", err)
	}

	// Register user if not already registered
	if user.Registration == nil {
		reg, err := client.Registration.Register(registration.RegisterOptions{TermsOfServiceAgreed: true})
		if err != nil {
			return nil, fmt.Errorf("failed to register ACME account for renewal: %w", err)
		}
		user.Registration = reg
	}

	// Build certificate resource with domain info for lego
	domains, _, _ := ValidateCertificate(certPEM)
	domain := ""
	if len(domains) > 0 {
		domain = domains[0]
	}
	certResource := certificate.Resource{
		Domain:      domain,
		Certificate: []byte(certPEM),
		PrivateKey:  []byte(keyPEM),
	}

	certificates, err := client.Certificate.Renew(certResource, true, false, "")
	if err != nil {
		return nil, fmt.Errorf("failed to renew certificate: %w", err)
	}

	expiresAt, err := getCertificateExpiry(certificates.Certificate)
	if err != nil {
		return nil, fmt.Errorf("failed to parse renewed certificate: %w", err)
	}

	result := &CertificateResult{
		CertificatePEM:       string(certificates.Certificate),
		PrivateKeyPEM:        string(certificates.PrivateKey),
		IssuerCertificatePEM: string(certificates.IssuerCertificate),
		ExpiresAt:            expiresAt,
	}

	return result, nil
}

// GenerateSelfSigned generates a self-signed certificate
func (s *Service) GenerateSelfSigned(domains []string, validityDays int, org, country string) (*CertificateResult, error) {
	if validityDays <= 0 {
		validityDays = 365
	}

	// Generate private key
	privateKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		return nil, fmt.Errorf("failed to generate private key: %w", err)
	}

	// Generate serial number
	serialNumber, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		return nil, fmt.Errorf("failed to generate serial number: %w", err)
	}

	// Certificate template
	notBefore := time.Now()
	notAfter := notBefore.AddDate(0, 0, validityDays)

	template := x509.Certificate{
		SerialNumber: serialNumber,
		Subject: pkix.Name{
			Organization: []string{org},
			Country:      []string{country},
			CommonName:   domains[0],
		},
		NotBefore:             notBefore,
		NotAfter:              notAfter,
		KeyUsage:              x509.KeyUsageKeyEncipherment | x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		DNSNames:              domains,
	}

	// Create certificate
	certDER, err := x509.CreateCertificate(rand.Reader, &template, &template, &privateKey.PublicKey, privateKey)
	if err != nil {
		return nil, fmt.Errorf("failed to create certificate: %w", err)
	}

	// Encode to PEM
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: certDER})
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(privateKey)})

	result := &CertificateResult{
		CertificatePEM:       string(certPEM),
		PrivateKeyPEM:        string(keyPEM),
		IssuerCertificatePEM: string(certPEM), // Self-signed, so issuer is self
		ExpiresAt:            notAfter,
	}

	return result, nil
}

// SaveCertificateFiles saves certificate and key to files
func (s *Service) SaveCertificateFiles(certID string, certPEM, keyPEM, issuerPEM string) (certPath, keyPath string, err error) {
	// Validate certID to prevent path traversal
	if err := validateCertID(certID); err != nil {
		return "", "", fmt.Errorf("invalid certificate ID: %w", err)
	}

	// Use filepath.Join for safe path construction
	certDir := filepath.Join(s.certsDir, certID)

	// Verify the resulting path is within certsDir
	cleanCertDir := filepath.Clean(certDir)
	cleanCertsDir := filepath.Clean(s.certsDir)
	if !strings.HasPrefix(cleanCertDir, cleanCertsDir+string(filepath.Separator)) {
		return "", "", fmt.Errorf("invalid certificate directory path")
	}

	if err := os.MkdirAll(certDir, 0755); err != nil {
		return "", "", fmt.Errorf("failed to create cert directory: %w", err)
	}

	certPath = fmt.Sprintf("%s/fullchain.pem", certDir)
	keyPath = fmt.Sprintf("%s/privkey.pem", certDir)

	// Write fullchain (cert + issuer) with deduplication
	fullchain := BuildFullchain(certPEM, issuerPEM)

	// Write atomically (temp + fsync + rename) so a concurrent nginx -t never
	// reads a torn/half-written PEM. Order: privkey.pem first, fullchain.pem
	// last — lego renewals reuse the existing private key, so in the common
	// renewal path the key write is byte-identical and the fullchain rename is
	// the single observable transition; a reader can never see a new fullchain
	// paired with a stale key.
	if err := writeFileAtomic(keyPath, []byte(keyPEM), 0600); err != nil {
		return "", "", fmt.Errorf("failed to write key file: %w", err)
	}

	if err := writeFileAtomic(certPath, []byte(fullchain), 0644); err != nil {
		return "", "", fmt.Errorf("failed to write certificate file: %w", err)
	}

	return certPath, keyPath, nil
}

// writeFileAtomic writes data to a file atomically using temp file + fsync +
// rename in the target directory, mirroring nginx.Manager.writeFileAtomic.
// This ensures nginx -t / reload never reads a partially-written PEM file.
func writeFileAtomic(filePath string, data []byte, perm os.FileMode) error {
	dir := filepath.Dir(filePath)

	// Create temp file in the same directory (required for atomic rename)
	tmpFile, err := os.CreateTemp(dir, ".tmp-*")
	if err != nil {
		return fmt.Errorf("failed to create temp file: %w", err)
	}
	tmpPath := tmpFile.Name()

	// Cleanup temp file on error
	defer func() {
		if tmpFile != nil {
			tmpFile.Close()
			os.Remove(tmpPath)
		}
	}()

	if _, err := tmpFile.Write(data); err != nil {
		return fmt.Errorf("failed to write to temp file: %w", err)
	}

	// Fsync to ensure data is on disk
	if err := tmpFile.Sync(); err != nil {
		return fmt.Errorf("failed to sync temp file: %w", err)
	}

	if err := tmpFile.Close(); err != nil {
		return fmt.Errorf("failed to close temp file: %w", err)
	}
	tmpFile = nil // Mark as closed for defer cleanup

	if err := os.Chmod(tmpPath, perm); err != nil {
		return fmt.Errorf("failed to set permissions: %w", err)
	}

	// Atomic rename
	if err := os.Rename(tmpPath, filePath); err != nil {
		return fmt.Errorf("failed to rename temp file: %w", err)
	}

	return nil
}

// DeleteCertificateFiles removes certificate files
func (s *Service) DeleteCertificateFiles(certID string) error {
	// Validate certID to prevent path traversal
	if err := validateCertID(certID); err != nil {
		return fmt.Errorf("invalid certificate ID: %w", err)
	}

	// Use filepath.Join for safe path construction
	certDir := filepath.Join(s.certsDir, certID)

	// Verify the resulting path is within certsDir
	cleanCertDir := filepath.Clean(certDir)
	cleanCertsDir := filepath.Clean(s.certsDir)
	if !strings.HasPrefix(cleanCertDir, cleanCertsDir+string(filepath.Separator)) {
		return fmt.Errorf("invalid certificate directory path")
	}

	return os.RemoveAll(certDir)
}

// createUser creates a new ACME user with generated key
func (s *Service) createUser(email string) (*ACMEUser, error) {
	privateKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("failed to generate key: %w", err)
	}

	keyBytes, err := x509.MarshalECPrivateKey(privateKey)
	if err != nil {
		return nil, fmt.Errorf("failed to marshal key: %w", err)
	}

	keyPEM := pem.EncodeToMemory(&pem.Block{
		Type:  "EC PRIVATE KEY",
		Bytes: keyBytes,
	})

	return &ACMEUser{
		Email:  email,
		Key:    privateKey,
		KeyPEM: string(keyPEM),
	}, nil
}

// ionosPropagationTimeout and ionosPollingInterval are how long lego waits for
// an IONOS record to show and how often it looks. IONOS nameservers are slow
// to agree, and lego's own default is 15 minutes, but a renewal holds its lock
// for 10 (certRenewalLockTTL in internal/service), so the wait is Dynu's.
const (
	ionosPropagationTimeout = 10 * time.Minute
	ionosPollingInterval    = 10 * time.Second
)

// ovhPropagationTimeout and ovhPollingInterval: OVHcloud nameservers take a
// few minutes to serve a new record; the wait stays under the renewal lock
// (certRenewalLockTTL in internal/service), like IONOS.
const (
	ovhPropagationTimeout = 10 * time.Minute
	ovhPollingInterval    = 10 * time.Second
)

// createDNSProvider creates a DNS provider based on type and credentials
func (s *Service) createDNSProvider(provider *model.DNSProvider) (challenge.Provider, error) {
	if provider == nil {
		return nil, fmt.Errorf("DNS provider is required")
	}

	switch provider.ProviderType {
	case model.DNSProviderCloudflare:
		var creds model.CloudflareCredentials
		if err := json.Unmarshal(provider.Credentials, &creds); err != nil {
			return nil, fmt.Errorf("invalid cloudflare credentials: %w", err)
		}

		// If Zone ID is specified, use custom provider that bypasses SOA-based zone detection.
		// This fixes certificate issuance for domains under 2nd-level ccTLDs (e.g., .ai.kr, .pe.kr).
		if creds.ZoneID != "" {
			return newCloudflareZoneProvider(creds.ZoneID, creds.APIToken, creds.APIKey, creds.Email)
		}

		// Use config-based API to avoid race conditions with concurrent goroutines
		cfg := cloudflare.NewDefaultConfig()
		cfg.PropagationTimeout = 180 * time.Second
		cfg.PollingInterval = 5 * time.Second
		if creds.APIToken != "" {
			cfg.AuthToken = creds.APIToken
			cfg.ZoneToken = creds.APIToken
		} else {
			cfg.AuthEmail = creds.Email
			cfg.AuthKey = creds.APIKey
		}
		return cloudflare.NewDNSProviderConfig(cfg)

	case model.DNSProviderDuckDNS:
		var creds model.DuckDNSCredentials
		if err := json.Unmarshal(provider.Credentials, &creds); err != nil {
			return nil, fmt.Errorf("invalid duckdns credentials: %w", err)
		}

		cfg := duckdns.NewDefaultConfig()
		cfg.Token = creds.Token
		return duckdns.NewDNSProviderConfig(cfg)

	case model.DNSProviderRoute53:
		var creds model.Route53Credentials
		if err := json.Unmarshal(provider.Credentials, &creds); err != nil {
			return nil, fmt.Errorf("invalid route53 credentials: %w", err)
		}

		cfg := route53.NewDefaultConfig()
		cfg.PropagationTimeout = 180 * time.Second
		cfg.PollingInterval = 5 * time.Second
		// The key pair, or the flag and no keys: lego takes a row without keys
		// to the AWS default credential chain, so a row that lost its keys (a
		// restore, a manual edit) would authenticate as the host's role
		// instead of failing (#357).
		if err := creds.Validate(); err != nil {
			return nil, err
		}
		// With the flag, lego builds its AWS client with no credentials of its
		// own and the SDK's default credential chain supplies them: the
		// environment, the shared config and credentials files, an ECS task
		// role or an EC2 instance role read from the instance metadata service.
		if !creds.UsesDefaultCredentialChain() {
			cfg.AccessKeyID = creds.AccessKeyID
			cfg.SecretAccessKey = creds.SecretAccessKey
		}
		if creds.Region != "" {
			cfg.Region = creds.Region
		}
		if creds.HostedZoneID != "" {
			cfg.HostedZoneID = creds.HostedZoneID
		}
		return route53.NewDNSProviderConfig(cfg)

	case model.DNSProviderDynu:
		var creds model.DynuCredentials
		if err := json.Unmarshal(provider.Credentials, &creds); err != nil {
			return nil, fmt.Errorf("invalid dynu credentials: %w", err)
		}

		cfg := dynu.NewDefaultConfig()
		cfg.PropagationTimeout = dynuPropagationTimeout
		cfg.PollingInterval = dynuPollingInterval
		cfg.APIKey = creds.APIKey
		return dynu.NewDNSProviderConfig(cfg)

	case model.DNSProviderIonos:
		var creds model.IonosCredentials
		if err := json.Unmarshal(provider.Credentials, &creds); err != nil {
			return nil, fmt.Errorf("invalid ionos credentials: %w", err)
		}

		// The API normalises and checks the pair on create and update, but a
		// row restored from a backup was never checked, so it is done again
		// here. Joined, a missing half would still make a key ("." or
		// "prefix."), lego's own "credentials missing" check would not fire,
		// and the row would fail only at IONOS, as a 401.
		creds = creds.Normalized()
		if creds.APIKeyPrefix == "" || creds.APIKey == "" {
			return nil, fmt.Errorf("ionos: api_key_prefix and api_key are both required")
		}

		cfg := ionos.NewDefaultConfig()
		cfg.PropagationTimeout = ionosPropagationTimeout
		cfg.PollingInterval = ionosPollingInterval
		// IONOS hands the credential over as a pair, an API key prefix and a
		// secret key; lego puts the dot-joined pair in the X-Api-Key header of
		// every request, and the zone and subdomain come from the certificate
		// domains.
		cfg.APIKey = creds.APIKeyPrefix + "." + creds.APIKey
		return ionos.NewDNSProviderConfig(cfg)

	case model.DNSProviderOVH:
		var creds model.OVHCredentials
		if err := json.Unmarshal(provider.Credentials, &creds); err != nil {
			return nil, fmt.Errorf("invalid ovh credentials: %w", err)
		}
		// Checked again here: a row restored from a backup was never checked.
		if err := creds.Validate(); err != nil {
			return nil, fmt.Errorf("ovh: %w", err)
		}

		cfg := ovh.NewDefaultConfig()
		cfg.PropagationTimeout = ovhPropagationTimeout
		cfg.PollingInterval = ovhPollingInterval
		cfg.APIEndpoint = creds.APIEndpoint()
		cfg.ApplicationKey = strings.TrimSpace(creds.ApplicationKey)
		cfg.ApplicationSecret = strings.TrimSpace(creds.ApplicationSecret)
		cfg.ConsumerKey = strings.TrimSpace(creds.ConsumerKey)
		return ovh.NewDNSProviderConfig(cfg)

	default:
		return nil, fmt.Errorf("unsupported DNS provider type: %s", provider.ProviderType)
	}
}

// getCertificateExpiry parses a certificate and returns its expiry time
func getCertificateExpiry(certPEM []byte) (time.Time, error) {
	block, _ := pem.Decode(certPEM)
	if block == nil {
		return time.Time{}, fmt.Errorf("failed to decode certificate PEM")
	}

	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return time.Time{}, fmt.Errorf("failed to parse certificate: %w", err)
	}

	return cert.NotAfter, nil
}

// ValidateCertificate validates a certificate PEM and returns domain names
func ValidateCertificate(certPEM string) ([]string, time.Time, error) {
	block, _ := pem.Decode([]byte(certPEM))
	if block == nil {
		return nil, time.Time{}, fmt.Errorf("failed to decode certificate PEM")
	}

	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return nil, time.Time{}, fmt.Errorf("failed to parse certificate: %w", err)
	}

	domains := cert.DNSNames
	if cert.Subject.CommonName != "" && len(domains) == 0 {
		domains = []string{cert.Subject.CommonName}
	}

	return domains, cert.NotAfter, nil
}

// BuildFullchain constructs a fullchain PEM by combining certPEM and issuerPEM,
// deduplicating any PEM blocks that appear in both using SHA256 fingerprints.
// This prevents the duplicate intermediate certificate issue that causes
// Cloudflare SSL 526 errors.
func BuildFullchain(certPEM, issuerPEM string) string {
	seen := make(map[[sha256.Size]byte]bool)
	var blocks []*pem.Block

	// Parse all blocks from certPEM first (preserves leaf + any bundled intermediates)
	rest := []byte(certPEM)
	for {
		var block *pem.Block
		block, rest = pem.Decode(rest)
		if block == nil {
			break
		}
		fp := sha256.Sum256(block.Bytes)
		if !seen[fp] {
			seen[fp] = true
			blocks = append(blocks, block)
		}
	}

	// Parse issuerPEM and add only non-duplicate blocks
	if issuerPEM != "" {
		rest = []byte(issuerPEM)
		for {
			var block *pem.Block
			block, rest = pem.Decode(rest)
			if block == nil {
				break
			}
			fp := sha256.Sum256(block.Bytes)
			if !seen[fp] {
				seen[fp] = true
				blocks = append(blocks, block)
			}
		}
	}

	// Encode all unique blocks with proper newline handling
	var buf strings.Builder
	for i, block := range blocks {
		if i > 0 {
			buf.WriteByte('\n')
		}
		pem.Encode(&buf, block)
	}

	return buf.String()
}

// ValidateRenewedCertificate validates that a renewed certificate is valid:
// - cert and key match (can form a TLS keypair)
// - certificate is not expired
// - expected domains are covered by the certificate SANs
func ValidateRenewedCertificate(certPEM, keyPEM string, expectedDomains []string) error {
	// Verify cert-key pair matches
	_, err := tls.X509KeyPair([]byte(certPEM), []byte(keyPEM))
	if err != nil {
		return fmt.Errorf("certificate and key do not match: %w", err)
	}

	// Parse certificate for further validation
	block, _ := pem.Decode([]byte(certPEM))
	if block == nil {
		return fmt.Errorf("failed to decode certificate PEM")
	}

	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return fmt.Errorf("failed to parse certificate: %w", err)
	}

	// Check expiry
	if time.Now().After(cert.NotAfter) {
		return fmt.Errorf("certificate is already expired (notAfter: %s)", cert.NotAfter.Format(time.RFC3339))
	}

	// Check domain coverage
	if len(expectedDomains) > 0 {
		certDomains := make(map[string]bool)
		for _, d := range cert.DNSNames {
			certDomains[strings.ToLower(d)] = true
		}
		if cert.Subject.CommonName != "" {
			certDomains[strings.ToLower(cert.Subject.CommonName)] = true
		}

		for _, expected := range expectedDomains {
			lower := strings.ToLower(expected)
			if !certDomains[lower] {
				// Check for wildcard match
				matched := false
				for certDomain := range certDomains {
					if strings.HasPrefix(certDomain, "*.") {
						// *.example.com matches sub.example.com
						wildcardBase := certDomain[2:]
						if strings.HasSuffix(lower, wildcardBase) {
							parts := strings.SplitN(lower, ".", 2)
							if len(parts) == 2 && parts[1] == wildcardBase {
								matched = true
								break
							}
						}
					}
				}
				if !matched {
					return fmt.Errorf("certificate does not cover domain %q", expected)
				}
			}
		}
	}

	return nil
}

// BackupCertificateFiles creates backup copies of existing certificate files.
// Returns a restore function to rollback on failure, and a cleanup function
// to remove backups on success.
func (s *Service) BackupCertificateFiles(certID string) (restore func() error, cleanup func(), err error) {
	if err := validateCertID(certID); err != nil {
		return nil, nil, fmt.Errorf("invalid certificate ID: %w", err)
	}

	certDir := filepath.Join(s.certsDir, certID)
	certPath := filepath.Join(certDir, "fullchain.pem")
	keyPath := filepath.Join(certDir, "privkey.pem")
	certBak := certPath + ".bak"
	keyBak := keyPath + ".bak"

	// Check if original files exist; if not, no backup needed
	certExists := fileExists(certPath)
	keyExists := fileExists(keyPath)

	if !certExists && !keyExists {
		// No files to backup
		return func() error { return nil }, func() {}, nil
	}

	// Copy existing files to .bak
	if certExists {
		if err := copyFile(certPath, certBak); err != nil {
			return nil, nil, fmt.Errorf("failed to backup fullchain.pem: %w", err)
		}
	}
	if keyExists {
		if err := copyFile(keyPath, keyBak); err != nil {
			// Clean up cert backup if key backup fails
			os.Remove(certBak)
			return nil, nil, fmt.Errorf("failed to backup privkey.pem: %w", err)
		}
	}

	restore = func() error {
		var errs []string
		// Restore atomically (the live paths are read by nginx) and key-first,
		// matching the write ordering in SaveCertificateFiles.
		if keyExists {
			if err := copyFileAtomic(keyBak, keyPath); err != nil {
				errs = append(errs, fmt.Sprintf("restore privkey.pem: %v", err))
			}
		}
		if certExists {
			if err := copyFileAtomic(certBak, certPath); err != nil {
				errs = append(errs, fmt.Sprintf("restore fullchain.pem: %v", err))
			}
		}
		// Remove backups after restore
		os.Remove(certBak)
		os.Remove(keyBak)
		if len(errs) > 0 {
			return fmt.Errorf("rollback errors: %s", strings.Join(errs, "; "))
		}
		return nil
	}

	cleanup = func() {
		os.Remove(certBak)
		os.Remove(keyBak)
	}

	return restore, cleanup, nil
}

func fileExists(path string) bool {
	_, err := os.Stat(path)
	return err == nil
}

// copyFileAtomic copies src over dst via writeFileAtomic so a concurrent
// reader (nginx -t / reload) never sees a partially-restored PEM file.
func copyFileAtomic(src, dst string) error {
	data, err := os.ReadFile(src)
	if err != nil {
		return err
	}
	info, err := os.Stat(src)
	if err != nil {
		return err
	}
	return writeFileAtomic(dst, data, info.Mode())
}

func copyFile(src, dst string) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()

	info, err := in.Stat()
	if err != nil {
		return err
	}

	out, err := os.OpenFile(dst, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, info.Mode())
	if err != nil {
		return err
	}
	defer out.Close()

	_, err = io.Copy(out, in)
	return err
}
