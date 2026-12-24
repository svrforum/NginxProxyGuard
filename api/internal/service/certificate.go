package service

import (
	"context"
	"crypto/tls"
	"encoding/pem"
	"errors"
	"fmt"
	"log"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	"nginx-proxy-guard/internal/dnsentry"
	"nginx-proxy-guard/internal/model"
	"nginx-proxy-guard/internal/repository"
	"nginx-proxy-guard/pkg/acme"
	"nginx-proxy-guard/pkg/cache"

	"github.com/lib/pq"
)

// CertificateReadyCallback is called when a certificate is successfully issued
// It receives the certificate ID and should regenerate nginx configs for affected proxy hosts
type CertificateReadyCallback func(ctx context.Context, certificateID string, first bool) error

type CertificateService struct {
	repo               *repository.CertificateRepository
	dnsRepo            *repository.DNSProviderRepository
	systemSettingsRepo *repository.SystemSettingsRepository
	certsPath          string
	defaultACMEEmail   string
	onCertReady        CertificateReadyCallback
	redisCache         *cache.RedisClient
	inUseChecker       CertificateInUseChecker
	// notify is optional: a nil service means notifications are not configured.
	notify *NotificationService
	// renewalInflight tracks certificate IDs with an in-flight renewal in THIS
	// process. It is the concurrency guard that always applies — the Redis
	// lock in Renew only covers the cross-instance case and Valkey is optional.
	renewalInflight sync.Map
	// published looks a name up in public DNS (dnsentry.Published); nil when the
	// certificate authority is not a public one.
	published publishedFunc
}

// publishedFunc returns a name's addresses in public DNS; known is false when
// that could not be found out.
type publishedFunc func(ctx context.Context, name string) (addrs []netip.Addr, known bool)

// checkable reports why a certificate authority could not check these names
// over HTTP, nil when it could or when that is not known: an order that is bound
// to fail costs one of the five a name may fail in an hour.
func checkable(ctx context.Context, published publishedFunc, names []string) error {
	if published == nil {
		return nil
	}
	for _, name := range names {
		addrs, known := published(ctx, name)
		if known && len(addrs) == 0 {
			return fmt.Errorf("no address in DNS for %s", name)
		}
		if known && !slices.ContainsFunc(addrs, func(a netip.Addr) bool { return !model.IsHomeAddress(a) }) {
			return fmt.Errorf("only private addresses in DNS for %s: the certificate authority cannot reach them", name)
		}
	}
	return nil
}

// CertificateInUseChecker reports how many proxy hosts and redirect hosts
// currently reference a certificate. Wired in bootstrap to avoid circular deps.
type CertificateInUseChecker func(ctx context.Context, certificateID string) (proxyHosts, redirectHosts int, err error)

// SetCertificateInUseChecker sets the dependency checker used to guard Delete.
func (s *CertificateService) SetCertificateInUseChecker(cb CertificateInUseChecker) {
	s.inUseChecker = cb
}

const (
	// Lock TTL for certificate renewal (10 minutes to handle slow ACME operations)
	certRenewalLockTTL = 10 * time.Minute
	// Default timeout for database operations
	dbOperationTimeout = 30 * time.Second
)

func NewCertificateService(
	repo *repository.CertificateRepository,
	dnsRepo *repository.DNSProviderRepository,
	systemSettingsRepo *repository.SystemSettingsRepository,
	certsPath string,
	defaultACMEEmail string,
	redisCache *cache.RedisClient,
) *CertificateService {
	s := &CertificateService{
		repo:               repo,
		dnsRepo:            dnsRepo,
		systemSettingsRepo: systemSettingsRepo,
		certsPath:          certsPath,
		defaultACMEEmail:   defaultACMEEmail,
		redisCache:         redisCache,
	}
	// An authority of the operator's own may know names public DNS does not.
	if os.Getenv(acme.DirectoryURLVariable) == "" {
		s.published = dnsentry.Published
	}
	return s
}

// getACMEService creates an ACME service with current settings from database
// This ensures staging/production setting changes take effect immediately
func (s *CertificateService) getACMEService(ctx context.Context) (*acme.Service, string) {
	// Get current settings from database
	settings, err := s.systemSettingsRepo.Get(ctx)
	if err != nil {
		log.Printf("[CertificateService] Failed to get system settings, using defaults: %v", err)
		// Fallback to production (safer default)
		return acme.NewService(false, s.certsPath), s.defaultACMEEmail
	}

	// Use email from settings if available, otherwise use default
	email := s.defaultACMEEmail
	if settings.ACMEEmail != "" {
		email = settings.ACMEEmail
	}

	// Create ACME service with current staging setting
	return acme.NewService(settings.ACMEStaging, s.certsPath), email
}

// SetCertificateReadyCallback sets the callback to be called when a certificate is ready
// SetNotificationService wires notifications after construction, following the
// setter-injection convention this codebase uses to avoid cycles. (#221)
func (s *CertificateService) SetNotificationService(n *NotificationService) { s.notify = n }

func (s *CertificateService) SetCertificateReadyCallback(cb CertificateReadyCallback) {
	s.onCertReady = cb
}

// notifyCertificateReady calls the callback if set
// first: its hosts have been without it until now.
func (s *CertificateService) notifyCertificateReady(certID string, first bool) {
	if s.onCertReady != nil {
		ctx := context.Background()
		if err := s.onCertReady(ctx, certID, first); err != nil {
			log.Printf("Failed to regenerate configs for certificate %s: %v", certID, err)
		}
	}
}

// hasWildcardDomain reports whether any domain name is a wildcard.
// Wildcard certificates can only be validated via the DNS-01 challenge.
func hasWildcardDomain(domains []string) bool {
	for _, d := range domains {
		if strings.Contains(d, "*") {
			return true
		}
	}
	return false
}

// Create stores a certificate and starts obtaining it in the background.
func (s *CertificateService) Create(ctx context.Context, req *model.CreateCertificateRequest) (*model.Certificate, error) {
	cert, err := s.Prepare(ctx, req)
	if err != nil {
		return nil, err
	}
	s.Start(cert, req.ValidityDays)
	return cert, nil
}

// Prepare checks a certificate request and stores the certificate as pending
// without obtaining it yet: a host can be saved with its ID first.
func (s *CertificateService) Prepare(ctx context.Context, req *model.CreateCertificateRequest) (*model.Certificate, error) {
	// Set defaults
	if req.Provider == "" {
		req.Provider = model.CertProviderLetsEncrypt
	}

	// Wildcard domains require DNS-01 (Let's Encrypt cannot issue wildcards via
	// HTTP-01): fail fast with an actionable error instead of accepting the
	// request and letting the async ACME order fail later.
	if req.Provider == model.CertProviderLetsEncrypt && req.DNSProviderID == nil && hasWildcardDomain(req.DomainNames) {
		return nil, fmt.Errorf("%w: wildcard domains require the DNS-01 challenge — select a DNS provider for this certificate (HTTP-01 cannot issue wildcard certificates)", model.ErrInvalidInput)
	}

	// An Infomaniak row holds DynDNS credentials, which update an A record but
	// cannot write the TXT record DNS-01 needs (#382). The certificate screens
	// leave it out; this also covers clone and direct API calls.
	if req.Provider == model.CertProviderLetsEncrypt && req.DNSProviderID != nil && s.dnsRepo != nil {
		if p, err := s.dnsRepo.GetByID(ctx, *req.DNSProviderID); err == nil && p != nil && p.ProviderType == model.DNSProviderInfomaniak {
			return nil, fmt.Errorf("%w: DNS provider %q is DDNS only and cannot issue certificates — choose a DNS-01 provider", model.ErrInvalidInput, p.Name)
		}
	}

	// The key type is chosen at issuance and kept by every renewal (#364). It
	// only reaches Let's Encrypt; other certificates keep the default.
	keyType, err := model.NormalizeCertKeyType(req.KeyType)
	if err != nil {
		return nil, err
	}
	if req.Provider != model.CertProviderLetsEncrypt {
		keyType = model.CertKeyTypeRSA2048
	}

	cert := &model.Certificate{
		DomainNames: pq.StringArray(req.DomainNames),
		Provider:    req.Provider,
		AutoRenew:   req.AutoRenew,
		KeyType:     keyType,
		Status:      model.CertStatusPending,
	}

	if req.DNSProviderID != nil {
		cert.DNSProviderID = req.DNSProviderID
	}

	// Create certificate record in DB first
	cert, err = s.repo.Create(ctx, cert)
	if err != nil {
		return nil, fmt.Errorf("failed to create certificate record: %w", err)
	}
	return cert, nil
}

// Start obtains a prepared certificate in the background. validityDays is for
// a self-signed one; 0 means a year.
func (s *CertificateService) Start(cert *model.Certificate, validityDays int) {
	switch cert.Provider {
	case model.CertProviderLetsEncrypt:
		go s.obtainLetsEncryptCert(cert.ID, []string(cert.DomainNames), cert.DNSProviderID)
	case model.CertProviderSelfSigned:
		if validityDays <= 0 {
			validityDays = 365
		}
		go s.generateSelfSignedCert(cert.ID, []string(cert.DomainNames), validityDays)
	}
}

// acmeAccount returns the account an earlier certificate was ordered with at
// the same authority, or nil. Let's Encrypt allows ten new accounts per address
// in three hours, which a dozen hosts added in a row would use up.
func (s *CertificateService) acmeAccount(ctx context.Context, acmeService *acme.Service) *acme.ACMEUser {
	accounts, err := s.repo.RecentACMEAccounts(ctx)
	if err != nil {
		log.Printf("[CertificateService] Could not look for an earlier ACME account, a new one is registered: %v", err)
		return nil
	}
	for _, account := range accounts {
		var user acme.ACMEUser
		if err := user.FromJSON(account); err == nil && user.GetPrivateKey() != nil && acmeService.AccountMatchesDirectory(&user) {
			return &user
		}
	}
	return nil
}

// orderCertificate orders with an existing account, and with a new one when the
// authority no longer knows it. The account is returned after a failed order too.
func orderCertificate(existing *acme.ACMEUser, order func(*acme.ACMEUser) (*acme.CertificateResult, *acme.ACMEUser, error)) (*acme.CertificateResult, *acme.ACMEUser, error) {
	result, user, err := order(existing)
	if err != nil && existing != nil && acme.IsUnknownAccount(err) {
		return order(nil)
	}
	return result, user, err
}

// keepACMEAccount stores the account a certificate was ordered with, for its
// renewals and the next new certificate. It has its own statement so that no
// other write can blank it (#253); losing it only costs a registration.
func (s *CertificateService) keepACMEAccount(ctx context.Context, certID string, user *acme.ACMEUser) {
	if user == nil || user.Registration == nil {
		return
	}
	account, err := user.ToJSON()
	if err == nil {
		err = s.repo.SetAcmeAccount(ctx, certID, account)
	}
	if err != nil {
		log.Printf("[CertificateService] Failed to store ACME account for %s: %v", certID, err)
	}
}

// obtainLetsEncryptCert runs in background to obtain Let's Encrypt certificate
// If dnsProviderID is nil, uses HTTP-01 challenge; otherwise uses DNS-01 challenge
func (s *CertificateService) obtainLetsEncryptCert(certID string, domains []string, dnsProviderID *string) {
	ctx := context.Background()

	// Initialize logging
	s.addCertLog(certID, "info", fmt.Sprintf("Starting certificate issuance for domains: %v", domains), "init")

	// Get the certificate record
	cert, err := s.repo.GetByID(ctx, certID)
	if err != nil || cert == nil {
		s.updateCertError(ctx, certID, "failed to get certificate record")
		return
	}

	// Get ACME service with current settings from database
	// This ensures staging/production changes take effect immediately
	acmeService, acmeEmail := s.getACMEService(ctx)

	var result *acme.CertificateResult
	var user *acme.ACMEUser
	existing := s.acmeAccount(ctx, acmeService)

	if dnsProviderID != nil {
		// Use DNS-01 challenge
		s.addCertLog(certID, "info", "Using DNS-01 challenge method", "challenge")

		dnsProvider, err := s.dnsRepo.GetByID(ctx, *dnsProviderID)
		if err != nil || dnsProvider == nil {
			s.updateCertError(ctx, certID, "DNS provider not found")
			return
		}

		s.addCertLog(certID, "info", fmt.Sprintf("DNS provider: %s (%s)", dnsProvider.Name, dnsProvider.ProviderType), "challenge")
		s.addCertLog(certID, "info", "Requesting certificate from Let's Encrypt...", "acme")

		result, user, err = orderCertificate(existing, func(u *acme.ACMEUser) (*acme.CertificateResult, *acme.ACMEUser, error) {
			return acmeService.ObtainCertificate(acmeEmail, domains, dnsProvider, u, cert.KeyType)
		})
		s.keepACMEAccount(ctx, certID, user)
		if err != nil {
			s.updateCertError(ctx, certID, diagnoseDNS01Error(err, dnsProvider.ProviderType))
			return
		}
	} else {
		// Use HTTP-01 challenge (no DNS provider needed)
		s.addCertLog(certID, "info", "Using HTTP-01 challenge method", "challenge")
		if err := checkable(ctx, s.published, domains); err != nil {
			s.addCertLog(certID, "warn", err.Error(), "validation")
		}
		s.addCertLog(certID, "info", "Requesting certificate from Let's Encrypt...", "acme")
		s.addCertLog(certID, "warn", "Make sure the domain points to this server and port 80 is accessible", "validation")

		result, user, err = orderCertificate(existing, func(u *acme.ACMEUser) (*acme.CertificateResult, *acme.ACMEUser, error) {
			return acmeService.ObtainCertificateHTTP(acmeEmail, domains, u, cert.KeyType)
		})
		s.keepACMEAccount(ctx, certID, user)
		if err != nil {
			s.updateCertError(ctx, certID, fmt.Sprintf("failed to obtain certificate via HTTP-01: %v", err))
			return
		}
	}

	s.addCertLog(certID, "success", "Certificate obtained successfully from Let's Encrypt", "acme")

	// Validate certificate before saving
	s.addCertLog(certID, "info", "Validating certificate...", "validate")
	if err := acme.ValidateRenewedCertificate(result.CertificatePEM, result.PrivateKeyPEM, domains); err != nil {
		s.updateCertError(ctx, certID, fmt.Sprintf("certificate validation failed: %v", err))
		return
	}
	s.addCertLog(certID, "success", "Certificate validation passed", "validate")

	// Save certificate files
	s.addCertLog(certID, "info", "Saving certificate files...", "save")
	certPath, keyPath, err := acmeService.SaveCertificateFiles(certID, result.CertificatePEM, result.PrivateKeyPEM, result.IssuerCertificatePEM)
	if err != nil {
		s.updateCertError(ctx, certID, fmt.Sprintf("failed to save certificate files: %v", err))
		return
	}

	// Update certificate record
	s.addCertLog(certID, "info", "Updating certificate record...", "finalize")
	now := time.Now()
	cert.Status = model.CertStatusIssued
	cert.CertificatePEM = result.CertificatePEM
	cert.PrivateKeyPEM = result.PrivateKeyPEM
	cert.IssuerCertificatePEM = result.IssuerCertificatePEM
	cert.ExpiresAt = &result.ExpiresAt
	cert.IssuedAt = &now
	cert.CertificatePath = &certPath
	cert.PrivateKeyPath = &keyPath
	cert.ErrorMessage = nil

	if err := s.repo.UpdateWithMaterial(ctx, cert); err != nil {
		s.updateCertError(ctx, certID, fmt.Sprintf("failed to update certificate: %v", err))
		return
	}

	s.addCertLog(certID, "success", fmt.Sprintf("Certificate issued successfully! Expires: %s", result.ExpiresAt.Format("2006-01-02")), "complete")

	// Save history
	s.saveHistory(cert, "issued", "success", fmt.Sprintf("Certificate issued for %v", []string(cert.DomainNames)))

	// Notify that certificate is ready - regenerate nginx configs for proxy hosts using this cert
	s.notifyCertificateReady(certID, true)
}

// generateSelfSignedCert generates a self-signed certificate
func (s *CertificateService) generateSelfSignedCert(certID string, domains []string, validityDays int) {
	ctx := context.Background()

	// Initialize logging
	s.addCertLog(certID, "info", fmt.Sprintf("Starting self-signed certificate generation for domains: %v", domains), "init")

	cert, err := s.repo.GetByID(ctx, certID)
	if err != nil || cert == nil {
		s.updateCertError(ctx, certID, "failed to get certificate record")
		return
	}

	// Get ACME service (for file operations, staging setting doesn't matter for self-signed)
	acmeService, _ := s.getACMEService(ctx)

	// Generate self-signed certificate
	s.addCertLog(certID, "info", fmt.Sprintf("Generating self-signed certificate (validity: %d days)", validityDays), "generate")
	result, err := acmeService.GenerateSelfSigned(domains, validityDays, "nginx-guard", "US")
	if err != nil {
		s.updateCertError(ctx, certID, fmt.Sprintf("failed to generate self-signed certificate: %v", err))
		return
	}
	s.addCertLog(certID, "success", "Self-signed certificate generated successfully", "generate")

	// Save certificate files
	s.addCertLog(certID, "info", "Saving certificate files...", "save")
	certPath, keyPath, err := acmeService.SaveCertificateFiles(certID, result.CertificatePEM, result.PrivateKeyPEM, result.IssuerCertificatePEM)
	if err != nil {
		s.updateCertError(ctx, certID, fmt.Sprintf("failed to save certificate files: %v", err))
		return
	}

	// Update certificate record
	s.addCertLog(certID, "info", "Updating certificate record...", "finalize")
	now := time.Now()
	cert.Status = model.CertStatusIssued
	cert.CertificatePEM = result.CertificatePEM
	cert.PrivateKeyPEM = result.PrivateKeyPEM
	cert.IssuerCertificatePEM = result.IssuerCertificatePEM
	cert.ExpiresAt = &result.ExpiresAt
	cert.IssuedAt = &now
	cert.CertificatePath = &certPath
	cert.PrivateKeyPath = &keyPath
	cert.ErrorMessage = nil

	if err := s.repo.UpdateWithMaterial(ctx, cert); err != nil {
		s.updateCertError(ctx, certID, fmt.Sprintf("failed to update certificate: %v", err))
		return
	}

	s.addCertLog(certID, "success", fmt.Sprintf("Self-signed certificate created successfully! Expires: %s", result.ExpiresAt.Format("2006-01-02")), "complete")

	// Save history
	s.saveHistory(cert, "issued", "success", fmt.Sprintf("Self-signed certificate created for %v", []string(cert.DomainNames)))

	// Notify that certificate is ready - regenerate nginx configs for proxy hosts using this cert
	s.notifyCertificateReady(certID, true)
}

// UploadCustom uploads a custom certificate
func (s *CertificateService) UploadCustom(ctx context.Context, req *model.UploadCertificateRequest) (*model.Certificate, error) {
	// Validate certificate
	domains, expiresAt, err := acme.ValidateCertificate(req.CertificatePEM)
	if err != nil {
		return nil, fmt.Errorf("invalid certificate: %w", err)
	}

	// Use provided domains or extracted domains
	if len(req.DomainNames) == 0 {
		req.DomainNames = domains
	}

	cert := &model.Certificate{
		DomainNames:          pq.StringArray(req.DomainNames),
		Provider:             model.CertProviderCustom,
		Status:               model.CertStatusIssued,
		AutoRenew:            false, // Custom certs don't auto-renew
		CertificatePEM:       req.CertificatePEM,
		PrivateKeyPEM:        req.PrivateKeyPEM,
		IssuerCertificatePEM: req.IssuerPEM,
		ExpiresAt:            &expiresAt,
	}

	now := time.Now()
	cert.IssuedAt = &now

	// Create record. Create returns the key material it stored, so the struct
	// used for the follow-up path write is still complete — before #253 it was
	// not, and the follow-up write put the empty PEMs back into the row.
	cert, err = s.repo.Create(ctx, cert)
	if err != nil {
		return nil, fmt.Errorf("failed to create certificate record: %w", err)
	}

	// Save files (use any ACME service instance, staging setting doesn't matter for file operations)
	acmeService, _ := s.getACMEService(ctx)
	certPath, keyPath, err := acmeService.SaveCertificateFiles(cert.ID, req.CertificatePEM, req.PrivateKeyPEM, req.IssuerPEM)
	if err != nil {
		return nil, fmt.Errorf("failed to save certificate files: %w", err)
	}

	cert.CertificatePath = &certPath
	cert.PrivateKeyPath = &keyPath

	// Paths only — the material was written by Create and must not be rewritten.
	if err := s.repo.Update(ctx, cert); err != nil {
		return nil, fmt.Errorf("failed to update certificate paths: %w", err)
	}

	return cert, nil
}

// UpdateCustom replaces an existing custom certificate's PEM data in-place
func (s *CertificateService) UpdateCustom(ctx context.Context, certID string, req *model.UploadCertificateRequest) (*model.Certificate, error) {
	// Get existing certificate
	cert, err := s.repo.GetByID(ctx, certID)
	if err != nil {
		return nil, fmt.Errorf("failed to get certificate: %w", err)
	}
	if cert == nil {
		return nil, model.ErrNotFound
	}

	// Only custom certificates can be updated this way
	if cert.Provider != model.CertProviderCustom {
		return nil, model.ErrCustomCertOnly
	}

	// Validate new certificate
	domains, expiresAt, err := acme.ValidateCertificate(req.CertificatePEM)
	if err != nil {
		return nil, fmt.Errorf("invalid certificate: %w", err)
	}

	// Use provided domains or extracted domains
	if len(req.DomainNames) == 0 {
		req.DomainNames = domains
	}

	// Save files (overwrite existing paths) - with backup
	acmeService, _ := s.getACMEService(ctx)
	restore, cleanup, backupErr := acmeService.BackupCertificateFiles(certID)
	if backupErr != nil {
		log.Printf("[CertificateService] Warning: backup failed for %s: %v", certID, backupErr)
		restore = func() error { return nil }
		cleanup = func() {}
	} else {
		defer cleanup()
	}

	certPath, keyPath, err := acmeService.SaveCertificateFiles(certID, req.CertificatePEM, req.PrivateKeyPEM, req.IssuerPEM)
	if err != nil {
		if restoreErr := restore(); restoreErr != nil {
			log.Printf("[CertificateService] Warning: restore failed for %s: %v", certID, restoreErr)
		}
		return nil, fmt.Errorf("failed to save certificate files: %w", err)
	}

	// Update certificate record
	now := time.Now()
	cert.DomainNames = req.DomainNames
	cert.CertificatePEM = req.CertificatePEM
	cert.PrivateKeyPEM = req.PrivateKeyPEM
	cert.IssuerCertificatePEM = req.IssuerPEM
	cert.ExpiresAt = &expiresAt
	cert.IssuedAt = &now
	cert.CertificatePath = &certPath
	cert.PrivateKeyPath = &keyPath
	cert.Status = model.CertStatusIssued
	cert.ErrorMessage = nil

	if err := s.repo.UpdateWithMaterial(ctx, cert); err != nil {
		return nil, fmt.Errorf("failed to update certificate: %w", err)
	}

	// Notify that certificate is ready - regenerate nginx configs
	s.notifyCertificateReady(certID, false)

	return cert, nil
}

// GetByID retrieves a certificate by ID
func (s *CertificateService) GetByID(ctx context.Context, id string) (*model.Certificate, error) {
	return s.repo.GetByID(ctx, id)
}

// GetWithDetails is what the detail modal reads. It exists so that view gets
// its linked hosts from the same query the list and the delete guard use,
// instead of re-deriving them client-side from a page of proxy hosts (#302).
func (s *CertificateService) GetWithDetails(ctx context.Context, id string) (*model.CertificateWithDetails, error) {
	cert, err := s.repo.GetByID(ctx, id)
	if err != nil || cert == nil {
		return nil, err
	}

	details := cert.ToWithDetails()
	linked, err := s.repo.ListLinkedHosts(ctx, []string{id})
	if err != nil {
		log.Printf("[CertificateService] could not resolve linked hosts for %s; the section will read as empty: %v", id, err)
	} else if hosts := linked[id]; len(hosts) > 0 {
		details.LinkedHosts = hosts
	}

	return &details, nil
}

// RecoverMaterialFromDisk repairs a certificate whose key material was emptied
// in the database by the pre-fix write path (#253) but whose files are still on
// disk, which is the common case: nginx keeps serving from
// <certs>/<id>/fullchain.pem + privkey.pem, so the row is recoverable byte for
// byte. It reads those files back, verifies the key still matches the
// certificate, persists them, and fills the passed struct in.
//
// Returns false (with no error) when there is nothing to recover — the row is
// intact, or its files are gone and only a fresh issuance/upload can fix it.
// ErrCertMaterialUnrecoverable means the files on disk cannot restore this row —
// a data condition (path outside the certs dir, or a mismatched pair), not a
// server fault. Callers should report the actionable message, not a 500.
var ErrCertMaterialUnrecoverable = errors.New("certificate material cannot be recovered from disk")

func (s *CertificateService) RecoverMaterialFromDisk(ctx context.Context, cert *model.Certificate) (bool, error) {
	if cert == nil || (cert.CertificatePEM != "" && cert.PrivateKeyPEM != "") {
		return false, nil
	}
	if cert.CertificatePath == nil || cert.PrivateKeyPath == nil ||
		*cert.CertificatePath == "" || *cert.PrivateKeyPath == "" {
		return false, nil
	}

	certPath, err := s.certFileUnderCertsDir(*cert.CertificatePath)
	if err != nil {
		return false, fmt.Errorf("%w: %v", ErrCertMaterialUnrecoverable, err)
	}
	keyPath, err := s.certFileUnderCertsDir(*cert.PrivateKeyPath)
	if err != nil {
		return false, fmt.Errorf("%w: %v", ErrCertMaterialUnrecoverable, err)
	}

	fullchain, err := os.ReadFile(certPath)
	if err != nil {
		return false, nil // no file on disk: nothing to recover from
	}
	keyPEM, err := os.ReadFile(keyPath)
	if err != nil {
		return false, nil
	}

	// The file stores the fullchain: the leaf first, then the issuer chain.
	leafPEM, issuerPEM := splitFullchain(string(fullchain))
	if leafPEM == "" || len(keyPEM) == 0 {
		return false, nil
	}

	// Only persist material that actually belongs together — a mismatched pair
	// would replace "nothing to download" with a download that cannot be used.
	if _, err := tls.X509KeyPair([]byte(leafPEM), keyPEM); err != nil {
		return false, fmt.Errorf("%w: files on disk do not form a valid key pair: %v", ErrCertMaterialUnrecoverable, err)
	}

	if err := s.repo.RestoreMaterial(ctx, cert.ID, leafPEM, string(keyPEM), issuerPEM); err != nil {
		return false, err
	}

	cert.CertificatePEM = leafPEM
	cert.PrivateKeyPEM = string(keyPEM)
	cert.IssuerCertificatePEM = issuerPEM

	log.Printf("[CertificateService] Restored certificate material for %s from %s", cert.ID, certPath)
	return true, nil
}

// certFileUnderCertsDir resolves a stored certificate file path and refuses
// anything outside the configured certificates directory. The paths come from
// our own writes, never from user input, but this is the one place that turns a
// database string into a file read, so it stays bounded.
func (s *CertificateService) certFileUnderCertsDir(path string) (string, error) {
	clean := filepath.Clean(path)
	base := filepath.Clean(s.certsPath)
	if !strings.HasPrefix(clean, base+string(filepath.Separator)) {
		return "", fmt.Errorf("certificate file %q is outside the certificates directory", path)
	}
	return clean, nil
}

// splitFullchain splits a fullchain PEM into the leaf certificate and the
// remaining issuer chain, the same layout SaveCertificateFiles writes.
func splitFullchain(fullchain string) (leafPEM, issuerPEM string) {
	rest := []byte(fullchain)
	var leaf strings.Builder
	var issuer strings.Builder
	for {
		block, remainder := pem.Decode(rest)
		if block == nil {
			break
		}
		rest = remainder
		if leaf.Len() == 0 {
			pem.Encode(&leaf, block)
			continue
		}
		pem.Encode(&issuer, block)
	}
	return leaf.String(), issuer.String()
}

// List retrieves certificates with pagination, search, sort, and filters
func (s *CertificateService) List(ctx context.Context, page, perPage int, search, sortBy, sortOrder, status, provider string) (*model.CertificateListResponse, error) {
	certs, total, err := s.repo.List(ctx, page, perPage, search, sortBy, sortOrder, status, provider)
	if err != nil {
		return nil, err
	}

	totalPages := (total + perPage - 1) / perPage

	details := make([]model.CertificateWithDetails, len(certs))
	ids := make([]string, len(certs))
	for i := range certs {
		details[i] = certs[i].ToWithDetails()
		ids[i] = certs[i].ID
	}

	// One query for the whole page. A failure here is not worth failing the
	// list over — the certificates themselves are what the page is for — but
	// it must not be silent either, because an empty column and a column that
	// could not be filled look identical and that ambiguity is exactly what
	// #302 was about.
	linked, err := s.repo.ListLinkedHosts(ctx, ids)
	if err != nil {
		log.Printf("[CertificateService] could not resolve linked hosts for this page; the column will read as empty: %v", err)
	} else {
		for i := range details {
			if hosts := linked[details[i].ID]; len(hosts) > 0 {
				details[i].LinkedHosts = hosts
			}
		}
	}

	return &model.CertificateListResponse{
		Data:       details,
		Total:      total,
		Page:       page,
		PerPage:    perPage,
		TotalPages: totalPages,
	}, nil
}

// DeleteErrorCertificates deletes all certificates with error status.
//
// A still-referenced cert can land in 'error' (e.g. RecoverInterruptedStates
// routes an interrupted issuance/renewal there while a proxy host still points
// at it), so the same in-use guard as Delete applies per-cert: removing a
// referenced cert's files while its nginx config still references them breaks
// the next nginx -t system-wide. Referenced certs are skipped.
func (s *CertificateService) DeleteErrorCertificates(ctx context.Context) (int64, error) {
	// Get error certificates for file cleanup
	errorCerts, err := s.repo.ListByStatus(ctx, "error")
	if err != nil {
		return 0, fmt.Errorf("failed to list error certificates: %w", err)
	}

	acmeService, _ := s.getACMEService(ctx)

	var count int64
	for _, cert := range errorCerts {
		// Skip certs still referenced by a proxy/redirect host.
		if s.inUseChecker != nil {
			proxyCount, redirectCount, err := s.inUseChecker(ctx, cert.ID)
			if err != nil {
				return count, fmt.Errorf("failed to check certificate usage: %w", err)
			}
			if proxyCount+redirectCount > 0 {
				log.Printf("[CertificateService] Skipping error cert %s: referenced by %d proxy host(s) and %d redirect host(s)",
					cert.ID, proxyCount, redirectCount)
				continue
			}
		}

		// Delete files (best-effort) then the DB row.
		_ = acmeService.DeleteCertificateFiles(cert.ID)
		if err := s.repo.Delete(ctx, cert.ID); err != nil {
			return count, fmt.Errorf("failed to delete error certificate %s: %w", cert.ID, err)
		}
		count++
	}

	return count, nil
}

// Delete removes a certificate
func (s *CertificateService) Delete(ctx context.Context, id string) error {
	// In-use guard: deleting a referenced certificate removes its files from
	// disk while the generated nginx configs still point at them — the next
	// nginx -t then fails system-wide. The FKs are ON DELETE SET NULL, so the
	// DB would silently detach while the on-disk configs go stale.
	if s.inUseChecker != nil {
		proxyCount, redirectCount, err := s.inUseChecker(ctx, id)
		if err != nil {
			return fmt.Errorf("failed to check certificate usage: %w", err)
		}
		if proxyCount+redirectCount > 0 {
			return fmt.Errorf("%w: referenced by %d proxy host(s) and %d redirect host(s); unassign it from those hosts first",
				model.ErrCertificateInUse, proxyCount, redirectCount)
		}
	}

	// Delete certificate files (use any ACME service instance, staging setting doesn't matter)
	acmeService, _ := s.getACMEService(ctx)
	if err := acmeService.DeleteCertificateFiles(id); err != nil {
		// Log but continue - files might not exist
	}

	return s.repo.Delete(ctx, id)
}

func (s *CertificateService) ClearError(ctx context.Context, id string) error {
	return s.repo.ClearError(ctx, id)
}
