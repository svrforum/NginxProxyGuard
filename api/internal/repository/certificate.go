package repository

import (
	"context"
	"database/sql"
	"fmt"
	"strings"
	"time"

	"github.com/lib/pq"
	"nginx-proxy-guard/internal/database"
	"nginx-proxy-guard/internal/model"
)

// CertificateRepository is deliberately NOT cached. A certificate row carries
// private key material in columns the model tags `json:"-"` (certificate_pem,
// private_key_pem, issuer_certificate_pem, acme_account), so a JSON round-trip
// through Valkey returned a certificate with the key material silently missing —
// and the callers that then wrote that struct back destroyed the row (#253).
// The cache also had no hot path left to serve: nginx config generation does not
// look certificates up per host (SyncAllConfigs never calls GetByID); the only
// callers are proxy-host validation and the certificate screens themselves.
// Caching key material would be the wrong fix, so there is no cache here.
type CertificateRepository struct {
	db *database.DB
}

func NewCertificateRepository(db *database.DB) *CertificateRepository {
	return &CertificateRepository{db: db}
}

func (r *CertificateRepository) Create(ctx context.Context, cert *model.Certificate) (*model.Certificate, error) {
	query := `
		INSERT INTO certificates (
			domain_names, dns_provider_id, status, provider, auto_renew, key_type,
			expires_at, issued_at, certificate_path, private_key_path,
			certificate_pem, private_key_pem, issuer_certificate_pem, acme_account, renewal_attempted_at
		)
		VALUES ($1, $2, $3, $4, $5, COALESCE(NULLIF($6, ''), 'rsa2048'), $7, $8, $9, $10, $11, $12, $13, $14,
			CASE WHEN $4::varchar = 'letsencrypt' THEN now() END)
		RETURNING id, domain_names, dns_provider_id, status, provider, auto_renew, key_type,
			expires_at, issued_at, renewal_attempted_at, error_message,
			certificate_path, private_key_path,
			certificate_pem, private_key_pem, issuer_certificate_pem, acme_account,
			created_at, updated_at
	`

	result := &model.Certificate{}
	var dnsProviderID sql.NullString
	var expiresAt, issuedAt, renewalAttemptedAt sql.NullTime
	var errorMessage, certPath, keyPath sql.NullString
	// The PEM columns MUST come back: callers reassign cert = repo.Create(...)
	// and a partial RETURNING left them holding a certificate with no key
	// material, which the follow-up write then persisted (#253).
	var certPEM, keyPEM, issuerPEM sql.NullString
	var acmeAccountOut []byte

	// Ensure acme_account is valid JSON
	acmeAccount := cert.AcmeAccount
	if acmeAccount == nil || len(acmeAccount) == 0 {
		acmeAccount = []byte("{}")
	}

	err := r.db.QueryRowContext(ctx, query,
		pq.Array(cert.DomainNames),
		toNullString(cert.DNSProviderID),
		cert.Status,
		cert.Provider,
		cert.AutoRenew,
		cert.KeyType,
		toNullTime(cert.ExpiresAt),
		toNullTime(cert.IssuedAt),
		toNullString(cert.CertificatePath),
		toNullString(cert.PrivateKeyPath),
		cert.CertificatePEM,
		cert.PrivateKeyPEM,
		cert.IssuerCertificatePEM,
		acmeAccount,
	).Scan(
		&result.ID,
		&result.DomainNames,
		&dnsProviderID,
		&result.Status,
		&result.Provider,
		&result.AutoRenew,
		&result.KeyType,
		&expiresAt,
		&issuedAt,
		&renewalAttemptedAt,
		&errorMessage,
		&certPath,
		&keyPath,
		&certPEM,
		&keyPEM,
		&issuerPEM,
		&acmeAccountOut,
		&result.CreatedAt,
		&result.UpdatedAt,
	)

	if err != nil {
		return nil, fmt.Errorf("failed to create certificate: %w", err)
	}

	result.DNSProviderID = fromNullString(dnsProviderID)
	result.ExpiresAt = fromNullTime(expiresAt)
	result.IssuedAt = fromNullTime(issuedAt)
	result.RenewalAttemptedAt = fromNullTime(renewalAttemptedAt)
	result.ErrorMessage = fromNullString(errorMessage)
	result.CertificatePath = fromNullString(certPath)
	result.PrivateKeyPath = fromNullString(keyPath)
	result.CertificatePEM = fromNullStringValue(certPEM)
	result.PrivateKeyPEM = fromNullStringValue(keyPEM)
	result.IssuerCertificatePEM = fromNullStringValue(issuerPEM)
	result.AcmeAccount = acmeAccountOut

	return result, nil
}

// GetByID returns the full certificate row, key material included. It is the
// only read that carries the PEMs and the ACME account, so it must stay
// complete: acme_account was previously left out of the SELECT, which made
// every renewal register a brand-new Let's Encrypt account (10 per IP per 3
// hours) and let the follow-up write blank the stored one (#253).
func (r *CertificateRepository) GetByID(ctx context.Context, id string) (*model.Certificate, error) {
	query := `
		SELECT c.id, c.domain_names, c.dns_provider_id, c.status, c.provider, c.auto_renew, c.key_type,
			c.expires_at, c.issued_at, c.renewal_attempted_at, c.error_message,
			c.certificate_path, c.private_key_path,
			c.certificate_pem, c.private_key_pem, c.issuer_certificate_pem, c.acme_account,
			c.created_at, c.updated_at,
			d.id, d.name, d.provider_type, d.is_default, d.created_at, d.updated_at
		FROM certificates c
		LEFT JOIN dns_providers d ON c.dns_provider_id = d.id
		WHERE c.id = $1
	`

	cert := &model.Certificate{}
	var dnsProviderID sql.NullString
	var expiresAt, issuedAt, renewalAttemptedAt sql.NullTime
	var errorMessage, certPath, keyPath sql.NullString
	var certPEM, keyPEM, issuerPEM sql.NullString
	var acmeAccount []byte

	// DNS Provider fields (nullable)
	var dpID, dpName, dpType sql.NullString
	var dpIsDefault sql.NullBool
	var dpCreatedAt, dpUpdatedAt sql.NullTime

	err := r.db.QueryRowContext(ctx, query, id).Scan(
		&cert.ID,
		&cert.DomainNames,
		&dnsProviderID,
		&cert.Status,
		&cert.Provider,
		&cert.AutoRenew,
		&cert.KeyType,
		&expiresAt,
		&issuedAt,
		&renewalAttemptedAt,
		&errorMessage,
		&certPath,
		&keyPath,
		&certPEM,
		&keyPEM,
		&issuerPEM,
		&acmeAccount,
		&cert.CreatedAt,
		&cert.UpdatedAt,
		&dpID,
		&dpName,
		&dpType,
		&dpIsDefault,
		&dpCreatedAt,
		&dpUpdatedAt,
	)

	if err == sql.ErrNoRows {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("failed to get certificate: %w", err)
	}

	cert.DNSProviderID = fromNullString(dnsProviderID)
	cert.ExpiresAt = fromNullTime(expiresAt)
	cert.IssuedAt = fromNullTime(issuedAt)
	cert.RenewalAttemptedAt = fromNullTime(renewalAttemptedAt)
	cert.ErrorMessage = fromNullString(errorMessage)
	cert.CertificatePath = fromNullString(certPath)
	cert.PrivateKeyPath = fromNullString(keyPath)
	cert.CertificatePEM = fromNullStringValue(certPEM)
	cert.PrivateKeyPEM = fromNullStringValue(keyPEM)
	cert.IssuerCertificatePEM = fromNullStringValue(issuerPEM)
	cert.AcmeAccount = acmeAccount
	cert.Test = model.IsTestCertificate(cert.CertificatePEM)

	// Attach DNS provider if exists
	if dpID.Valid {
		cert.DNSProvider = &model.DNSProvider{
			ID:           dpID.String,
			Name:         dpName.String,
			ProviderType: dpType.String,
			IsDefault:    dpIsDefault.Bool,
			CreatedAt:    dpCreatedAt.Time,
			UpdatedAt:    dpUpdatedAt.Time,
		}
	}

	return cert, nil
}

func (r *CertificateRepository) List(ctx context.Context, page, perPage int, search, sortBy, sortOrder, status, provider string) ([]model.Certificate, int, error) {
	if page < 1 {
		page = 1
	}
	if perPage < 1 {
		perPage = 20
	}
	offset := (page - 1) * perPage

	// Build WHERE clause
	var conditions []string
	var args []interface{}
	argIndex := 1

	if search != "" {
		conditions = append(conditions, fmt.Sprintf("array_to_string(c.domain_names, ',') ILIKE $%d", argIndex))
		args = append(args, "%"+search+"%")
		argIndex++
	}

	validStatuses := map[string]bool{"pending": true, "issued": true, "expired": true, "error": true, "renewing": true}
	if status != "" && validStatuses[status] {
		conditions = append(conditions, fmt.Sprintf("c.status = $%d", argIndex))
		args = append(args, status)
		argIndex++
	}

	validProviders := map[string]bool{"letsencrypt": true, "selfsigned": true, "custom": true}
	if provider != "" && validProviders[provider] {
		conditions = append(conditions, fmt.Sprintf("c.provider = $%d", argIndex))
		args = append(args, provider)
		argIndex++
	}

	whereClause := ""
	if len(conditions) > 0 {
		whereClause = " WHERE " + strings.Join(conditions, " AND ")
	}

	// Count total
	var total int
	countQuery := `SELECT COUNT(*) FROM certificates c` + whereClause
	if err := r.db.QueryRowContext(ctx, countQuery, args...).Scan(&total); err != nil {
		return nil, 0, fmt.Errorf("failed to count certificates: %w", err)
	}

	// Build ORDER BY clause
	orderByClause := "c.created_at DESC" // default
	validSortFields := map[string]string{
		"domain":  "c.domain_names[1]",
		"expires": "c.expires_at",
		"created": "c.created_at",
	}
	if sortField, ok := validSortFields[sortBy]; ok {
		order := "DESC"
		if sortOrder == "asc" {
			order = "ASC"
		}
		if sortBy == "expires" {
			orderByClause = fmt.Sprintf("%s %s NULLS LAST", sortField, order)
		} else {
			orderByClause = fmt.Sprintf("%s %s", sortField, order)
		}
	}

	query := fmt.Sprintf(`
		SELECT c.id, c.domain_names, c.dns_provider_id, c.status, c.provider, c.auto_renew, c.key_type,
			c.expires_at, c.issued_at, c.renewal_attempted_at, c.error_message,
			c.certificate_path, c.private_key_path, c.created_at, c.updated_at,
			d.id, d.name, d.provider_type, COALESCE(c.certificate_pem, '')
		FROM certificates c
		LEFT JOIN dns_providers d ON c.dns_provider_id = d.id
		%s
		ORDER BY %s
		LIMIT $%d OFFSET $%d
	`, whereClause, orderByClause, argIndex, argIndex+1)

	args = append(args, perPage, offset)
	rows, err := r.db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, 0, fmt.Errorf("failed to list certificates: %w", err)
	}
	defer rows.Close()

	var certs []model.Certificate
	for rows.Next() {
		var cert model.Certificate
		var dnsProviderID sql.NullString
		var expiresAt, issuedAt, renewalAttemptedAt sql.NullTime
		var errorMessage, certPath, keyPath sql.NullString
		var certPEM string
		var dpID, dpName, dpType sql.NullString

		err := rows.Scan(
			&cert.ID,
			&cert.DomainNames,
			&dnsProviderID,
			&cert.Status,
			&cert.Provider,
			&cert.AutoRenew,
			&cert.KeyType,
			&expiresAt,
			&issuedAt,
			&renewalAttemptedAt,
			&errorMessage,
			&certPath,
			&keyPath,
			&cert.CreatedAt,
			&cert.UpdatedAt,
			&dpID,
			&dpName,
			&dpType,
			&certPEM,
		)
		if err != nil {
			return nil, 0, fmt.Errorf("failed to scan certificate: %w", err)
		}

		cert.DNSProviderID = fromNullString(dnsProviderID)
		cert.ExpiresAt = fromNullTime(expiresAt)
		cert.IssuedAt = fromNullTime(issuedAt)
		cert.RenewalAttemptedAt = fromNullTime(renewalAttemptedAt)
		cert.ErrorMessage = fromNullString(errorMessage)
		cert.CertificatePath = fromNullString(certPath)
		cert.PrivateKeyPath = fromNullString(keyPath)
		cert.Test = model.IsTestCertificate(certPEM)

		if dpID.Valid {
			cert.DNSProvider = &model.DNSProvider{
				ID:           dpID.String,
				Name:         dpName.String,
				ProviderType: dpType.String,
			}
		}

		certs = append(certs, cert)
	}

	return certs, total, nil
}

func (r *CertificateRepository) DeleteByErrorStatus(ctx context.Context) (int64, error) {
	result, err := r.db.ExecContext(ctx, `DELETE FROM certificates WHERE status = 'error'`)
	if err != nil {
		return 0, fmt.Errorf("failed to delete error certificates: %w", err)
	}
	deleted, _ := result.RowsAffected()
	return deleted, nil
}

func (r *CertificateRepository) ListByStatus(ctx context.Context, status string) ([]model.Certificate, error) {
	query := `
		SELECT id, domain_names, dns_provider_id, status, provider, auto_renew, key_type,
			expires_at, issued_at, certificate_path, private_key_path,
			created_at, updated_at
		FROM certificates
		WHERE status = $1
	`

	rows, err := r.db.QueryContext(ctx, query, status)
	if err != nil {
		return nil, fmt.Errorf("failed to list certificates by status: %w", err)
	}
	defer rows.Close()

	var certs []model.Certificate
	for rows.Next() {
		var cert model.Certificate
		var dnsProviderID sql.NullString
		var expiresAt, issuedAt sql.NullTime
		var certPath, keyPath sql.NullString

		err := rows.Scan(
			&cert.ID,
			&cert.DomainNames,
			&dnsProviderID,
			&cert.Status,
			&cert.Provider,
			&cert.AutoRenew,
			&cert.KeyType,
			&expiresAt,
			&issuedAt,
			&certPath,
			&keyPath,
			&cert.CreatedAt,
			&cert.UpdatedAt,
		)
		if err != nil {
			return nil, fmt.Errorf("failed to scan certificate: %w", err)
		}

		cert.DNSProviderID = fromNullString(dnsProviderID)
		cert.ExpiresAt = fromNullTime(expiresAt)
		cert.IssuedAt = fromNullTime(issuedAt)
		cert.CertificatePath = fromNullString(certPath)
		cert.PrivateKeyPath = fromNullString(keyPath)

		certs = append(certs, cert)
	}

	return certs, nil
}

// Update writes a certificate's metadata: status, timestamps, error message,
// file paths and auto-renew. It deliberately does NOT touch the key material
// (certificate_pem, private_key_pem, issuer_certificate_pem, acme_account).
//
// Most callers — "mark as renewing", "record a renewal error", "store the file
// paths" — carry no key material, and rewriting those columns from the struct
// they happen to hold is what destroyed certificates in #253. Issuance and
// successful renewal, the only paths that legitimately produce new material,
// call UpdateWithMaterial instead; the download self-heal calls RestoreMaterial.
func (r *CertificateRepository) Update(ctx context.Context, cert *model.Certificate) error {
	query := `
		UPDATE certificates
		SET status = $1, expires_at = $2, issued_at = $3, renewal_attempted_at = $4,
			error_message = $5, certificate_path = $6, private_key_path = $7,
			auto_renew = $8
		WHERE id = $9
	`

	_, err := r.db.ExecContext(ctx, query,
		cert.Status,
		toNullTime(cert.ExpiresAt),
		toNullTime(cert.IssuedAt),
		toNullTime(cert.RenewalAttemptedAt),
		toNullString(persistedErrorPtr(cert.ErrorMessage)),
		toNullString(cert.CertificatePath),
		toNullString(cert.PrivateKeyPath),
		cert.AutoRenew,
		cert.ID,
	)

	if err != nil {
		return fmt.Errorf("failed to update certificate: %w", err)
	}

	return nil
}

// UpdateWithMaterial writes the metadata Update writes plus the certificate's
// key material. Only issuance, successful renewal and a custom-certificate
// replacement have new material to store, so only those call it. The ACME
// account is not part of it — that has its own statement, SetAcmeAccount.
//
// It refuses an empty certificate or private key rather than persisting one:
// every historical instance of the certificate/key columns being emptied came
// from a caller that had lost the material, never from an operator asking for
// it. Deleting a certificate is how material is removed.
func (r *CertificateRepository) UpdateWithMaterial(ctx context.Context, cert *model.Certificate) error {
	if cert.CertificatePEM == "" || cert.PrivateKeyPEM == "" {
		return fmt.Errorf("refusing to store certificate %s without certificate and private key material", cert.ID)
	}

	query := `
		UPDATE certificates
		SET status = $1, expires_at = $2, issued_at = $3, renewal_attempted_at = $4,
			error_message = $5, certificate_path = $6, private_key_path = $7,
			certificate_pem = $8, private_key_pem = $9, issuer_certificate_pem = $10,
			auto_renew = $11
		WHERE id = $12
	`

	_, err := r.db.ExecContext(ctx, query,
		cert.Status,
		toNullTime(cert.ExpiresAt),
		toNullTime(cert.IssuedAt),
		toNullTime(cert.RenewalAttemptedAt),
		toNullString(persistedErrorPtr(cert.ErrorMessage)),
		toNullString(cert.CertificatePath),
		toNullString(cert.PrivateKeyPath),
		cert.CertificatePEM,
		cert.PrivateKeyPEM,
		cert.IssuerCertificatePEM,
		cert.AutoRenew,
		cert.ID,
	)

	if err != nil {
		return fmt.Errorf("failed to update certificate: %w", err)
	}

	return nil
}

// SetAcmeAccount stores the serialized ACME account for a certificate. It is
// its own statement because only the two paths that actually register an
// account (initial issuance, and a renewal that had to create a new one) have
// one to write — everything else must leave the column alone. Blanking it made
// every later renewal register a fresh Let's Encrypt account, which the CA rate
// limits to 10 per IP per 3 hours (#253).
func (r *CertificateRepository) SetAcmeAccount(ctx context.Context, id string, account []byte) error {
	if len(account) == 0 {
		return fmt.Errorf("refusing to store an empty ACME account for certificate %s", id)
	}

	_, err := r.db.ExecContext(ctx,
		`UPDATE certificates SET acme_account = $1 WHERE id = $2`, account, id)
	if err != nil {
		return fmt.Errorf("failed to update ACME account: %w", err)
	}
	return nil
}

// RestoreMaterial writes only the key material, for the download path's
// self-heal: a row damaged by the pre-fix Update whose files are still on disk
// gets its PEM columns filled back in without touching status, paths or the
// ACME account. Empty material is refused for the same reason as in
// UpdateWithMaterial.
func (r *CertificateRepository) RestoreMaterial(ctx context.Context, id, certPEM, keyPEM, issuerPEM string) error {
	if certPEM == "" || keyPEM == "" {
		return fmt.Errorf("refusing to restore certificate %s without certificate and private key material", id)
	}

	result, err := r.db.ExecContext(ctx, `
		UPDATE certificates
		SET certificate_pem = $1, private_key_pem = $2, issuer_certificate_pem = $3,
			updated_at = NOW()
		WHERE id = $4
	`, certPEM, keyPEM, issuerPEM, id)
	if err != nil {
		return fmt.Errorf("failed to restore certificate material: %w", err)
	}

	rowsAffected, _ := result.RowsAffected()
	if rowsAffected == 0 {
		return model.ErrNotFound
	}
	return nil
}

func (r *CertificateRepository) ClearError(ctx context.Context, id string) error {
	result, err := r.db.ExecContext(ctx, `UPDATE certificates SET error_message = NULL WHERE id = $1`, id)
	if err != nil {
		return fmt.Errorf("failed to clear certificate error: %w", err)
	}
	rowsAffected, _ := result.RowsAffected()
	if rowsAffected == 0 {
		return fmt.Errorf("certificate not found")
	}
	return nil
}

func (r *CertificateRepository) Delete(ctx context.Context, id string) error {
	result, err := r.db.ExecContext(ctx, `DELETE FROM certificates WHERE id = $1`, id)
	if err != nil {
		return fmt.Errorf("failed to delete certificate: %w", err)
	}

	rowsAffected, _ := result.RowsAffected()
	if rowsAffected == 0 {
		return model.ErrNotFound
	}

	return nil
}

func (r *CertificateRepository) GetByDomains(ctx context.Context, domains []string) (*model.Certificate, error) {
	// Find certificate that matches any of the domains
	query := `
		SELECT id, domain_names, dns_provider_id, status, provider, auto_renew, key_type,
			expires_at, issued_at, certificate_path, private_key_path,
			created_at, updated_at
		FROM certificates
		WHERE domain_names && $1 AND status = 'issued'
		ORDER BY created_at DESC
		LIMIT 1
	`

	cert := &model.Certificate{}
	var dnsProviderID sql.NullString
	var expiresAt, issuedAt sql.NullTime
	var certPath, keyPath sql.NullString

	err := r.db.QueryRowContext(ctx, query, pq.Array(domains)).Scan(
		&cert.ID,
		&cert.DomainNames,
		&dnsProviderID,
		&cert.Status,
		&cert.Provider,
		&cert.AutoRenew,
		&cert.KeyType,
		&expiresAt,
		&issuedAt,
		&certPath,
		&keyPath,
		&cert.CreatedAt,
		&cert.UpdatedAt,
	)

	if err == sql.ErrNoRows {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("failed to get certificate by domains: %w", err)
	}

	cert.DNSProviderID = fromNullString(dnsProviderID)
	cert.ExpiresAt = fromNullTime(expiresAt)
	cert.IssuedAt = fromNullTime(issuedAt)
	cert.CertificatePath = fromNullString(certPath)
	cert.PrivateKeyPath = fromNullString(keyPath)

	return cert, nil
}

func (r *CertificateRepository) GetExpiringSoon(ctx context.Context, days int) ([]model.Certificate, error) {
	query := `
		SELECT id, domain_names, dns_provider_id, status, provider, auto_renew, key_type,
			expires_at, issued_at, certificate_path, private_key_path,
			error_message, renewal_attempted_at,
			created_at, updated_at
		FROM certificates
		WHERE status = 'issued'
			AND auto_renew = true
			AND expires_at <= NOW() + INTERVAL '1 day' * $1
		ORDER BY expires_at ASC
	`

	rows, err := r.db.QueryContext(ctx, query, days)
	if err != nil {
		return nil, fmt.Errorf("failed to get expiring certificates: %w", err)
	}
	defer rows.Close()

	var certs []model.Certificate
	for rows.Next() {
		var cert model.Certificate
		var dnsProviderID sql.NullString
		var expiresAt, issuedAt, renewalAttemptedAt sql.NullTime
		var certPath, keyPath, errorMessage sql.NullString

		err := rows.Scan(
			&cert.ID,
			&cert.DomainNames,
			&dnsProviderID,
			&cert.Status,
			&cert.Provider,
			&cert.AutoRenew,
			&cert.KeyType,
			&expiresAt,
			&issuedAt,
			&certPath,
			&keyPath,
			&errorMessage,
			&renewalAttemptedAt,
			&cert.CreatedAt,
			&cert.UpdatedAt,
		)
		if err != nil {
			return nil, fmt.Errorf("failed to scan certificate: %w", err)
		}

		cert.DNSProviderID = fromNullString(dnsProviderID)
		cert.ExpiresAt = fromNullTime(expiresAt)
		cert.IssuedAt = fromNullTime(issuedAt)
		cert.CertificatePath = fromNullString(certPath)
		cert.PrivateKeyPath = fromNullString(keyPath)
		cert.ErrorMessage = fromNullString(errorMessage)
		cert.RenewalAttemptedAt = fromNullTime(renewalAttemptedAt)

		certs = append(certs, cert)
	}

	return certs, nil
}

// RecoverInterruptedStates resets certificates left in transient states by a
// crash/restart. Issuance/renewal run in goroutines that die with the
// process, so anything still 'pending'/'renewing' at boot is orphaned and —
// because GetExpiringSoon only selects 'issued' — would otherwise silently
// drop out of auto-renewal forever. A 'renewing' cert that has a previous PEM
// is still valid on disk → back to 'issued'; a 'pending' cert (or 'renewing'
// without a PEM) has nothing usable → 'error' so the user can retry.
// Assumes a single API instance (the deployment model): at boot no goroutine
// of this process can be mid-renewal.
func (r *CertificateRepository) RecoverInterruptedStates(ctx context.Context) (recovered int64, failed int64, err error) {
	recovered, err = r.updateAndCount(ctx, `
		UPDATE certificates
		SET status = 'issued',
			error_message = 'renewal interrupted by API restart; will retry on schedule',
			updated_at = NOW()
		WHERE status = 'renewing' AND certificate_pem IS NOT NULL AND certificate_pem != ''
	`)
	if err != nil {
		return 0, 0, fmt.Errorf("failed to recover interrupted renewals: %w", err)
	}

	failed, err = r.updateAndCount(ctx, `
		UPDATE certificates
		SET status = 'error',
			error_message = 'issuance interrupted by API restart; please retry',
			updated_at = NOW()
		WHERE status IN ('pending', 'renewing')
			AND (certificate_pem IS NULL OR certificate_pem = '')
	`)
	if err != nil {
		return recovered, 0, fmt.Errorf("failed to fail interrupted issuances: %w", err)
	}

	return recovered, failed, nil
}

// updateAndCount runs an UPDATE and returns the number of rows changed.
func (r *CertificateRepository) updateAndCount(ctx context.Context, query string) (int64, error) {
	result, err := r.db.ExecContext(ctx, query)
	if err != nil {
		return 0, err
	}
	affected, _ := result.RowsAffected()
	return affected, nil
}

// RecentACMEAccounts returns the ACME accounts certificates were ordered with,
// the latest first.
func (r *CertificateRepository) RecentACMEAccounts(ctx context.Context) ([][]byte, error) {
	rows, err := r.db.QueryContext(ctx, `
		SELECT acme_account FROM certificates
		WHERE provider = 'letsencrypt' AND acme_account ? 'registration'
		ORDER BY updated_at DESC LIMIT 20`)
	if err != nil {
		return nil, fmt.Errorf("failed to list ACME accounts: %w", err)
	}
	defer rows.Close()
	var accounts [][]byte
	for rows.Next() {
		var account []byte
		if err := rows.Scan(&account); err != nil {
			return nil, err
		}
		accounts = append(accounts, account)
	}
	return accounts, rows.Err()
}

// Usable returns the certificates a new host could take, the longest valid
// first, without their keys: issued, and renewed by itself or good for a month.
func (r *CertificateRepository) Usable(ctx context.Context) ([]model.Certificate, error) {
	return r.briefs(ctx, `WHERE COALESCE(certificate_pem, '') <> ''
		AND expires_at > now() + CASE WHEN auto_renew AND provider <> 'custom' THEN interval '1 day' ELSE interval '30 days' END
		ORDER BY expires_at DESC`)
}

// Briefs returns certificates by ID, without their keys.
func (r *CertificateRepository) Briefs(ctx context.Context, ids []string) (map[string]*model.Certificate, error) {
	out := map[string]*model.Certificate{}
	if len(ids) == 0 {
		return out, nil
	}
	certs, err := r.briefs(ctx, `WHERE id = ANY($1::uuid[])`, pq.Array(ids))
	for i := range certs {
		out[certs[i].ID] = &certs[i]
	}
	return out, err
}

func (r *CertificateRepository) briefs(ctx context.Context, where string, args ...any) ([]model.Certificate, error) {
	rows, err := r.db.QueryContext(ctx, `
		SELECT id, domain_names, dns_provider_id, status, provider, expires_at, issued_at,
		       renewal_attempted_at, error_message, created_at, certificate_pem, COALESCE(issuer_certificate_pem, '')
		FROM certificates `+where, args...)
	if err != nil {
		return nil, fmt.Errorf("failed to list certificates: %w", err)
	}
	defer rows.Close()
	var certs []model.Certificate
	for rows.Next() {
		var c model.Certificate
		var provider, message, pem sql.NullString
		var expires, issued, attempted sql.NullTime
		if err := rows.Scan(&c.ID, &c.DomainNames, &provider, &c.Status, &c.Provider, &expires, &issued, &attempted, &message, &c.CreatedAt, &pem, &c.IssuerCertificatePEM); err != nil {
			return nil, err
		}
		c.CertificatePEM, c.Test = pem.String, model.IsTestCertificate(pem.String)
		c.DNSProviderID, c.ErrorMessage = fromNullString(provider), fromNullString(message)
		c.ExpiresAt, c.IssuedAt, c.RenewalAttemptedAt = fromNullTime(expires), fromNullTime(issued), fromNullTime(attempted)
		certs = append(certs, c)
	}
	return certs, rows.Err()
}

// SetDNSProvider changes the DNS provider a certificate is checked with.
func (r *CertificateRepository) SetDNSProvider(ctx context.Context, id, providerID string) error {
	_, err := r.db.ExecContext(ctx, `UPDATE certificates SET dns_provider_id = $2, updated_at = now() WHERE id = $1`, id, providerID)
	return err
}

// FailedInUse returns the Let's Encrypt certificates that were never issued and
// that an enabled host is waiting for.
func (r *CertificateRepository) FailedInUse(ctx context.Context) ([]model.Certificate, error) {
	rows, err := r.db.QueryContext(ctx, `
		SELECT id, domain_names, status, provider, renewal_attempted_at, created_at, dns_provider_id
		FROM certificates c
		WHERE status = 'error' AND provider = 'letsencrypt' AND COALESCE(certificate_pem, '') = ''
		  AND (EXISTS (SELECT 1 FROM proxy_hosts p WHERE p.certificate_id = c.id AND p.enabled AND p.ssl_enabled)
		    OR EXISTS (SELECT 1 FROM redirect_hosts d WHERE d.certificate_id = c.id AND d.enabled AND d.ssl_enabled))
		ORDER BY created_at`)
	if err != nil {
		return nil, fmt.Errorf("failed to list certificates that were never issued: %w", err)
	}
	defer rows.Close()
	var certs []model.Certificate
	for rows.Next() {
		var c model.Certificate
		var attempted sql.NullTime
		var provider sql.NullString
		if err := rows.Scan(&c.ID, &c.DomainNames, &c.Status, &c.Provider, &attempted, &c.CreatedAt, &provider); err != nil {
			return nil, err
		}
		c.RenewalAttemptedAt, c.DNSProviderID = fromNullTime(attempted), fromNullString(provider)
		certs = append(certs, c)
	}
	return certs, rows.Err()
}

// Helper functions
func toNullString(s *string) sql.NullString {
	if s == nil {
		return sql.NullString{}
	}
	return sql.NullString{String: *s, Valid: true}
}

func fromNullString(ns sql.NullString) *string {
	if !ns.Valid {
		return nil
	}
	return &ns.String
}

func fromNullStringValue(ns sql.NullString) string {
	if !ns.Valid {
		return ""
	}
	return ns.String
}

func toNullTime(t *time.Time) sql.NullTime {
	if t == nil {
		return sql.NullTime{}
	}
	return sql.NullTime{Time: *t, Valid: true}
}

func fromNullTime(nt sql.NullTime) *time.Time {
	if !nt.Valid {
		return nil
	}
	return &nt.Time
}

// CreateHistory creates a new certificate history entry
func (r *CertificateRepository) CreateHistory(ctx context.Context, history *model.CertificateHistory) (*model.CertificateHistory, error) {
	query := `
		INSERT INTO certificate_history (certificate_id, action, status, message, domain_names, provider, expires_at, logs)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8)
		RETURNING id, certificate_id, action, status, message, domain_names, provider, expires_at, logs, created_at
	`

	result := &model.CertificateHistory{}
	var expiresAt sql.NullTime
	var message, logs sql.NullString

	err := r.db.QueryRowContext(ctx, query,
		history.CertificateID,
		history.Action,
		history.Status,
		toNullString(persistedErrorPtr(&history.Message)),
		pq.Array(history.DomainNames),
		history.Provider,
		toNullTime(history.ExpiresAt),
		toNullString(&history.Logs),
	).Scan(
		&result.ID,
		&result.CertificateID,
		&result.Action,
		&result.Status,
		&message,
		&result.DomainNames,
		&result.Provider,
		&expiresAt,
		&logs,
		&result.CreatedAt,
	)

	if err != nil {
		return nil, fmt.Errorf("failed to create certificate history: %w", err)
	}

	result.Message = fromNullStringValue(message)
	result.ExpiresAt = fromNullTime(expiresAt)
	result.Logs = fromNullStringValue(logs)

	return result, nil
}

// ListHistory returns paginated certificate history
func (r *CertificateRepository) ListHistory(ctx context.Context, page, perPage int, certificateID string) ([]model.CertificateHistory, int, error) {
	offset := (page - 1) * perPage

	// Count total
	var total int
	countQuery := `SELECT COUNT(*) FROM certificate_history`
	args := []interface{}{}

	if certificateID != "" {
		countQuery += ` WHERE certificate_id = $1`
		args = append(args, certificateID)
	}

	err := r.db.QueryRowContext(ctx, countQuery, args...).Scan(&total)
	if err != nil {
		return nil, 0, fmt.Errorf("failed to count certificate history: %w", err)
	}

	query := `
		SELECT id, certificate_id, action, status, message, domain_names, provider, expires_at, logs, created_at
		FROM certificate_history
	`

	args = []interface{}{}
	argIdx := 1

	if certificateID != "" {
		query += fmt.Sprintf(` WHERE certificate_id = $%d`, argIdx)
		args = append(args, certificateID)
		argIdx++
	}

	query += fmt.Sprintf(` ORDER BY created_at DESC LIMIT $%d OFFSET $%d`, argIdx, argIdx+1)
	args = append(args, perPage, offset)

	rows, err := r.db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, 0, fmt.Errorf("failed to list certificate history: %w", err)
	}
	defer rows.Close()

	var histories []model.CertificateHistory
	for rows.Next() {
		var h model.CertificateHistory
		var expiresAt sql.NullTime
		var message, logs sql.NullString

		err := rows.Scan(
			&h.ID,
			&h.CertificateID,
			&h.Action,
			&h.Status,
			&message,
			&h.DomainNames,
			&h.Provider,
			&expiresAt,
			&logs,
			&h.CreatedAt,
		)
		if err != nil {
			return nil, 0, fmt.Errorf("failed to scan certificate history: %w", err)
		}

		h.Message = fromNullStringValue(message)
		h.ExpiresAt = fromNullTime(expiresAt)
		h.Logs = fromNullStringValue(logs)

		histories = append(histories, h)
	}

	return histories, total, nil
}
