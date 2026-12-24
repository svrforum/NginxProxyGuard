package repository

import (
	"context"
	"fmt"

	"github.com/lib/pq"

	"nginx-proxy-guard/internal/model"
)

// The redirect from HTTP to HTTPS of a host NPG got its HTTPS for is decided
// when the first certificate arrives (service.AutoHTTPS). Until then the host
// carries ssl_force_https_pending, which only these statements and the end of an
// update (an operator who switches the redirect on has decided) touch.

// SetRedirectPending leaves the decision about a host's redirect open.
func (r *ProxyHostRepository) SetRedirectPending(ctx context.Context, id string) error {
	_, err := r.db.ExecContext(ctx, `UPDATE proxy_hosts SET ssl_force_https_pending = true WHERE id = $1`, id)
	return err
}

// SettleRedirect ends it. on switches the redirect on; false leaves it as it is.
func (r *ProxyHostRepository) SettleRedirect(ctx context.Context, id string, on bool) error {
	_, err := r.db.ExecContext(ctx, `
		UPDATE proxy_hosts SET ssl_force_https = ssl_force_https OR ($2 AND ssl_enabled), ssl_force_https_pending = false
		WHERE id = $1`, id, on)
	r.invalidateHostCache(ctx, id)
	return err
}

// RedirectPendingFor returns the hosts of a certificate whose redirect is open,
// with their names and DDNS settings only. A host whose HTTPS was switched off in
// the meantime is left alone.
func (r *ProxyHostRepository) RedirectPendingFor(ctx context.Context, certificateID string) ([]model.ProxyHost, error) {
	return r.redirectPending(ctx, `p.certificate_id = $1`, certificateID)
}

// RedirectOpen returns the hosts that are served over HTTPS and whose redirect
// is still open.
func (r *ProxyHostRepository) RedirectOpen(ctx context.Context) ([]model.ProxyHost, error) {
	return r.redirectPending(ctx, `p.enabled AND EXISTS (SELECT 1 FROM certificates c WHERE c.id = p.certificate_id AND COALESCE(c.certificate_pem, '') <> '')`)
}

func (r *ProxyHostRepository) redirectPending(ctx context.Context, which string, args ...any) ([]model.ProxyHost, error) {
	rows, err := r.db.QueryContext(ctx, `
		SELECT p.id, p.domain_names, p.ddns_enabled, p.ddns_proxied, p.certificate_id, p.updated_at FROM proxy_hosts p
		WHERE p.ssl_force_https_pending AND p.ssl_enabled AND `+which, args...)
	if err != nil {
		return nil, fmt.Errorf("failed to list hosts without a decided redirect: %w", err)
	}
	defer rows.Close()
	var hosts []model.ProxyHost
	for rows.Next() {
		var h model.ProxyHost
		if err := rows.Scan(&h.ID, &h.DomainNames, &h.DDNSEnabled, &h.DDNSProxied, &h.CertificateID, &h.UpdatedAt); err != nil {
			return nil, err
		}
		hosts = append(hosts, h)
	}
	return hosts, rows.Err()
}

// RedirectPending returns which of these hosts have their redirect open.
func (r *ProxyHostRepository) RedirectPending(ctx context.Context, ids []string) (map[string]bool, error) {
	open := map[string]bool{}
	if len(ids) == 0 {
		return open, nil
	}
	rows, err := r.db.QueryContext(ctx, `SELECT id FROM proxy_hosts WHERE id = ANY($1::uuid[]) AND ssl_force_https_pending`, pq.Array(ids))
	if err != nil {
		return nil, fmt.Errorf("failed to list hosts without a decided redirect: %w", err)
	}
	defer rows.Close()
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		open[id] = true
	}
	return open, rows.Err()
}
