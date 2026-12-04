package repository

import (
	"context"
	"database/sql"
	"log"

	"nginx-proxy-guard/internal/model"
)

// exportMaintenance reads maintenance mode (#419): the hosts that have it set
// and the shared page. The page is never nil, so a backup made with the
// built-in page says so and its restore goes back to it.
func (r *BackupRepository) exportMaintenance(ctx context.Context) ([]model.HostMaintenanceExport, *model.MaintenancePageExport, error) {
	rows, err := r.db.QueryContext(ctx, `SELECT proxy_host_id, enabled, html FROM proxy_host_maintenance ORDER BY proxy_host_id`)
	if err != nil {
		return nil, nil, err
	}
	defer rows.Close()
	var hosts []model.HostMaintenanceExport
	for rows.Next() {
		var e model.HostMaintenanceExport
		if err := rows.Scan(&e.ProxyHostID, &e.Enabled, &e.HTML); err != nil {
			return nil, nil, err
		}
		hosts = append(hosts, e)
	}
	if err := rows.Err(); err != nil {
		return nil, nil, err
	}
	page := &model.MaintenancePageExport{}
	err = r.db.QueryRowContext(ctx, `SELECT html FROM maintenance_page LIMIT 1`).Scan(&page.HTML)
	if err != nil && err != sql.ErrNoRows {
		return nil, nil, err
	}
	return hosts, page, nil
}

// importHostMaintenance restores a host's maintenance mode. A page the API
// would refuse is dropped, so the host shows the shared one.
func (r *BackupRepository) importHostMaintenance(ctx context.Context, tx *sql.Tx, e *model.HostMaintenanceExport) error {
	html := e.HTML
	if err := model.ValidateHostMaintenanceHTML(html); err != nil {
		log.Printf("[Backup] Proxy host %s: dropped its maintenance page: %v", e.ProxyHostID, err)
		html = ""
	}
	_, err := tx.ExecContext(ctx, `
		INSERT INTO proxy_host_maintenance (proxy_host_id, enabled, html)
		VALUES ($1, $2, $3)
		ON CONFLICT (proxy_host_id) DO UPDATE SET enabled = EXCLUDED.enabled, html = EXCLUDED.html, updated_at = NOW()`,
		e.ProxyHostID, e.Enabled, html)
	return err
}

// importMaintenancePage replaces the shared page; html "" means the built-in one.
func (r *BackupRepository) importMaintenancePage(ctx context.Context, tx *sql.Tx, p *model.MaintenancePageExport) error {
	if _, err := tx.ExecContext(ctx, `DELETE FROM maintenance_page`); err != nil {
		return err
	}
	if p.HTML == "" {
		return nil
	}
	if err := model.ValidateCustomErrorPageHTML(p.HTML); err != nil {
		log.Printf("[Backup] Dropped the maintenance page: %v", err)
		return nil
	}
	_, err := tx.ExecContext(ctx, `INSERT INTO maintenance_page (html) VALUES ($1)`, p.HTML)
	return err
}
