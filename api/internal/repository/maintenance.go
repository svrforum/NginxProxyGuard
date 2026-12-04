package repository

import (
	"context"
	"database/sql"
	"errors"
	"time"

	"nginx-proxy-guard/internal/model"
)

// MaintenanceRepository stores maintenance mode (#419): each host's switch and
// own page, and the page shared by the hosts without one.
type MaintenanceRepository struct {
	db *sql.DB
}

func NewMaintenanceRepository(db *sql.DB) *MaintenanceRepository {
	return &MaintenanceRepository{db: db}
}

// GetHost returns a host's maintenance mode; a host never set is off.
func (r *MaintenanceRepository) GetHost(ctx context.Context, proxyHostID string) (*model.HostMaintenance, error) {
	m := &model.HostMaintenance{ProxyHostID: proxyHostID}
	var updatedAt time.Time
	err := r.db.QueryRowContext(ctx,
		`SELECT enabled, html, updated_at FROM proxy_host_maintenance WHERE proxy_host_id = $1`, proxyHostID,
	).Scan(&m.Enabled, &m.HTML, &updatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return m, nil
	}
	if err != nil {
		return nil, err
	}
	m.UpdatedAt = &updatedAt
	return m, nil
}

// SetHost applies a partial update; an absent field keeps the stored value.
func (r *MaintenanceRepository) SetHost(ctx context.Context, proxyHostID string, req *model.UpdateHostMaintenanceRequest) (*model.HostMaintenance, error) {
	m := &model.HostMaintenance{ProxyHostID: proxyHostID}
	var updatedAt time.Time
	err := r.db.QueryRowContext(ctx, `
		INSERT INTO proxy_host_maintenance (proxy_host_id, enabled, html, updated_at)
		VALUES ($1, COALESCE($2::boolean, FALSE), COALESCE($3::text, ''), NOW())
		ON CONFLICT (proxy_host_id) DO UPDATE SET
			enabled = COALESCE($2::boolean, proxy_host_maintenance.enabled),
			html = COALESCE($3::text, proxy_host_maintenance.html),
			updated_at = NOW()
		RETURNING enabled, html, updated_at`,
		proxyHostID, req.Enabled, req.HTML,
	).Scan(&m.Enabled, &m.HTML, &updatedAt)
	if err != nil {
		return nil, err
	}
	m.UpdatedAt = &updatedAt
	return m, nil
}

// EnabledHostIDs returns the hosts in maintenance, for the host list.
func (r *MaintenanceRepository) EnabledHostIDs(ctx context.Context) (map[string]bool, error) {
	rows, err := r.db.QueryContext(ctx, `SELECT proxy_host_id FROM proxy_host_maintenance WHERE enabled`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	ids := map[string]bool{}
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		ids[id] = true
	}
	return ids, rows.Err()
}

// HostPages returns the hosts' own pages, by host ID, for the files on disk.
func (r *MaintenanceRepository) HostPages(ctx context.Context) (map[string]string, error) {
	rows, err := r.db.QueryContext(ctx, `SELECT proxy_host_id, html FROM proxy_host_maintenance WHERE html <> ''`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	pages := map[string]string{}
	for rows.Next() {
		var id, html string
		if err := rows.Scan(&id, &html); err != nil {
			return nil, err
		}
		pages[id] = html
	}
	return pages, rows.Err()
}

// GetPage returns the shared page, or nil when the operator has not set one.
func (r *MaintenanceRepository) GetPage(ctx context.Context) (*model.MaintenancePage, error) {
	var p model.MaintenancePage
	err := r.db.QueryRowContext(ctx, `SELECT html, updated_at FROM maintenance_page LIMIT 1`).Scan(&p.HTML, &p.UpdatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &p, nil
}

// SetPage replaces the shared page.
func (r *MaintenanceRepository) SetPage(ctx context.Context, html string) (*model.MaintenancePage, error) {
	tx, err := r.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer func() { _ = tx.Rollback() }()
	if _, err := tx.ExecContext(ctx, `DELETE FROM maintenance_page`); err != nil {
		return nil, err
	}
	var p model.MaintenancePage
	if err := tx.QueryRowContext(ctx,
		`INSERT INTO maintenance_page (html) VALUES ($1) RETURNING html, updated_at`, html,
	).Scan(&p.HTML, &p.UpdatedAt); err != nil {
		return nil, err
	}
	if err := tx.Commit(); err != nil {
		return nil, err
	}
	return &p, nil
}

// DeletePage removes the shared page; hosts go back to the built-in one.
func (r *MaintenanceRepository) DeletePage(ctx context.Context) error {
	_, err := r.db.ExecContext(ctx, `DELETE FROM maintenance_page`)
	return err
}
