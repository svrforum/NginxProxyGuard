package repository

import (
	"context"
	"database/sql"
	"time"

	"nginx-proxy-guard/internal/model"
)

// GlobalWAFRepository manages the singleton global_waf row — the global WAF
// default hosts inherit when waf_use_global=true (#198 slice 6).
type GlobalWAFRepository struct {
	db *sql.DB
}

func NewGlobalWAFRepository(db *sql.DB) *GlobalWAFRepository {
	return &GlobalWAFRepository{db: db}
}

func defaultGlobalWAF() *model.GlobalWAF {
	return &model.GlobalWAF{
		Enabled: false, Mode: "detection", ParanoiaLevel: 1, AnomalyThreshold: 5,
	}
}

// GetGlobal returns the singleton global WAF default, or a zero-value disabled
// default when no row exists.
func (r *GlobalWAFRepository) GetGlobal(ctx context.Context) (*model.GlobalWAF, error) {
	var g model.GlobalWAF
	err := r.db.QueryRowContext(ctx, `
		SELECT id, enabled, mode, paranoia_level, anomaly_threshold, created_at, updated_at
		FROM global_waf LIMIT 1
	`).Scan(&g.ID, &g.Enabled, &g.Mode, &g.ParanoiaLevel, &g.AnomalyThreshold, &g.CreatedAt, &g.UpdatedAt)
	if err == sql.ErrNoRows {
		return defaultGlobalWAF(), nil
	}
	if err != nil {
		return nil, err
	}
	return &g, nil
}

// Upsert applies a partial update to the singleton, creating it if absent.
func (r *GlobalWAFRepository) Upsert(ctx context.Context, req *model.UpdateGlobalWAFRequest) (*model.GlobalWAF, error) {
	cur, err := r.GetGlobal(ctx)
	if err != nil {
		return nil, err
	}
	if req.Enabled != nil {
		cur.Enabled = *req.Enabled
	}
	if req.Mode != "" {
		cur.Mode = req.Mode
	}
	if req.ParanoiaLevel > 0 {
		cur.ParanoiaLevel = req.ParanoiaLevel
	}
	if req.AnomalyThreshold > 0 {
		cur.AnomalyThreshold = req.AnomalyThreshold
	}

	if cur.ID == "" {
		_, err = r.db.ExecContext(ctx, `
			INSERT INTO global_waf (enabled, mode, paranoia_level, anomaly_threshold)
			VALUES ($1, $2, $3, $4)
		`, cur.Enabled, cur.Mode, cur.ParanoiaLevel, cur.AnomalyThreshold)
	} else {
		_, err = r.db.ExecContext(ctx, `
			UPDATE global_waf
			SET enabled=$1, mode=$2, paranoia_level=$3, anomaly_threshold=$4, updated_at=NOW(),
				waf_since = CASE WHEN (enabled, mode, paranoia_level, anomaly_threshold)
					IS DISTINCT FROM ($1::boolean, $2::varchar, $3::integer, $4::integer) THEN now() ELSE waf_since END
			WHERE id=$5
		`, cur.Enabled, cur.Mode, cur.ParanoiaLevel, cur.AnomalyThreshold, cur.ID)
	}
	if err != nil {
		return nil, err
	}
	return r.GetGlobal(ctx)
}

// Snapshot returns a function that puts the default back as it is now: the same
// values, running since the same time, or none.
func (r *GlobalWAFRepository) Snapshot(ctx context.Context) (func(context.Context) error, error) {
	var id, mode string
	var enabled bool
	var level, score int
	var updated, since time.Time
	err := r.db.QueryRowContext(ctx, `
		SELECT id, enabled, mode, paranoia_level, anomaly_threshold, updated_at, waf_since FROM global_waf LIMIT 1`,
	).Scan(&id, &enabled, &mode, &level, &score, &updated, &since)
	if err != nil && err != sql.ErrNoRows {
		return nil, err
	}
	return func(ctx context.Context) error {
		if id == "" {
			_, err := r.db.ExecContext(ctx, `DELETE FROM global_waf`)
			return err
		}
		_, err := r.db.ExecContext(ctx, `
			UPDATE global_waf SET enabled = $2, mode = $3, paranoia_level = $4, anomaly_threshold = $5, updated_at = $6, waf_since = $7 WHERE id = $1`,
			id, enabled, mode, level, score, updated, since)
		return err
	}, nil
}
