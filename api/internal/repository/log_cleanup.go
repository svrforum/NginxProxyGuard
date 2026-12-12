package repository

import (
	"context"
	"database/sql"
	"fmt"
)

// PruneByRetention deletes the logs older than retentionDays. See
// PruneLogsByRetention.
func (r *LogRepository) PruneByRetention(ctx context.Context, retentionDays int) (int64, error) {
	return PruneLogsByRetention(ctx, r.db.DB, retentionDays)
}

// PruneLogsByRetention drops the access, WAF and error logs older than
// retentionDays. The three share one table (logs_partitioned), so they share
// one period: the maintenance access log retention. It is the rule the daily
// retention job applies, and the manual clean-up (POST /logs/cleanup) calls it
// with the same period, so the button removes only what the next scheduled run
// would. A period below one day means keep everything, and nothing is dropped.
//
// Whole partitions and chunks are dropped, never single rows: the legacy
// monthly partitions (logs_pYYYY_MM) by month, and, once logs_partitioned is a
// TimescaleDB hypertable, its chunks by day. The count returned is the number
// of partitions and chunks dropped.
func PruneLogsByRetention(ctx context.Context, db *sql.DB, retentionDays int) (int64, error) {
	if retentionDays < 1 {
		return 0, nil
	}

	retentionMonths := retentionDays / 30
	if retentionMonths < 1 {
		retentionMonths = 1
	}
	var partitions int
	if err := db.QueryRowContext(ctx, `SELECT drop_old_partitions('logs_p', $1)`, retentionMonths).Scan(&partitions); err != nil {
		return 0, fmt.Errorf("failed to drop old log partitions: %w", err)
	}

	// drop_old_partitions() only matches the legacy native partitions. Once
	// logs_partitioned is a hypertable its chunks are _hyper_* tables in
	// _timescaledb_internal, pruned with drop_chunks. Without TimescaleDB the
	// view is missing, and there are no chunks to prune. (#152)
	var isHypertable bool
	if err := db.QueryRowContext(ctx, `
		SELECT EXISTS (
			SELECT 1 FROM timescaledb_information.hypertables
			WHERE hypertable_name = 'logs_partitioned'
		)`).Scan(&isHypertable); err != nil || !isHypertable {
		return int64(partitions), nil
	}

	var chunks int
	if err := db.QueryRowContext(ctx, `
		SELECT count(*)::int FROM drop_chunks('logs_partitioned', older_than => ($1 || ' days')::interval)`,
		retentionDays).Scan(&chunks); err != nil {
		return int64(partitions), fmt.Errorf("failed to drop old log chunks: %w", err)
	}
	return int64(partitions + chunks), nil
}
