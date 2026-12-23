package repository

import (
	"context"
	"database/sql"
	"fmt"
	"log"
	"math"
	"strings"
	"time"

	"github.com/lib/pq"

	"nginx-proxy-guard/internal/model"
	"nginx-proxy-guard/pkg/cache"
)

// FilterSubscriptionRepository handles filter subscription database operations
type FilterSubscriptionRepository struct {
	db    *sql.DB
	cache *cache.RedisClient
}

// NewFilterSubscriptionRepository creates a new filter subscription repository
func NewFilterSubscriptionRepository(db *sql.DB) *FilterSubscriptionRepository {
	return &FilterSubscriptionRepository{db: db}
}

// SetCache wires Valkey caching for hot lookups during nginx config generation.
// During SyncAllConfigs every host calls GetAllEnabledEntriesByType for both
// "ip" and "cidr" — caching collapses those N round-trips into one.
func (r *FilterSubscriptionRepository) SetCache(c *cache.RedisClient) {
	r.cache = c
}

// filterEntriesTTL bounds staleness of the per-type cached entry list.
// Filter subscription refreshes are scheduled on a separate cadence; the TTL
// only needs to keep one SyncAllConfigs cycle hot.
const filterEntriesTTL = 60 * time.Second

func (r *FilterSubscriptionRepository) entriesCacheKey(filterType string) string {
	return "filter_sub:entries:" + filterType
}

// invalidateEntriesCache drops cached IP/CIDR lists so the next reader rebuilds
// from the authoritative DB rows. A silent failure here would let SyncAllConfigs
// keep using stale subscription data for up to filterEntriesTTL — log so an
// operator can correlate "duplicate IP in geo block" reports with cache hiccups.
func (r *FilterSubscriptionRepository) invalidateEntriesCache(ctx context.Context) {
	if r.cache == nil {
		return
	}
	for _, t := range [...]string{"ip", "cidr", "user_agent"} {
		if err := r.cache.Delete(ctx, r.entriesCacheKey(t)); err != nil {
			log.Printf("[Cache] filter_sub invalidate failed for %s: %v", t, err)
		}
	}
}

// List returns a paginated list of filter subscriptions
func (r *FilterSubscriptionRepository) List(ctx context.Context, page, perPage int) (*model.FilterSubscriptionListResponse, error) {
	var total int
	err := r.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM filter_subscriptions`).Scan(&total)
	if err != nil {
		return nil, fmt.Errorf("failed to count filter subscriptions: %w", err)
	}

	totalPages := int(math.Ceil(float64(total) / float64(perPage)))
	offset := (page - 1) * perPage

	query := `
		SELECT id, name, COALESCE(description, '') as description, url, format, type,
		       enabled, refresh_type, refresh_value,
		       last_fetched_at, last_success_at, last_error,
		       entry_count, source_entry_count, COALESCE(exclude_private_ips, false) as exclude_private_ips,
		       created_at, updated_at
		FROM filter_subscriptions
		ORDER BY created_at DESC
		LIMIT $1 OFFSET $2`

	rows, err := r.db.QueryContext(ctx, query, perPage, offset)
	if err != nil {
		return nil, fmt.Errorf("failed to list filter subscriptions: %w", err)
	}
	defer rows.Close()

	subs := []model.FilterSubscription{}
	for rows.Next() {
		var sub model.FilterSubscription
		if err := rows.Scan(
			&sub.ID, &sub.Name, &sub.Description, &sub.URL, &sub.Format, &sub.Type,
			&sub.Enabled, &sub.RefreshType, &sub.RefreshValue,
			&sub.LastFetchedAt, &sub.LastSuccessAt, &sub.LastError,
			&sub.EntryCount, &sub.SourceEntryCount, &sub.ExcludePrivateIPs, &sub.CreatedAt, &sub.UpdatedAt,
		); err != nil {
			return nil, fmt.Errorf("failed to scan filter subscription: %w", err)
		}
		subs = append(subs, sub)
	}

	return &model.FilterSubscriptionListResponse{
		Data:       subs,
		Total:      total,
		Page:       page,
		PerPage:    perPage,
		TotalPages: totalPages,
	}, rows.Err()
}

// GetByID returns a single filter subscription by ID
func (r *FilterSubscriptionRepository) GetByID(ctx context.Context, id string) (*model.FilterSubscription, error) {
	query := `
		SELECT id, name, COALESCE(description, '') as description, url, format, type,
		       enabled, refresh_type, refresh_value,
		       last_fetched_at, last_success_at, last_error,
		       entry_count, source_entry_count, COALESCE(exclude_private_ips, false) as exclude_private_ips,
		       created_at, updated_at
		FROM filter_subscriptions
		WHERE id = $1`

	var sub model.FilterSubscription
	err := r.db.QueryRowContext(ctx, query, id).Scan(
		&sub.ID, &sub.Name, &sub.Description, &sub.URL, &sub.Format, &sub.Type,
		&sub.Enabled, &sub.RefreshType, &sub.RefreshValue,
		&sub.LastFetchedAt, &sub.LastSuccessAt, &sub.LastError,
		&sub.EntryCount, &sub.SourceEntryCount, &sub.ExcludePrivateIPs, &sub.CreatedAt, &sub.UpdatedAt,
	)
	if err == sql.ErrNoRows {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("failed to get filter subscription: %w", err)
	}
	return &sub, nil
}

// GetByURL returns a filter subscription by URL, or nil if not found
func (r *FilterSubscriptionRepository) GetByURL(ctx context.Context, url string) (*model.FilterSubscription, error) {
	query := `
		SELECT id, name, COALESCE(description, '') as description, url, format, type,
		       enabled, refresh_type, refresh_value,
		       last_fetched_at, last_success_at, last_error,
		       entry_count, source_entry_count, COALESCE(exclude_private_ips, false) as exclude_private_ips,
		       created_at, updated_at
		FROM filter_subscriptions
		WHERE url = $1`

	var sub model.FilterSubscription
	err := r.db.QueryRowContext(ctx, query, url).Scan(
		&sub.ID, &sub.Name, &sub.Description, &sub.URL, &sub.Format, &sub.Type,
		&sub.Enabled, &sub.RefreshType, &sub.RefreshValue,
		&sub.LastFetchedAt, &sub.LastSuccessAt, &sub.LastError,
		&sub.EntryCount, &sub.SourceEntryCount, &sub.ExcludePrivateIPs, &sub.CreatedAt, &sub.UpdatedAt,
	)
	if err == sql.ErrNoRows {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("failed to get filter subscription by URL: %w", err)
	}
	return &sub, nil
}

// Create creates a new filter subscription
func (r *FilterSubscriptionRepository) Create(ctx context.Context, sub *model.FilterSubscription) (*model.FilterSubscription, error) {
	query := `
		INSERT INTO filter_subscriptions (name, description, url, format, type, enabled, refresh_type, refresh_value, entry_count, exclude_private_ips, source_entry_count)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11)
		RETURNING id, created_at, updated_at`

	err := r.db.QueryRowContext(ctx, query,
		sub.Name, sub.Description, sub.URL, sub.Format, sub.Type,
		sub.Enabled, sub.RefreshType, sub.RefreshValue, sub.EntryCount, sub.ExcludePrivateIPs,
		sub.SourceEntryCount,
	).Scan(&sub.ID, &sub.CreatedAt, &sub.UpdatedAt)
	if err != nil {
		return nil, fmt.Errorf("failed to create filter subscription: %w", err)
	}
	r.invalidateEntriesCache(ctx)
	return sub, nil
}

// Update updates a filter subscription with dynamic fields
func (r *FilterSubscriptionRepository) Update(ctx context.Context, id string, req *model.UpdateFilterSubscriptionRequest) (*model.FilterSubscription, error) {
	setClauses := []string{"updated_at = CURRENT_TIMESTAMP"}
	args := []interface{}{}
	argIndex := 1

	if req.Name != nil {
		setClauses = append(setClauses, fmt.Sprintf("name = $%d", argIndex))
		args = append(args, *req.Name)
		argIndex++
	}
	if req.Enabled != nil {
		setClauses = append(setClauses, fmt.Sprintf("enabled = $%d", argIndex))
		args = append(args, *req.Enabled)
		argIndex++
	}
	if req.RefreshType != nil {
		setClauses = append(setClauses, fmt.Sprintf("refresh_type = $%d", argIndex))
		args = append(args, *req.RefreshType)
		argIndex++
	}
	if req.RefreshValue != nil {
		setClauses = append(setClauses, fmt.Sprintf("refresh_value = $%d", argIndex))
		args = append(args, *req.RefreshValue)
		argIndex++
	}
	if req.ExcludePrivateIPs != nil {
		setClauses = append(setClauses, fmt.Sprintf("exclude_private_ips = $%d", argIndex))
		args = append(args, *req.ExcludePrivateIPs)
		argIndex++
	}

	if len(args) == 0 {
		return r.GetByID(ctx, id)
	}

	args = append(args, id)
	query := fmt.Sprintf(`
		UPDATE filter_subscriptions
		SET %s
		WHERE id = $%d
		RETURNING id, name, COALESCE(description, '') as description, url, format, type,
		          enabled, refresh_type, refresh_value,
		          last_fetched_at, last_success_at, last_error,
		          entry_count, source_entry_count, COALESCE(exclude_private_ips, false) as exclude_private_ips,
		          created_at, updated_at`,
		joinStrings(setClauses, ", "), argIndex)

	var sub model.FilterSubscription
	err := r.db.QueryRowContext(ctx, query, args...).Scan(
		&sub.ID, &sub.Name, &sub.Description, &sub.URL, &sub.Format, &sub.Type,
		&sub.Enabled, &sub.RefreshType, &sub.RefreshValue,
		&sub.LastFetchedAt, &sub.LastSuccessAt, &sub.LastError,
		&sub.EntryCount, &sub.SourceEntryCount, &sub.ExcludePrivateIPs, &sub.CreatedAt, &sub.UpdatedAt,
	)
	if err != nil {
		return nil, fmt.Errorf("failed to update filter subscription: %w", err)
	}
	r.invalidateEntriesCache(ctx)
	return &sub, nil
}

// Delete deletes a filter subscription (CASCADE handles entries/exclusions)
func (r *FilterSubscriptionRepository) Delete(ctx context.Context, id string) error {
	result, err := r.db.ExecContext(ctx, `DELETE FROM filter_subscriptions WHERE id = $1`, id)
	if err != nil {
		return fmt.Errorf("failed to delete filter subscription: %w", err)
	}
	rows, _ := result.RowsAffected()
	if rows == 0 {
		return fmt.Errorf("filter subscription not found")
	}
	r.invalidateEntriesCache(ctx)
	return nil
}

// UpdateFetchStatus updates the fetch status of a subscription. On success it
// records entryCount, the entries kept, and listedCount, what the list itself
// had (more when an entry limit left the rest out).
func (r *FilterSubscriptionRepository) UpdateFetchStatus(ctx context.Context, id string, success bool, entryCount, listedCount int, lastError string) error {
	var query string
	if success {
		query = `
			UPDATE filter_subscriptions
			SET last_fetched_at = CURRENT_TIMESTAMP,
			    last_success_at = CURRENT_TIMESTAMP,
			    last_error = NULL,
			    entry_count = $2,
			    source_entry_count = $3,
			    updated_at = CURRENT_TIMESTAMP
			WHERE id = $1`
		_, err := r.db.ExecContext(ctx, query, id, entryCount, listedCount)
		return err
	}

	query = `
		UPDATE filter_subscriptions
		SET last_fetched_at = CURRENT_TIMESTAMP,
		    last_error = $2,
		    updated_at = CURRENT_TIMESTAMP
		WHERE id = $1`
	_, err := r.db.ExecContext(ctx, query, id, lastError)
	return err
}

// ReplaceEntries replaces all entries for a subscription in a transaction
func (r *FilterSubscriptionRepository) ReplaceEntries(ctx context.Context, subscriptionID string, entries []model.FilterSubscriptionEntry) error {
	tx, err := r.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("failed to begin transaction: %w", err)
	}
	defer tx.Rollback()

	// Delete old entries
	_, err = tx.ExecContext(ctx, `DELETE FROM filter_subscription_entries WHERE subscription_id = $1`, subscriptionID)
	if err != nil {
		return fmt.Errorf("failed to delete old entries: %w", err)
	}

	// Insert new entries in batches of 500
	const batchSize = 500
	for i := 0; i < len(entries); i += batchSize {
		end := i + batchSize
		if end > len(entries) {
			end = len(entries)
		}
		batch := entries[i:end]

		valueStrings := make([]string, 0, len(batch))
		valueArgs := make([]interface{}, 0, len(batch)*3)
		for j, entry := range batch {
			base := j*3 + 1
			valueStrings = append(valueStrings, fmt.Sprintf("($%d, $%d, $%d)", base, base+1, base+2))
			valueArgs = append(valueArgs, subscriptionID, entry.Value, entry.Reason)
		}

		query := fmt.Sprintf(
			`INSERT INTO filter_subscription_entries (subscription_id, value, reason) VALUES %s ON CONFLICT (subscription_id, value) DO NOTHING`,
			joinStrings(valueStrings, ", "),
		)
		if _, err = tx.ExecContext(ctx, query, valueArgs...); err != nil {
			return fmt.Errorf("failed to insert entries batch: %w", err)
		}
	}

	if err := tx.Commit(); err != nil {
		return err
	}
	r.invalidateEntriesCache(ctx)
	return nil
}

// GetEntries returns all entries for a subscription
func (r *FilterSubscriptionRepository) GetEntries(ctx context.Context, subscriptionID string) ([]model.FilterSubscriptionEntry, error) {
	query := `
		SELECT id, subscription_id, value, COALESCE(reason, '') as reason, created_at
		FROM filter_subscription_entries
		WHERE subscription_id = $1
		ORDER BY created_at`

	rows, err := r.db.QueryContext(ctx, query, subscriptionID)
	if err != nil {
		return nil, fmt.Errorf("failed to get entries: %w", err)
	}
	defer rows.Close()

	entries := []model.FilterSubscriptionEntry{}
	for rows.Next() {
		var e model.FilterSubscriptionEntry
		if err := rows.Scan(&e.ID, &e.SubscriptionID, &e.Value, &e.Reason, &e.CreatedAt); err != nil {
			return nil, fmt.Errorf("failed to scan entry: %w", err)
		}
		entries = append(entries, e)
	}
	return entries, rows.Err()
}

// GetTotalEntryCount returns the total count of all filter subscription entries
func (r *FilterSubscriptionRepository) GetTotalEntryCount(ctx context.Context) (int, error) {
	var count int
	err := r.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM filter_subscription_entries`).Scan(&count)
	return count, err
}

// GetEntriesWithout returns the values of the given type from the enabled
// subscriptions other than the excluded ones, without the entries the operator
// took out.
func (r *FilterSubscriptionRepository) GetEntriesWithout(ctx context.Context, excluded []string, filterType string) ([]string, error) {
	query := `
		SELECT DISTINCT e.value
		FROM filter_subscription_entries e
		INNER JOIN filter_subscriptions s ON e.subscription_id = s.id
		LEFT JOIN filter_subscription_entry_exclusions ex
			ON e.subscription_id = ex.subscription_id AND e.value = ex.value
		WHERE s.enabled = true
		  AND s.type = $1
		  AND s.id <> ALL($2::uuid[])
		  AND ex.id IS NULL
		ORDER BY e.value`

	rows, err := r.db.QueryContext(ctx, query, filterType, pq.Array(excluded))
	if err != nil {
		return nil, fmt.Errorf("failed to get entries without excluded subscriptions: %w", err)
	}
	defer rows.Close()

	values := []string{}
	for rows.Next() {
		var v string
		if err := rows.Scan(&v); err != nil {
			return nil, fmt.Errorf("failed to scan entry: %w", err)
		}
		values = append(values, v)
	}
	return values, rows.Err()
}

// ListExclusions returns all host exclusions for a subscription
func (r *FilterSubscriptionRepository) ListExclusions(ctx context.Context, subscriptionID string) ([]model.FilterSubscriptionHostExclusion, error) {
	query := `
		SELECT id, subscription_id, proxy_host_id, created_at
		FROM filter_subscription_host_exclusions
		WHERE subscription_id = $1
		ORDER BY created_at DESC`

	rows, err := r.db.QueryContext(ctx, query, subscriptionID)
	if err != nil {
		return nil, fmt.Errorf("failed to list exclusions: %w", err)
	}
	defer rows.Close()

	exclusions := []model.FilterSubscriptionHostExclusion{}
	for rows.Next() {
		var e model.FilterSubscriptionHostExclusion
		if err := rows.Scan(&e.ID, &e.SubscriptionID, &e.ProxyHostID, &e.CreatedAt); err != nil {
			return nil, fmt.Errorf("failed to scan exclusion: %w", err)
		}
		exclusions = append(exclusions, e)
	}
	return exclusions, rows.Err()
}

// AddExclusion adds a host exclusion for a subscription
func (r *FilterSubscriptionRepository) AddExclusion(ctx context.Context, subscriptionID, hostID string) error {
	_, err := r.db.ExecContext(ctx,
		`INSERT INTO filter_subscription_host_exclusions (subscription_id, proxy_host_id) VALUES ($1, $2) ON CONFLICT DO NOTHING`,
		subscriptionID, hostID,
	)
	if err != nil {
		return fmt.Errorf("failed to add exclusion: %w", err)
	}
	return nil
}

// RemoveExclusion removes a host exclusion for a subscription
func (r *FilterSubscriptionRepository) RemoveExclusion(ctx context.Context, subscriptionID, hostID string) error {
	_, err := r.db.ExecContext(ctx,
		`DELETE FROM filter_subscription_host_exclusions WHERE subscription_id = $1 AND proxy_host_id = $2`,
		subscriptionID, hostID,
	)
	if err != nil {
		return fmt.Errorf("failed to remove exclusion: %w", err)
	}
	return nil
}

// GetEnabledSubscriptions returns all enabled subscriptions
func (r *FilterSubscriptionRepository) GetEnabledSubscriptions(ctx context.Context) ([]model.FilterSubscription, error) {
	query := `
		SELECT id, name, COALESCE(description, '') as description, url, format, type,
		       enabled, refresh_type, refresh_value,
		       last_fetched_at, last_success_at, last_error,
		       entry_count, source_entry_count, COALESCE(exclude_private_ips, false) as exclude_private_ips,
		       created_at, updated_at
		FROM filter_subscriptions
		WHERE enabled = true
		ORDER BY created_at`

	rows, err := r.db.QueryContext(ctx, query)
	if err != nil {
		return nil, fmt.Errorf("failed to get enabled subscriptions: %w", err)
	}
	defer rows.Close()

	subs := []model.FilterSubscription{}
	for rows.Next() {
		var sub model.FilterSubscription
		if err := rows.Scan(
			&sub.ID, &sub.Name, &sub.Description, &sub.URL, &sub.Format, &sub.Type,
			&sub.Enabled, &sub.RefreshType, &sub.RefreshValue,
			&sub.LastFetchedAt, &sub.LastSuccessAt, &sub.LastError,
			&sub.EntryCount, &sub.SourceEntryCount, &sub.ExcludePrivateIPs, &sub.CreatedAt, &sub.UpdatedAt,
		); err != nil {
			return nil, fmt.Errorf("failed to scan filter subscription: %w", err)
		}
		subs = append(subs, sub)
	}
	return subs, rows.Err()
}

// GetSubscribedURLs returns a map of all subscription URLs for catalog display
func (r *FilterSubscriptionRepository) GetSubscribedURLs(ctx context.Context) (map[string]bool, error) {
	query := `SELECT url FROM filter_subscriptions`
	rows, err := r.db.QueryContext(ctx, query)
	if err != nil {
		return nil, fmt.Errorf("failed to get subscribed URLs: %w", err)
	}
	defer rows.Close()

	urls := make(map[string]bool)
	for rows.Next() {
		var url string
		if err := rows.Scan(&url); err != nil {
			return nil, fmt.Errorf("failed to scan URL: %w", err)
		}
		urls[url] = true
	}
	return urls, rows.Err()
}

// GetAllEnabledEntriesByType returns all entries from enabled subscriptions of the given type.
// This is used for generating shared filter subscription config files and for
// deduplicating manual banned IPs against subscription IPs during per-host
// config generation. Results are cached so SyncAllConfigs (which calls this
// once per host) collapses to a single DB round-trip per type.
func (r *FilterSubscriptionRepository) GetAllEnabledEntriesByType(ctx context.Context, filterType string) ([]string, error) {
	key := r.entriesCacheKey(filterType)
	if r.cache != nil {
		var cached []string
		if err := r.cache.Get(ctx, key, &cached); err == nil {
			return cached, nil
		}
	}

	query := `
		SELECT DISTINCT e.value
		FROM filter_subscription_entries e
		INNER JOIN filter_subscriptions s ON e.subscription_id = s.id
		LEFT JOIN filter_subscription_entry_exclusions ex
			ON e.subscription_id = ex.subscription_id AND e.value = ex.value
		WHERE s.enabled = true AND s.type = $1
		  AND ex.id IS NULL
		ORDER BY e.value`

	rows, err := r.db.QueryContext(ctx, query, filterType)
	if err != nil {
		return nil, fmt.Errorf("failed to get all enabled entries by type: %w", err)
	}
	defer rows.Close()

	values := make([]string, 0, 256)
	for rows.Next() {
		var v string
		if err := rows.Scan(&v); err != nil {
			return nil, fmt.Errorf("failed to scan entry value: %w", err)
		}
		values = append(values, v)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}

	if r.cache != nil {
		if err := r.cache.Set(ctx, key, values, filterEntriesTTL); err != nil {
			log.Printf("[Cache] Failed to cache filter sub entries (%s): %v", filterType, err)
		}
	}
	return values, nil
}

// ExcludedSubscriptionIDs returns the enabled subscriptions that exclude a host, in a fixed order.
func (r *FilterSubscriptionRepository) ExcludedSubscriptionIDs(ctx context.Context, hostID string) ([]string, error) {
	var ids pq.StringArray
	err := r.db.QueryRowContext(ctx,
		`SELECT COALESCE(array_agg(s.id::text ORDER BY s.id), '{}')
		 FROM filter_subscription_host_exclusions x
		 JOIN filter_subscriptions s ON s.id = x.subscription_id
		 WHERE x.proxy_host_id = $1 AND s.enabled = true`,
		hostID,
	).Scan(&ids)
	return ids, err
}

// ListExclusionSets returns the distinct sets of enabled subscriptions that
// hosts are excluded from, each in the order ExcludedSubscriptionIDs uses.
func (r *FilterSubscriptionRepository) ListExclusionSets(ctx context.Context) ([][]string, error) {
	rows, err := r.db.QueryContext(ctx,
		`SELECT DISTINCT array_agg(s.id::text ORDER BY s.id)
		 FROM filter_subscription_host_exclusions x
		 JOIN filter_subscriptions s ON s.id = x.subscription_id
		 WHERE s.enabled = true
		 GROUP BY x.proxy_host_id`)
	if err != nil {
		return nil, fmt.Errorf("failed to list exclusion sets: %w", err)
	}
	defer rows.Close()

	sets := [][]string{}
	for rows.Next() {
		var ids pq.StringArray
		if err := rows.Scan(&ids); err != nil {
			return nil, fmt.Errorf("failed to scan exclusion set: %w", err)
		}
		sets = append(sets, ids)
	}
	return sets, rows.Err()
}

// CountEnabledSubscriptions returns the count of enabled subscriptions
func (r *FilterSubscriptionRepository) CountEnabledSubscriptions(ctx context.Context) (int, error) {
	var count int
	err := r.db.QueryRowContext(ctx,
		`SELECT COUNT(*) FROM filter_subscriptions WHERE enabled = true`,
	).Scan(&count)
	return count, err
}

// ListEntryExclusions returns all entry exclusions for a subscription
func (r *FilterSubscriptionRepository) ListEntryExclusions(ctx context.Context, subscriptionID string) ([]model.FilterSubscriptionEntryExclusion, error) {
	query := `
		SELECT id, subscription_id, value, created_at
		FROM filter_subscription_entry_exclusions
		WHERE subscription_id = $1
		ORDER BY created_at DESC`

	rows, err := r.db.QueryContext(ctx, query, subscriptionID)
	if err != nil {
		return nil, fmt.Errorf("failed to list entry exclusions: %w", err)
	}
	defer rows.Close()

	exclusions := []model.FilterSubscriptionEntryExclusion{}
	for rows.Next() {
		var e model.FilterSubscriptionEntryExclusion
		if err := rows.Scan(&e.ID, &e.SubscriptionID, &e.Value, &e.CreatedAt); err != nil {
			return nil, fmt.Errorf("failed to scan entry exclusion: %w", err)
		}
		exclusions = append(exclusions, e)
	}
	return exclusions, rows.Err()
}

// AddEntryExclusion adds an entry exclusion for a subscription
func (r *FilterSubscriptionRepository) AddEntryExclusion(ctx context.Context, subscriptionID, value string) error {
	_, err := r.db.ExecContext(ctx,
		`INSERT INTO filter_subscription_entry_exclusions (subscription_id, value) VALUES ($1, $2) ON CONFLICT DO NOTHING`,
		subscriptionID, value,
	)
	if err != nil {
		return fmt.Errorf("failed to add entry exclusion: %w", err)
	}
	r.invalidateEntriesCache(ctx)
	return nil
}

// RemoveEntryExclusion removes an entry exclusion for a subscription
func (r *FilterSubscriptionRepository) RemoveEntryExclusion(ctx context.Context, subscriptionID, value string) error {
	_, err := r.db.ExecContext(ctx,
		`DELETE FROM filter_subscription_entry_exclusions WHERE subscription_id = $1 AND value = $2`,
		subscriptionID, value,
	)
	if err != nil {
		return fmt.Errorf("failed to remove entry exclusion: %w", err)
	}
	r.invalidateEntriesCache(ctx)
	return nil
}

// HasExcludePrivateIPsEnabled returns true if any enabled subscription has exclude_private_ips=true
func (r *FilterSubscriptionRepository) HasExcludePrivateIPsEnabled(ctx context.Context) (bool, error) {
	var exists bool
	err := r.db.QueryRowContext(ctx,
		`SELECT EXISTS(SELECT 1 FROM filter_subscriptions WHERE enabled = true AND exclude_private_ips = true)`,
	).Scan(&exists)
	return exists, err
}

// FilterMatch names one subscription that contains a value, and the entry that
// matched it.
type FilterMatch struct {
	SubscriptionID   string `json:"subscription_id"`
	SubscriptionName string `json:"subscription_name"`
	Type             string `json:"type"`
	MatchedValue     string `json:"matched_value"`
	Enabled          bool   `json:"enabled"`
	Reason           string `json:"reason,omitempty"`
}

// MatchIP answers "which subscription blocked this address".
//
// It runs at read time rather than tagging the request, because nginx resolves
// every subscribed range through one shared radix tree and has no idea which
// list a hit came from. Doing it here costs nothing per request, works on logs
// that were already written, and is the exact lookup an operator would
// otherwise do by removing subscriptions one at a time (#230).
//
// Disabled subscriptions are included on purpose: an operator debugging a block
// wants to see that a list would have matched even if it is not the one that
// did, and the caller can tell them apart by Enabled.
func (r *FilterSubscriptionRepository) MatchIP(ctx context.Context, ip string) ([]FilterMatch, error) {
	rows, err := r.db.QueryContext(ctx, `
		SELECT s.id, s.name, s.type, e.value, s.enabled, COALESCE(e.reason, '')
		FROM filter_subscription_entries e
		JOIN filter_subscriptions s ON s.id = e.subscription_id
		WHERE s.type IN ('ip', 'cidr')
		  AND (
		    (position('/' in e.value) = 0 AND e.value = $1)
		    OR (position('/' in e.value) > 0 AND $1::inet <<= e.value::inet)
		  )
		ORDER BY s.enabled DESC, s.name`, ip)
	if err != nil {
		return nil, fmt.Errorf("failed to match ip against subscriptions: %w", err)
	}
	defer rows.Close()
	return scanFilterMatches(rows)
}

// MatchUserAgent answers the same question for a user-agent block. The stored
// values are substrings, matched the same way the nginx map does.
func (r *FilterSubscriptionRepository) MatchUserAgent(ctx context.Context, ua string) ([]FilterMatch, error) {
	if strings.TrimSpace(ua) == "" {
		return []FilterMatch{}, nil
	}
	rows, err := r.db.QueryContext(ctx, `
		SELECT s.id, s.name, s.type, e.value, s.enabled, COALESCE(e.reason, '')
		FROM filter_subscription_entries e
		JOIN filter_subscriptions s ON s.id = e.subscription_id
		WHERE s.type = 'user_agent' AND $1 ILIKE '%' || e.value || '%'
		ORDER BY s.enabled DESC, s.name`, ua)
	if err != nil {
		return nil, fmt.Errorf("failed to match user agent against subscriptions: %w", err)
	}
	defer rows.Close()
	return scanFilterMatches(rows)
}

func scanFilterMatches(rows *sql.Rows) ([]FilterMatch, error) {
	out := []FilterMatch{}
	for rows.Next() {
		var m FilterMatch
		if err := rows.Scan(&m.SubscriptionID, &m.SubscriptionName, &m.Type, &m.MatchedValue, &m.Enabled, &m.Reason); err != nil {
			return nil, err
		}
		out = append(out, m)
	}
	return out, rows.Err()
}
