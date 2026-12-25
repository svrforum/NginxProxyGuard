package repository

import (
	"context"
	"database/sql"
	"fmt"

	"github.com/lib/pq"

	"nginx-proxy-guard/internal/model"
)

// CreateExclusion creates a new WAF rule exclusion for a proxy host
func (r *WAFRepository) CreateExclusion(ctx context.Context, proxyHostID string, req *model.CreateWAFRuleExclusionRequest) (*model.WAFRuleExclusion, error) {
	query := `
		INSERT INTO waf_rule_exclusions (
			proxy_host_id, rule_id, rule_category, rule_description, reason, scope_type, scope_value, disabled_by
		) VALUES ($1, $2, $3, $4, $5, $6, $7, NULLIF($8, ''))
		RETURNING id, proxy_host_id, rule_id, rule_category, rule_description, reason, disabled_by, scope_type, scope_value, created_at
	`

	var exclusion model.WAFRuleExclusion
	var ruleCategory, ruleDescription, reason, disabledBy sql.NullString

	// Normalise here as well as in the handlers. The column is NOT NULL with no
	// CHECK, so an empty scope_type from a caller that skipped validation would
	// be stored verbatim and match nothing on lookup. (#286)
	scope := model.WAFRuleExclusion{ScopeType: req.ScopeType, ScopeValue: req.ScopeValue}
	if err := scope.ValidateScope(); err != nil {
		return nil, fmt.Errorf("failed to create WAF rule exclusion: %w", err)
	}

	err := r.db.QueryRowContext(ctx, query,
		proxyHostID,
		req.RuleID,
		req.RuleCategory,
		req.RuleDescription,
		req.Reason,
		scope.ScopeType,
		scope.ScopeValue,
		req.DisabledBy,
	).Scan(
		&exclusion.ID,
		&exclusion.ProxyHostID,
		&exclusion.RuleID,
		&ruleCategory,
		&ruleDescription,
		&reason,
		&disabledBy,
		&exclusion.ScopeType,
		&exclusion.ScopeValue,
		&exclusion.CreatedAt,
	)

	if err != nil {
		return nil, fmt.Errorf("failed to create WAF rule exclusion: %w", err)
	}

	if ruleCategory.Valid {
		exclusion.RuleCategory = ruleCategory.String
	}
	if ruleDescription.Valid {
		exclusion.RuleDescription = ruleDescription.String
	}
	if reason.Valid {
		exclusion.Reason = reason.String
	}
	if disabledBy.Valid {
		exclusion.DisabledBy = disabledBy.String
	}

	return &exclusion, nil
}

// DeleteExclusion removes a WAF rule exclusion (re-enables the rule)
func (r *WAFRepository) DeleteExclusion(ctx context.Context, proxyHostID string, ruleID int) error {
	query := `DELETE FROM waf_rule_exclusions WHERE proxy_host_id = $1 AND rule_id = $2`
	return r.execDeleteExclusion(ctx, query, proxyHostID, ruleID)
}

// DeleteExclusionByScope removes one scoped exclusion and leaves the rule's other
// scopes in place. Without it, re-enabling rule 942370 under /api/a also dropped
// the separate exemption for /api/b. (#286)
func (r *WAFRepository) DeleteExclusionByScope(ctx context.Context, proxyHostID string, ruleID int, scopeType, scopeValue string) error {
	query := `DELETE FROM waf_rule_exclusions WHERE proxy_host_id = $1 AND rule_id = $2 AND scope_type = $3 AND scope_value = $4`
	return r.execDeleteExclusion(ctx, query, proxyHostID, ruleID, scopeType, scopeValue)
}

func (r *WAFRepository) execDeleteExclusion(ctx context.Context, query string, args ...interface{}) error {
	result, err := r.db.ExecContext(ctx, query, args...)
	if err != nil {
		return fmt.Errorf("failed to delete WAF rule exclusion: %w", err)
	}

	rowsAffected, err := result.RowsAffected()
	if err != nil {
		return fmt.Errorf("failed to get rows affected: %w", err)
	}

	if rowsAffected == 0 {
		return sql.ErrNoRows
	}

	return nil
}

// AddExclusions excludes several rules of a host in one scope, all or none, and
// returns the ones that were not excluded there before.
func (r *WAFRepository) AddExclusions(ctx context.Context, proxyHostID string, ruleIDs []int, scope model.WAFRuleExclusion, reason, by string) ([]int, error) {
	rows, err := r.db.QueryContext(ctx, `
		INSERT INTO waf_rule_exclusions (proxy_host_id, rule_id, reason, scope_type, scope_value, disabled_by)
		SELECT DISTINCT $1::uuid, wanted.rule, $3, $4, $5, NULLIF($6, '') FROM unnest($2::int[]) AS wanted(rule)
		WHERE NOT EXISTS (SELECT 1 FROM waf_rule_exclusions e
			WHERE e.proxy_host_id = $1::uuid AND e.rule_id = wanted.rule AND e.scope_type = $4 AND e.scope_value = $5)
		RETURNING rule_id`, proxyHostID, pq.Array(ruleIDs), reason, scope.ScopeType, scope.ScopeValue, by)
	if err != nil {
		return nil, fmt.Errorf("failed to create WAF rule exclusions: %w", err)
	}
	defer rows.Close()
	added := []int{}
	for rows.Next() {
		var id int
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		added = append(added, id)
	}
	return added, rows.Err()
}

// RemoveExclusions takes them out again.
func (r *WAFRepository) RemoveExclusions(ctx context.Context, proxyHostID string, ruleIDs []int, scope model.WAFRuleExclusion) error {
	_, err := r.db.ExecContext(ctx, `
		DELETE FROM waf_rule_exclusions WHERE proxy_host_id = $1 AND rule_id = ANY($2::int[]) AND scope_type = $3 AND scope_value = $4`,
		proxyHostID, pq.Array(ruleIDs), scope.ScopeType, scope.ScopeValue)
	return err
}

// GetExclusionsByProxyHost returns all rule exclusions for a specific proxy host
func (r *WAFRepository) GetExclusionsByProxyHost(ctx context.Context, proxyHostID string) ([]model.WAFRuleExclusion, error) {
	query := `
		SELECT id, proxy_host_id, rule_id, rule_category, rule_description, reason, disabled_by, scope_type, scope_value, created_at
		FROM waf_rule_exclusions
		WHERE proxy_host_id = $1
		ORDER BY rule_id ASC, scope_type ASC, scope_value ASC
	`

	rows, err := r.db.QueryContext(ctx, query, proxyHostID)
	if err != nil {
		return nil, fmt.Errorf("failed to get WAF rule exclusions: %w", err)
	}
	defer rows.Close()

	var exclusions []model.WAFRuleExclusion
	for rows.Next() {
		var exclusion model.WAFRuleExclusion
		var ruleCategory, ruleDescription, reason, disabledBy sql.NullString

		err := rows.Scan(
			&exclusion.ID,
			&exclusion.ProxyHostID,
			&exclusion.RuleID,
			&ruleCategory,
			&ruleDescription,
			&reason,
			&disabledBy,
			&exclusion.ScopeType,
			&exclusion.ScopeValue,
			&exclusion.CreatedAt,
		)
		if err != nil {
			return nil, fmt.Errorf("failed to scan WAF rule exclusion: %w", err)
		}

		if ruleCategory.Valid {
			exclusion.RuleCategory = ruleCategory.String
		}
		if ruleDescription.Valid {
			exclusion.RuleDescription = ruleDescription.String
		}
		if reason.Valid {
			exclusion.Reason = reason.String
		}
		if disabledBy.Valid {
			exclusion.DisabledBy = disabledBy.String
		}

		// Fold legacy scope shapes so every reader — config generation, the
		// rules list, the merges — sees what the current writer produces.
		model.NormalizeStoredScope(&exclusion)
		exclusions = append(exclusions, exclusion)
	}

	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("error iterating WAF rule exclusions: %w", err)
	}

	return exclusions, nil
}

// GetExclusionByRuleID returns one exclusion for a rule, for callers that only
// need the rule's descriptive fields (policy history). A rule can carry several
// scoped exclusions, so the oldest is returned for a stable answer — use
// GetExclusionByScope when the specific scope matters.
func (r *WAFRepository) GetExclusionByRuleID(ctx context.Context, proxyHostID string, ruleID int) (*model.WAFRuleExclusion, error) {
	query := `
		SELECT id, proxy_host_id, rule_id, rule_category, rule_description, reason, disabled_by, scope_type, scope_value, created_at
		FROM waf_rule_exclusions
		WHERE proxy_host_id = $1 AND rule_id = $2
		ORDER BY created_at
		LIMIT 1
	`

	return r.scanOneExclusion(r.db.QueryRowContext(ctx, query, proxyHostID, ruleID))
}

// GetExclusionByScope looks an exclusion up by the full unique key. The scope is
// part of that key, so "rule 942370 under /api/a" and "rule 942370 under /api/b"
// are different exclusions and both may exist. Keying on the rule alone made the
// second one look like a duplicate. (#286)
func (r *WAFRepository) GetExclusionByScope(ctx context.Context, proxyHostID string, ruleID int, scopeType, scopeValue string) (*model.WAFRuleExclusion, error) {
	query := `
		SELECT id, proxy_host_id, rule_id, rule_category, rule_description, reason, disabled_by, scope_type, scope_value, created_at
		FROM waf_rule_exclusions
		WHERE proxy_host_id = $1 AND rule_id = $2 AND scope_type = $3 AND scope_value = $4
	`

	return r.scanOneExclusion(r.db.QueryRowContext(ctx, query, proxyHostID, ruleID, scopeType, scopeValue))
}

// scanOneExclusion reads the ten-column exclusion projection shared by the
// single-row lookups. It exists because the column list and the Scan list drifted
// apart once — the SELECT gained scope_type/scope_value and the Scan did not,
// which made every lookup fail the moment a row existed. (#286)
func (r *WAFRepository) scanOneExclusion(row *sql.Row) (*model.WAFRuleExclusion, error) {
	var exclusion model.WAFRuleExclusion
	var ruleCategory, ruleDescription, reason, disabledBy sql.NullString

	err := row.Scan(
		&exclusion.ID,
		&exclusion.ProxyHostID,
		&exclusion.RuleID,
		&ruleCategory,
		&ruleDescription,
		&reason,
		&disabledBy,
		&exclusion.ScopeType,
		&exclusion.ScopeValue,
		&exclusion.CreatedAt,
	)

	if err == sql.ErrNoRows {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("failed to get WAF rule exclusion: %w", err)
	}

	if ruleCategory.Valid {
		exclusion.RuleCategory = ruleCategory.String
	}
	if ruleDescription.Valid {
		exclusion.RuleDescription = ruleDescription.String
	}
	if reason.Valid {
		exclusion.Reason = reason.String
	}
	if disabledBy.Valid {
		exclusion.DisabledBy = disabledBy.String
	}

	return &exclusion, nil
}

// GetAllExclusions returns all rule exclusions grouped by proxy host
func (r *WAFRepository) GetAllExclusions(ctx context.Context) (map[string][]model.WAFRuleExclusion, error) {
	query := `
		SELECT id, proxy_host_id, rule_id, rule_category, rule_description, reason, disabled_by, scope_type, scope_value, created_at
		FROM waf_rule_exclusions
		ORDER BY proxy_host_id, rule_id ASC
	`

	rows, err := r.db.QueryContext(ctx, query)
	if err != nil {
		return nil, fmt.Errorf("failed to get all WAF rule exclusions: %w", err)
	}
	defer rows.Close()

	exclusionsByHost := make(map[string][]model.WAFRuleExclusion)
	for rows.Next() {
		var exclusion model.WAFRuleExclusion
		var ruleCategory, ruleDescription, reason, disabledBy sql.NullString

		err := rows.Scan(
			&exclusion.ID,
			&exclusion.ProxyHostID,
			&exclusion.RuleID,
			&ruleCategory,
			&ruleDescription,
			&reason,
			&disabledBy,
			&exclusion.ScopeType,
			&exclusion.ScopeValue,
			&exclusion.CreatedAt,
		)
		if err != nil {
			return nil, fmt.Errorf("failed to scan WAF rule exclusion: %w", err)
		}

		if ruleCategory.Valid {
			exclusion.RuleCategory = ruleCategory.String
		}
		if ruleDescription.Valid {
			exclusion.RuleDescription = ruleDescription.String
		}
		if reason.Valid {
			exclusion.Reason = reason.String
		}
		if disabledBy.Valid {
			exclusion.DisabledBy = disabledBy.String
		}

		exclusionsByHost[exclusion.ProxyHostID] = append(exclusionsByHost[exclusion.ProxyHostID], exclusion)
	}

	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("error iterating WAF rule exclusions: %w", err)
	}

	return exclusionsByHost, nil
}

// CountExclusionsByProxyHost returns the count of exclusions for each proxy host
func (r *WAFRepository) CountExclusionsByProxyHost(ctx context.Context) (map[string]int, error) {
	query := `
		SELECT proxy_host_id, COUNT(*) as count
		FROM waf_rule_exclusions
		GROUP BY proxy_host_id
	`

	rows, err := r.db.QueryContext(ctx, query)
	if err != nil {
		return nil, fmt.Errorf("failed to count WAF rule exclusions: %w", err)
	}
	defer rows.Close()

	counts := make(map[string]int)
	for rows.Next() {
		var proxyHostID string
		var count int
		if err := rows.Scan(&proxyHostID, &count); err != nil {
			return nil, fmt.Errorf("failed to scan exclusion count: %w", err)
		}
		counts[proxyHostID] = count
	}

	return counts, nil
}

// CreatePolicyHistory creates a new policy change history record
func (r *WAFRepository) CreatePolicyHistory(ctx context.Context, history *model.WAFPolicyHistory) error {
	query := `
		INSERT INTO waf_policy_history (
			proxy_host_id, rule_id, rule_category, rule_description, action, reason, changed_by
		) VALUES ($1, $2, $3, $4, $5, $6, $7)
	`

	_, err := r.db.ExecContext(ctx, query,
		history.ProxyHostID,
		history.RuleID,
		history.RuleCategory,
		history.RuleDescription,
		history.Action,
		history.Reason,
		history.ChangedBy,
	)

	if err != nil {
		return fmt.Errorf("failed to create WAF policy history: %w", err)
	}

	return nil
}

// GetPolicyHistory returns policy change history for a specific proxy host
func (r *WAFRepository) GetPolicyHistory(ctx context.Context, proxyHostID string, limit int) ([]model.WAFPolicyHistory, error) {
	query := `
		SELECT id, proxy_host_id, rule_id, rule_category, rule_description, action, reason, changed_by, created_at
		FROM waf_policy_history
		WHERE proxy_host_id = $1
		ORDER BY created_at DESC
		LIMIT $2
	`

	rows, err := r.db.QueryContext(ctx, query, proxyHostID, limit)
	if err != nil {
		return nil, fmt.Errorf("failed to get WAF policy history: %w", err)
	}
	defer rows.Close()

	var history []model.WAFPolicyHistory
	for rows.Next() {
		var h model.WAFPolicyHistory
		var ruleCategory, ruleDescription, reason, changedBy sql.NullString

		err := rows.Scan(
			&h.ID,
			&h.ProxyHostID,
			&h.RuleID,
			&ruleCategory,
			&ruleDescription,
			&h.Action,
			&reason,
			&changedBy,
			&h.CreatedAt,
		)
		if err != nil {
			return nil, fmt.Errorf("failed to scan WAF policy history: %w", err)
		}

		if ruleCategory.Valid {
			h.RuleCategory = ruleCategory.String
		}
		if ruleDescription.Valid {
			h.RuleDescription = ruleDescription.String
		}
		if reason.Valid {
			h.Reason = reason.String
		}
		if changedBy.Valid {
			h.ChangedBy = changedBy.String
		}

		history = append(history, h)
	}

	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("error iterating WAF policy history: %w", err)
	}

	return history, nil
}

// CountPolicyHistory returns the total count of policy history for a proxy host
func (r *WAFRepository) CountPolicyHistory(ctx context.Context, proxyHostID string) (int, error) {
	query := `SELECT COUNT(*) FROM waf_policy_history WHERE proxy_host_id = $1`

	var count int
	err := r.db.QueryRowContext(ctx, query, proxyHostID).Scan(&count)
	if err != nil {
		return 0, fmt.Errorf("failed to count WAF policy history: %w", err)
	}

	return count, nil
}

// ============================================================================
// Global WAF Rule Exclusions
// ============================================================================

// CreateGlobalExclusion creates a new global WAF rule exclusion
func (r *WAFRepository) CreateGlobalExclusion(ctx context.Context, req *model.CreateGlobalWAFRuleExclusionRequest, username string) (*model.GlobalWAFRuleExclusion, error) {
	query := `
		INSERT INTO global_waf_rule_exclusions (
			rule_id, rule_category, rule_description, reason, disabled_by
		) VALUES ($1, $2, $3, $4, $5)
		RETURNING id, rule_id, rule_category, rule_description, reason, disabled_by, created_at, updated_at
	`

	var exclusion model.GlobalWAFRuleExclusion
	var ruleCategory, ruleDescription, reason, disabledBy sql.NullString

	err := r.db.QueryRowContext(ctx, query,
		req.RuleID,
		req.RuleCategory,
		req.RuleDescription,
		req.Reason,
		username,
	).Scan(
		&exclusion.ID,
		&exclusion.RuleID,
		&ruleCategory,
		&ruleDescription,
		&reason,
		&disabledBy,
		&exclusion.CreatedAt,
		&exclusion.UpdatedAt,
	)

	if err != nil {
		return nil, fmt.Errorf("failed to create global WAF rule exclusion: %w", err)
	}

	if ruleCategory.Valid {
		exclusion.RuleCategory = ruleCategory.String
	}
	if ruleDescription.Valid {
		exclusion.RuleDescription = ruleDescription.String
	}
	if reason.Valid {
		exclusion.Reason = reason.String
	}
	if disabledBy.Valid {
		exclusion.DisabledBy = disabledBy.String
	}

	return &exclusion, nil
}

// DeleteGlobalExclusion removes a global WAF rule exclusion (re-enables the rule globally)
func (r *WAFRepository) DeleteGlobalExclusion(ctx context.Context, ruleID int) error {
	query := `DELETE FROM global_waf_rule_exclusions WHERE rule_id = $1`
	result, err := r.db.ExecContext(ctx, query, ruleID)
	if err != nil {
		return fmt.Errorf("failed to delete global WAF rule exclusion: %w", err)
	}

	rowsAffected, err := result.RowsAffected()
	if err != nil {
		return fmt.Errorf("failed to get rows affected: %w", err)
	}

	if rowsAffected == 0 {
		return sql.ErrNoRows
	}

	return nil
}

// GetGlobalExclusions returns all global rule exclusions
func (r *WAFRepository) GetGlobalExclusions(ctx context.Context) ([]model.GlobalWAFRuleExclusion, error) {
	query := `
		SELECT id, rule_id, rule_category, rule_description, reason, disabled_by, created_at, updated_at
		FROM global_waf_rule_exclusions
		ORDER BY rule_id ASC
	`

	rows, err := r.db.QueryContext(ctx, query)
	if err != nil {
		return nil, fmt.Errorf("failed to get global WAF rule exclusions: %w", err)
	}
	defer rows.Close()

	var exclusions []model.GlobalWAFRuleExclusion
	for rows.Next() {
		var exclusion model.GlobalWAFRuleExclusion
		var ruleCategory, ruleDescription, reason, disabledBy sql.NullString

		err := rows.Scan(
			&exclusion.ID,
			&exclusion.RuleID,
			&ruleCategory,
			&ruleDescription,
			&reason,
			&disabledBy,
			&exclusion.CreatedAt,
			&exclusion.UpdatedAt,
		)
		if err != nil {
			return nil, fmt.Errorf("failed to scan global WAF rule exclusion: %w", err)
		}

		if ruleCategory.Valid {
			exclusion.RuleCategory = ruleCategory.String
		}
		if ruleDescription.Valid {
			exclusion.RuleDescription = ruleDescription.String
		}
		if reason.Valid {
			exclusion.Reason = reason.String
		}
		if disabledBy.Valid {
			exclusion.DisabledBy = disabledBy.String
		}

		exclusions = append(exclusions, exclusion)
	}

	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("error iterating global WAF rule exclusions: %w", err)
	}

	return exclusions, nil
}

// GetGlobalExclusionByRuleID checks if a specific rule is globally excluded
func (r *WAFRepository) GetGlobalExclusionByRuleID(ctx context.Context, ruleID int) (*model.GlobalWAFRuleExclusion, error) {
	query := `
		SELECT id, rule_id, rule_category, rule_description, reason, disabled_by, created_at, updated_at
		FROM global_waf_rule_exclusions
		WHERE rule_id = $1
	`

	var exclusion model.GlobalWAFRuleExclusion
	var ruleCategory, ruleDescription, reason, disabledBy sql.NullString

	err := r.db.QueryRowContext(ctx, query, ruleID).Scan(
		&exclusion.ID,
		&exclusion.RuleID,
		&ruleCategory,
		&ruleDescription,
		&reason,
		&disabledBy,
		&exclusion.CreatedAt,
		&exclusion.UpdatedAt,
	)

	if err == sql.ErrNoRows {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("failed to get global WAF rule exclusion: %w", err)
	}

	if ruleCategory.Valid {
		exclusion.RuleCategory = ruleCategory.String
	}
	if ruleDescription.Valid {
		exclusion.RuleDescription = ruleDescription.String
	}
	if reason.Valid {
		exclusion.Reason = reason.String
	}
	if disabledBy.Valid {
		exclusion.DisabledBy = disabledBy.String
	}

	return &exclusion, nil
}

// GetGlobalExclusionMap returns a map of rule_id -> exclusion for quick lookup
func (r *WAFRepository) GetGlobalExclusionMap(ctx context.Context) (map[int]*model.GlobalWAFRuleExclusion, error) {
	exclusions, err := r.GetGlobalExclusions(ctx)
	if err != nil {
		return nil, err
	}

	exclusionMap := make(map[int]*model.GlobalWAFRuleExclusion)
	for i := range exclusions {
		exclusionMap[exclusions[i].RuleID] = &exclusions[i]
	}

	return exclusionMap, nil
}

// CountGlobalExclusions returns the count of global exclusions
func (r *WAFRepository) CountGlobalExclusions(ctx context.Context) (int, error) {
	query := `SELECT COUNT(*) FROM global_waf_rule_exclusions`

	var count int
	err := r.db.QueryRowContext(ctx, query).Scan(&count)
	if err != nil {
		return 0, fmt.Errorf("failed to count global WAF rule exclusions: %w", err)
	}

	return count, nil
}

// CreateGlobalPolicyHistory creates a new global policy change history record
func (r *WAFRepository) CreateGlobalPolicyHistory(ctx context.Context, history *model.GlobalWAFPolicyHistory) error {
	query := `
		INSERT INTO global_waf_policy_history (
			rule_id, rule_category, rule_description, action, reason, changed_by
		) VALUES ($1, $2, $3, $4, $5, $6)
	`

	_, err := r.db.ExecContext(ctx, query,
		history.RuleID,
		history.RuleCategory,
		history.RuleDescription,
		history.Action,
		history.Reason,
		history.ChangedBy,
	)

	if err != nil {
		return fmt.Errorf("failed to create global WAF policy history: %w", err)
	}

	return nil
}

// GetGlobalPolicyHistory returns global policy change history
func (r *WAFRepository) GetGlobalPolicyHistory(ctx context.Context, limit int) ([]model.GlobalWAFPolicyHistory, error) {
	query := `
		SELECT id, rule_id, rule_category, rule_description, action, reason, changed_by, created_at
		FROM global_waf_policy_history
		ORDER BY created_at DESC
		LIMIT $1
	`

	rows, err := r.db.QueryContext(ctx, query, limit)
	if err != nil {
		return nil, fmt.Errorf("failed to get global WAF policy history: %w", err)
	}
	defer rows.Close()

	var history []model.GlobalWAFPolicyHistory
	for rows.Next() {
		var h model.GlobalWAFPolicyHistory
		var ruleCategory, ruleDescription, reason, changedBy sql.NullString

		err := rows.Scan(
			&h.ID,
			&h.RuleID,
			&ruleCategory,
			&ruleDescription,
			&h.Action,
			&reason,
			&changedBy,
			&h.CreatedAt,
		)
		if err != nil {
			return nil, fmt.Errorf("failed to scan global WAF policy history: %w", err)
		}

		if ruleCategory.Valid {
			h.RuleCategory = ruleCategory.String
		}
		if ruleDescription.Valid {
			h.RuleDescription = ruleDescription.String
		}
		if reason.Valid {
			h.Reason = reason.String
		}
		if changedBy.Valid {
			h.ChangedBy = changedBy.String
		}

		history = append(history, h)
	}

	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("error iterating global WAF policy history: %w", err)
	}

	return history, nil
}

// CountGlobalPolicyHistory returns the total count of global policy history
func (r *WAFRepository) CountGlobalPolicyHistory(ctx context.Context) (int, error) {
	query := `SELECT COUNT(*) FROM global_waf_policy_history`

	var count int
	err := r.db.QueryRowContext(ctx, query).Scan(&count)
	if err != nil {
		return 0, fmt.Errorf("failed to count global WAF policy history: %w", err)
	}

	return count, nil
}
