package repository

import (
	"context"
	"testing"
)

// The one statement that reads every kind of exception has to run, whatever is
// stored: a branch with a wrong column fails all of it.
func TestExceptionsAgainstTheDatabase(t *testing.T) {
	db := openBackupTestDB(t)
	ctx := context.Background()
	if _, err := db.ExecContext(ctx, `INSERT INTO global_waf_rule_exclusions (rule_id, rule_category, rule_description, reason, disabled_by)
		VALUES ('941310', 'XSS', 'x', 'y', 'system') ON CONFLICT DO NOTHING`); err != nil {
		t.Fatal(err)
	}
	rows, err := NewExceptionRepository(db).List(ctx)
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range rows {
		if r.Kind == "waf_rule" && r.RuleID == "941310" && r.HostID == "" && r.On {
			return
		}
	}
	t.Errorf("the rule switched off on all hosts is missing from %d rows", len(rows))
}
