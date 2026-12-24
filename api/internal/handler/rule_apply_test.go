package handler

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/DATA-DOG/go-sqlmock"

	"nginx-proxy-guard/internal/database"
	"nginx-proxy-guard/internal/repository"
)

// fakeRegenerator stands in for the proxy host service.
type fakeRegenerator struct {
	err   error
	calls []string
}

func (f *fakeRegenerator) note(what string) error { f.calls = append(f.calls, what); return f.err }

func (f *fakeRegenerator) RegenerateConfigForHost(_ context.Context, id string) error {
	return f.note("host " + id)
}
func (f *fakeRegenerator) RegenerateConfigsForWAF(_ context.Context, ids ...string) error {
	return f.note(strings.TrimSpace("waf " + strings.Join(ids, " ")))
}
func (f *fakeRegenerator) RegenerateConfigsForExploitRules(context.Context) error {
	return f.note("exploit")
}

// A rule switched off for all hosts was applied in the background: when nginx
// refused it, the panel said it had worked.
func TestGlobalRuleSwitchReportsAFailedApply(t *testing.T) {
	now := time.Now()
	for _, c := range []struct {
		name string
		err  error
		want int
	}{
		{"applied", nil, http.StatusCreated},
		{"refused", errors.New("nginx: [emerg] unknown directive"), http.StatusInternalServerError},
	} {
		t.Run(c.name, func(t *testing.T) {
			db, mock := newMockDB(t)
			dbw := &database.DB{DB: db}
			columns := []string{"id", "rule_id", "rule_category", "rule_description", "reason", "disabled_by", "created_at", "updated_at"}
			mock.ExpectQuery(`FROM global_waf_rule_exclusions`).WillReturnRows(sqlmock.NewRows(columns))
			mock.ExpectQuery(`INSERT INTO global_waf_rule_exclusions`).WillReturnRows(sqlmock.NewRows(columns).
				AddRow("00000000-0000-4000-8000-0000000000cc", int64(942100), nil, nil, "noisy", "alice", now, now))
			mock.ExpectExec(`INSERT INTO global_waf_policy_history`).WillReturnResult(sqlmock.NewResult(0, 1))
			configs := &fakeRegenerator{err: c.err}
			h := NewWAFHandler(repository.NewWAFRepository(dbw), repository.NewProxyHostRepository(dbw), nil, configs, nil, nil)
			rec := callHTTP(h.DisableGlobalRule, http.MethodPost, "/api/v1/waf/global/rules/942100/disable", `{"reason":"noisy"}`)
			if rec.Code != c.want || strings.Join(configs.calls, ",") != "waf" {
				t.Errorf("status %d, want %d; applied %v; body %s", rec.Code, c.want, configs.calls, rec.Body)
			}
		})
	}
}
