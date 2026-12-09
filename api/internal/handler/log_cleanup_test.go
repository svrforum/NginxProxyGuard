package handler

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"regexp"
	"testing"
	"time"

	"github.com/DATA-DOG/go-sqlmock"

	"nginx-proxy-guard/internal/database"
	"nginx-proxy-guard/internal/model"
	"nginx-proxy-guard/internal/repository"
)

type fixedRetention struct{ settings model.SystemSettings }

func (f fixedRetention) Get(context.Context) (*model.SystemSettings, error) {
	s := f.settings
	return &s, nil
}

// logHandlerWithRetention runs the real repository against a sqlmock database
// that answers only what expect sets up: a query the handler should not make,
// such as reading log_settings for the clean-up, fails the request.
func logHandlerWithRetention(t *testing.T, system model.SystemSettings, expect func(sqlmock.Sqlmock)) (*LogHandler, func()) {
	t.Helper()
	db, mock, err := sqlmock.New()
	if err != nil {
		t.Fatal(err)
	}
	expect(mock)
	repo := repository.NewLogRepository(&database.DB{DB: db})
	h := &LogHandler{logRepo: repo, retention: fixedRetention{system}, pruner: repo}
	return h, func() {
		if err := mock.ExpectationsWereMet(); err != nil {
			t.Error(err)
		}
		db.Close()
	}
}

// The clean-up button deleted by log_settings.retention_days (30 days by
// default) while the daily job and the maintenance screen kept three years.
// It now deletes by the maintenance access log retention, through the job's
// own function, and never reads log_settings.
func TestLogCleanupUsesMaintenanceRetention(t *testing.T) {
	system := model.SystemSettings{AccessLogRetentionDays: 365, WAFLogRetentionDays: 90, ErrorLogRetentionDays: 30}
	h, done := logHandlerWithRetention(t, system, func(m sqlmock.Sqlmock) {
		m.ExpectQuery(regexp.QuoteMeta(`SELECT drop_old_partitions('logs_p', $1)`)).
			WithArgs(12).WillReturnRows(sqlmock.NewRows([]string{"n"}).AddRow(0))
		m.ExpectQuery(`timescaledb_information\.hypertables`).
			WillReturnRows(sqlmock.NewRows([]string{"exists"}).AddRow(true))
		m.ExpectQuery(`drop_chunks\('logs_partitioned'`).
			WithArgs(365).WillReturnRows(sqlmock.NewRows([]string{"count"}).AddRow(2))
	})
	defer done()

	rec := httptest.NewRecorder()
	h.Cleanup(rec, httptest.NewRequest(http.MethodPost, "/api/v1/logs/cleanup", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("status %d: %s", rec.Code, rec.Body)
	}
	var body struct {
		Deleted       int64 `json:"deleted"`
		RetentionDays int   `json:"retention_days"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatal(err)
	}
	if body.RetentionDays != 365 || body.Deleted != 2 {
		t.Errorf("got retention %d, deleted %d; want 365 and 2", body.RetentionDays, body.Deleted)
	}
}

// A retention below one day keeps everything: no statement reaches the
// database, where drop_old_partitions would have read it as one month.
func TestLogCleanupKeepsEverythingWithoutRetention(t *testing.T) {
	h, done := logHandlerWithRetention(t, model.SystemSettings{AccessLogRetentionDays: 0}, func(sqlmock.Sqlmock) {})
	defer done()

	rec := httptest.NewRecorder()
	h.Cleanup(rec, httptest.NewRequest(http.MethodPost, "/api/v1/logs/cleanup", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("status %d: %s", rec.Code, rec.Body)
	}
	var body struct {
		Deleted int64 `json:"deleted"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil || body.Deleted != 0 {
		t.Errorf("deleted %d (err %v), want 0", body.Deleted, err)
	}
}

// GET /logs/settings tells the log settings dialog which period the clean-up
// uses. The stored retention_days is still returned, unchanged.
func TestLogSettingsShowCleanupRetention(t *testing.T) {
	h, done := logHandlerWithRetention(t, model.SystemSettings{AccessLogRetentionDays: 1095}, func(m sqlmock.Sqlmock) {
		m.ExpectQuery(`FROM log_settings`).WillReturnRows(
			sqlmock.NewRows([]string{"id", "retention_days", "max_logs_per_type", "auto_cleanup_enabled", "created_at", "updated_at"}).
				AddRow("7c079a74-a714-4c28-a775-769d1519ac56", 30, nil, true, time.Now(), time.Now()))
	})
	defer done()

	rec := httptest.NewRecorder()
	h.GetSettings(rec, httptest.NewRequest(http.MethodGet, "/api/v1/logs/settings", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("status %d: %s", rec.Code, rec.Body)
	}
	var body struct {
		RetentionDays        int `json:"retention_days"`
		CleanupRetentionDays int `json:"cleanup_retention_days"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatal(err)
	}
	if body.CleanupRetentionDays != 1095 || body.RetentionDays != 30 {
		t.Errorf("got cleanup %d, stored %d; want 1095 and 30", body.CleanupRetentionDays, body.RetentionDays)
	}
}
