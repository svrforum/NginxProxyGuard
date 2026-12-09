package model

import (
	"errors"
	"testing"
	"time"
)

// The schedule field takes the scheduler's cron syntax. What the UI offers
// (the default and the help's example, both "0 2 * * *", and an empty field,
// which means the default) must pass; text the scheduler cannot run must not
// be saved, since automatic backups then stopped.
func TestValidateBackupSchedule(t *testing.T) {
	for _, spec := range []string{
		"", "0 2 * * *", "  0 2 * * *  ", "30 3 * * 0", "0 */6 * * *", "15 4 * * 1-5", "0 2 1 * *", "@daily", "@weekly",
	} {
		if err := ValidateBackupSchedule(spec); err != nil {
			t.Errorf("%q refused: %v", spec, err)
		}
	}
	for _, spec := range []string{
		"매일 새벽", "0 2 * *", "0 2 * * * *", "61 2 * * *", "0 25 * * *", "0 2 * * 8", "@nightly",
		"0 0 30 2 *", // 30 February: saved, never run
		"TZ=UTC",     // the parser panics on this one
	} {
		err := ValidateBackupSchedule(spec)
		if err == nil {
			t.Errorf("%q accepted", spec)
		} else if !errors.Is(err, ErrInvalidInput) {
			t.Errorf("%q: %v is not ErrInvalidInput", spec, err)
		}
	}
}

func TestNextBackupRun(t *testing.T) {
	now := time.Date(2026, 12, 9, 13, 0, 0, 0, time.Local)
	next := NextBackupRun("0 2 * * *", now)
	if next == nil || !next.Equal(time.Date(2026, 12, 10, 2, 0, 0, 0, time.Local)) {
		t.Errorf("next run %v, want 2026-12-10 02:00 local", next)
	}
	if NextBackupRun("", now) == nil {
		t.Error("an empty schedule is the default and has a next run")
	}
	if got := NextBackupRun("매일 새벽", now); got != nil {
		t.Errorf("an unreadable schedule has no next run, got %v", got)
	}
}
