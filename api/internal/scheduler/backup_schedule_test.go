package scheduler

import "testing"

// A schedule the parser refuses must not cost the working one. The scheduler
// removed its entry before adding the new one, and when the add failed no
// automatic backup ran again.
func TestApplyScheduleKeepsWorkingEntryOnInvalidSchedule(t *testing.T) {
	s := NewBackupScheduler(nil, nil, t.TempDir())

	if !s.applySchedule(true, "0 2 * * *") {
		t.Error("switching auto backup on reports it, for the immediate backup")
	}
	id := s.currentEntryID
	if id == 0 {
		t.Fatal("a valid schedule was not scheduled")
	}

	for _, bad := range []string{"매일 새벽", "TZ=UTC", "0 0 30 2 *"} {
		if s.applySchedule(true, bad) {
			t.Errorf("%q: reported as just enabled", bad)
		}
		entries := s.cronScheduler.Entries()
		if s.currentEntryID != id || s.currentSchedule != "0 2 * * *" || len(entries) != 1 || entries[0].ID != id {
			t.Fatalf("%q replaced the working entry: id %d (was %d), schedule %q, %d entries",
				bad, s.currentEntryID, id, s.currentSchedule, len(entries))
		}
	}

	// A valid change still replaces it.
	s.applySchedule(true, "30 3 * * *")
	entries := s.cronScheduler.Entries()
	if s.currentSchedule != "30 3 * * *" || len(entries) != 1 || entries[0].ID != s.currentEntryID || s.currentEntryID == id {
		t.Errorf("valid change: schedule %q, %d entries", s.currentSchedule, len(entries))
	}

	// Switching off removes it.
	s.applySchedule(false, "30 3 * * *")
	if s.currentEntryID != 0 || len(s.cronScheduler.Entries()) != 0 {
		t.Error("switching auto backup off left an entry")
	}
}

// With no working entry to keep (a refused schedule stored before the check),
// nothing is scheduled and no immediate backup is asked for.
func TestApplyScheduleWithoutEntryRefusesInvalid(t *testing.T) {
	s := NewBackupScheduler(nil, nil, t.TempDir())
	if s.applySchedule(true, "매일 새벽") {
		t.Error("an unrunnable schedule asked for an immediate backup")
	}
	if s.currentEntryID != 0 || len(s.cronScheduler.Entries()) != 0 {
		t.Error("an unrunnable schedule was scheduled")
	}
}
