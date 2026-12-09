package model

import (
	"fmt"
	"strings"
	"time"

	"github.com/robfig/cron/v3"
)

// DefaultAutoBackupSchedule is the automatic backup schedule when none is
// stored: every day at 02:00.
const DefaultAutoBackupSchedule = "0 2 * * *"

// ParseBackupSchedule parses an automatic backup schedule with the parser the
// backup scheduler runs it with: the cron package's standard parser, five
// fields (minute hour day-of-month month day-of-week) or a descriptor such as
// @daily. An empty schedule is the default. A schedule that never fires, such
// as 30 February, is refused too: it would be saved and never run.
//
// The parser panics on some input (a TZ= prefix without a schedule after it);
// that comes back as an error, so neither a save nor the scheduler goroutine
// can be brought down by what an operator typed.
func ParseBackupSchedule(spec string) (sched cron.Schedule, err error) {
	spec = strings.TrimSpace(spec)
	if spec == "" {
		spec = DefaultAutoBackupSchedule
	}
	defer func() {
		if r := recover(); r != nil {
			sched, err = nil, fmt.Errorf("unreadable schedule (a TZ= prefix needs the five fields after it)")
		}
	}()
	sched, err = cron.ParseStandard(spec)
	if err != nil {
		return nil, err
	}
	if sched.Next(time.Now()).IsZero() {
		return nil, fmt.Errorf("the schedule never fires")
	}
	return sched, nil
}

// ValidateBackupSchedule refuses an automatic backup schedule the scheduler
// cannot run. It used to be saved, and automatic backups then stopped with
// one line in the container log.
func ValidateBackupSchedule(spec string) error {
	if _, err := ParseBackupSchedule(spec); err != nil {
		return fmt.Errorf("%w: auto_backup_schedule is not a cron schedule the scheduler can run (five fields: minute hour day month weekday, e.g. %q): %v",
			ErrInvalidInput, DefaultAutoBackupSchedule, err)
	}
	return nil
}

// NextBackupRun is when the stored schedule next fires after now, or nil when
// it cannot be read.
func NextBackupRun(spec string, now time.Time) *time.Time {
	sched, err := ParseBackupSchedule(spec)
	if err != nil {
		return nil
	}
	next := sched.Next(now)
	return &next
}
