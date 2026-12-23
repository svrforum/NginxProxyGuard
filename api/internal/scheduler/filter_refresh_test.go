package scheduler

import (
	"testing"
	"time"

	"nginx-proxy-guard/internal/model"
)

// The schedule is checked every 10 minutes, so it must not depend on the check
// landing on the exact minute.
func TestCronRefreshDue(t *testing.T) {
	at := func(day, hour, minute int) time.Time {
		return time.Date(2026, 12, day, hour, minute, 0, 0, time.Local)
	}
	last := func(v time.Time) *time.Time { return &v }
	for _, tc := range []struct {
		name  string
		spec  string
		last  *time.Time
		now   time.Time
		isDue bool
	}{
		{"never fetched", "0 4 * * *", nil, at(22, 1, 0), true},
		{"seven minutes after the time", "0 4 * * *", last(at(21, 4, 7)), at(22, 4, 7), true},
		{"before the time", "0 4 * * *", last(at(21, 4, 7)), at(22, 3, 57), false},
		{"already fetched for it", "0 4 * * *", last(at(22, 4, 7)), at(22, 4, 17), false},
		{"weekday is honoured", "0 4 * * 1", last(at(21, 4, 7)), at(22, 4, 7), false}, // the 21st is a Monday
		{"unreadable, a day later", "0 4", last(at(20, 4, 0)), at(22, 4, 0), true},
		{"unreadable, an hour later", "0 4", last(at(22, 3, 0)), at(22, 4, 0), false},
	} {
		s := &FilterRefreshScheduler{}
		sub := model.FilterSubscription{RefreshValue: tc.spec, LastFetchedAt: tc.last}
		if got := s.isCronDue(sub, tc.now); got != tc.isDue {
			t.Errorf("%s: got %v, want %v", tc.name, got, tc.isDue)
		}
	}
}

func TestDailyRefreshAndRetry(t *testing.T) {
	at := func(day, hour, minute int) *time.Time {
		v := time.Date(2026, 12, day, hour, minute, 0, 0, time.Local)
		return &v
	}
	failed := "timeout"
	for _, tc := range []struct {
		name  string
		sub   model.FilterSubscription
		now   *time.Time
		isDue bool
	}{
		{"late time, checked after midnight", model.FilterSubscription{RefreshType: "daily", RefreshValue: "23:55", LastFetchedAt: at(21, 0, 4)}, at(22, 0, 4), true},
		{"already fetched today", model.FilterSubscription{RefreshType: "daily", RefreshValue: "04:00", LastFetchedAt: at(22, 4, 5)}, at(22, 9, 0), false},
		{"monthly, last fetch failed", model.FilterSubscription{RefreshType: "cron", RefreshValue: "0 4 1 * *", LastFetchedAt: at(22, 4, 5), LastError: &failed}, at(22, 5, 15), true},
		{"failed a moment ago", model.FilterSubscription{RefreshType: "cron", RefreshValue: "0 4 1 * *", LastFetchedAt: at(22, 4, 5), LastError: &failed}, at(22, 4, 15), false},
	} {
		if got := (&FilterRefreshScheduler{}).isRefreshDue(tc.sub, *tc.now); got != tc.isDue {
			t.Errorf("%s: got %v, want %v", tc.name, got, tc.isDue)
		}
	}
}
