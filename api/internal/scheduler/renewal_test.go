package scheduler

import (
	"context"
	"errors"
	"testing"
	"time"

	"nginx-proxy-guard/internal/model"
)

type fakeRenewalSettings struct {
	days int
	err  error
}

func (f fakeRenewalSettings) Get(context.Context) (*model.SystemSettings, error) {
	if f.err != nil {
		return nil, f.err
	}
	return &model.SystemSettings{ACMERenewDaysBefore: f.days}, nil
}

func TestRenewDaysBefore(t *testing.T) {
	for _, tc := range []struct {
		name     string
		settings fakeRenewalSettings
		want     int
	}{
		{"the operator's value", fakeRenewalSettings{days: 14}, 14},
		{"too close to expiry", fakeRenewalSettings{days: 1}, 7},
		{"never set", fakeRenewalSettings{days: 0}, 30},
		{"longer than offered", fakeRenewalSettings{days: 400}, 60},
		{"settings unreadable", fakeRenewalSettings{err: errors.New("db down")}, 30},
	} {
		s := &RenewalScheduler{settings: tc.settings, daysBuffer: 30}
		if got := s.renewDaysBefore(context.Background()); got != tc.want {
			t.Errorf("%s: got %d days, want %d", tc.name, got, tc.want)
		}
	}
}

func TestRenewedTooRecently(t *testing.T) {
	now := time.Date(2026, 12, 22, 0, 0, 0, 0, time.UTC)
	day := 24 * time.Hour
	cert := func(age, left time.Duration) model.Certificate {
		issued, expires := now.Add(-age), now.Add(left)
		return model.Certificate{IssuedAt: &issued, ExpiresAt: &expires}
	}
	for _, tc := range []struct {
		name string
		cert model.Certificate
		want bool
	}{
		{"90-day certificate with 30 days left", cert(60*day, 30*day), false},
		{"90-day certificate with 60 days left", cert(30*day, 60*day), false},
		{"6-day certificate issued an hour ago", cert(time.Hour, 6*day-time.Hour), true},
		{"6-day certificate with 2 days left", cert(4*day, 2*day), false},
		{"expired", cert(90*day, -day), false},
		{"no dates", model.Certificate{}, false},
	} {
		if got := renewedTooRecently(tc.cert, now); got != tc.want {
			t.Errorf("%s: got %v, want %v", tc.name, got, tc.want)
		}
	}
}
