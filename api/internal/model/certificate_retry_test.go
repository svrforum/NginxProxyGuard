package model

import (
	"testing"
	"time"
)

func TestNextRetry(t *testing.T) {
	created := time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC)
	failed := func(attempt time.Duration) *Certificate {
		c := &Certificate{Status: CertStatusError, Provider: CertProviderLetsEncrypt, CreatedAt: created}
		at := created.Add(attempt)
		c.RenewalAttemptedAt = &at
		return c
	}

	// Follow the retries from the first failure to the last.
	var gaps []time.Duration
	hour := 0
	for at := time.Duration(0); ; {
		next := failed(at).NextRetry()
		if next == nil {
			break
		}
		gap := next.Sub(created) - at
		if gaps = append(gaps, gap); len(gaps) > 100 {
			t.Fatal("the retries never end")
		}
		if at = next.Sub(created); at < time.Hour {
			hour++
		}
	}
	if gaps[0] != 10*time.Minute || gaps[1] != 10*time.Minute || gaps[2] != 20*time.Minute || gaps[len(gaps)-1] != 6*time.Hour {
		t.Errorf("pauses %v", gaps)
	}
	// The first try and these: Let's Encrypt stops at five an hour.
	if hour > 4 {
		t.Errorf("%d retries within the first hour", hour)
	}

	issued := failed(0)
	issued.IssuedAt = &created
	custom := failed(0)
	custom.Provider = CertProviderCustom
	pending := failed(0)
	pending.Status = CertStatusPending
	old := failed(0)
	old.RenewalAttemptedAt = nil
	for name, c := range map[string]*Certificate{"issued before": issued, "uploaded": custom, "still ordering": pending, "from before the upgrade": old} {
		if next := c.NextRetry(); next != nil {
			t.Errorf("%s: ordered again at %v", name, next)
		}
	}
}
