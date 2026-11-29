package service

import (
	"testing"

	"nginx-proxy-guard/internal/model"
)

func TestResolveFail2ban(t *testing.T) {
	global := &model.GlobalFail2banConfig{
		Enabled: false, MaxRetries: 3, FindTime: 300, BanTime: 2592000,
		FailCodes: "400,444", Action: "log",
	}
	host := func(useGlobal bool) *model.Fail2banConfig {
		return &model.Fail2banConfig{
			Enabled: true, MaxRetries: 5, FindTime: 600, BanTime: 3600,
			FailCodes: "401,403", Action: "block", UseGlobal: useGlobal,
		}
	}

	t.Run("follows global numbers, keeps own codes and action", func(t *testing.T) {
		stored := host(true)
		got := resolveFail2ban(global, stored)
		if got.MaxRetries != 3 || got.FindTime != 300 || got.BanTime != 2592000 {
			t.Fatalf("numbers not from global: %+v", got)
		}
		if got.FailCodes != "401,403" || got.Action != "block" {
			t.Fatalf("codes/action must stay the host's: %+v", got)
		}
		if stored.BanTime != 3600 {
			t.Fatalf("stored config modified: %+v", stored)
		}
	})

	t.Run("own values", func(t *testing.T) {
		stored := host(false)
		if got := resolveFail2ban(global, stored); got != stored {
			t.Fatalf("expected the stored config back, got %+v", got)
		}
	})

	t.Run("no global row", func(t *testing.T) {
		stored := host(true)
		if got := resolveFail2ban(nil, stored); got != stored {
			t.Fatalf("expected the stored config back, got %+v", got)
		}
	})

	t.Run("permanent global ban", func(t *testing.T) {
		g := *global
		g.BanTime = 0
		if got := resolveFail2ban(&g, host(true)); got.BanTime != 0 {
			t.Fatalf("expected permanent (0), got %d", got.BanTime)
		}
	})
}
