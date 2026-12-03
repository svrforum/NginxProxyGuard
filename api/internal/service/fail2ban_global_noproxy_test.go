package service

import (
	"context"
	"testing"

	"nginx-proxy-guard/internal/model"
)

// With Trusted Proxies empty the global jail counts only when the operator has
// confirmed that nothing sits in front of NPG (#415). Before, the confirmation
// let the jail be switched on, but it then counted nothing.
func TestGlobalJailWithoutTrustedProxies(t *testing.T) {
	const ip = "198.51.100.7"
	for _, tc := range []struct {
		name      string
		confirmed bool
		trusted   []string
		want      int
	}{
		{"confirmed no proxy counts", true, nil, 1},
		{"unconfirmed stays inert", false, nil, 0},
		{"trusted proxies set counts", false, []string{"192.0.2.0/24"}, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f2b := NewFail2banService(nil, nil, nil, nil, nil, nil, nil)
			f2b.globalConfig = &model.GlobalFail2banConfig{
				Enabled: true, MaxRetries: 1000, FindTime: 600, FailCodes: "444", Action: "log",
				NoProxyConfirmed: tc.confirmed,
			}
			f2b.trustedProxyCIDRs = tc.trusted

			f2b.RecordUnattributedFailure(context.Background(), ip, "scan.example.net", "/", 444)

			if got := len(f2b.ipEvents[globalJailKey][ip]); got != tc.want {
				t.Fatalf("counted %d failures, want %d", got, tc.want)
			}
		})
	}
}

// The global jail's counts survive the per-minute cleanup while inside
// find_time. They used to be dropped every tick, because the cleanup looked
// the jail up among the hosts and found nothing.
func TestGlobalJailCountsSurviveCleanup(t *testing.T) {
	const ip = "198.51.100.8"
	f2b := NewFail2banService(nil, nil, nil, nil, nil, nil, nil)
	f2b.globalConfig = &model.GlobalFail2banConfig{
		Enabled: true, MaxRetries: 1000, FindTime: 600, FailCodes: "444", Action: "log",
		NoProxyConfirmed: true,
	}

	f2b.RecordUnattributedFailure(context.Background(), ip, "scan.example.net", "/", 444)
	f2b.cleanupOldEvents()

	if got := len(f2b.ipEvents[globalJailKey][ip]); got != 1 {
		t.Fatalf("%d failures left after cleanup, want 1", got)
	}
}
