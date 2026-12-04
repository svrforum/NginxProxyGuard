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

			f2b.RecordUnattributedFailure(context.Background(), ip, "scan.example.net", "GET", "/", 444)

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

	f2b.RecordUnattributedFailure(context.Background(), ip, "scan.example.net", "GET", "/", 444)
	f2b.cleanupOldEvents()

	if got := len(f2b.ipEvents[globalJailKey][ip]); got != 1 {
		t.Fatalf("%d failures left after cleanup, want 1", got)
	}
}

// Requests with no host are counted only when the operator opted in, and then
// only the ones nginx could not read as HTTP (#411). An empty request line is
// what a monitor that only opens a connection leaves, and a readable one with
// no Host (HTTP/1.0) may be a real client.
func TestGlobalJailBinaryRequestsWithoutHost(t *testing.T) {
	const tlsHello = `\x16\x03\x01\x02\x00\x01\x00\x01\xFC\x03\x03`
	for _, tc := range []struct {
		name   string
		optIn  bool
		host   string
		method string
		want   int
	}{
		{"binary, opted in", true, "_", tlsHello, 1},
		{"raw control bytes, opted in", true, "", "\x16\x03\x01", 1},
		{"binary, not opted in", false, "_", tlsHello, 0},
		{"empty request line", true, "_", "", 0},
		{"dash request line", true, "-", "-", 0},
		{"readable method with no Host", true, "_", "GET", 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			const ip = "198.51.100.9"
			f2b := NewFail2banService(nil, nil, nil, nil, nil, nil, nil)
			f2b.globalConfig = &model.GlobalFail2banConfig{
				Enabled: true, MaxRetries: 1000, FindTime: 600, FailCodes: "400", Action: "log",
				NoProxyConfirmed: true, CountBinaryRequests: tc.optIn,
			}
			f2b.RecordUnattributedFailure(context.Background(), ip, tc.host, tc.method, "-", 400)
			if got := len(f2b.ipEvents[globalJailKey][ip]); got != tc.want {
				t.Fatalf("counted %d, want %d", got, tc.want)
			}
		})
	}
}
