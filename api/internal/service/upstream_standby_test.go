package service

import (
	"testing"

	"nginx-proxy-guard/internal/model"
)

func TestStandbyServersNginxTakes(t *testing.T) {
	server := func(standby bool) model.CreateUpstreamServerRequest {
		return model.CreateUpstreamServerRequest{Address: "192.0.2.10", Port: 80, IsBackup: standby}
	}
	for _, c := range []struct {
		method  string
		standby []bool
		ok      bool
	}{
		{"round_robin", []bool{false, true}, true},
		{"least_conn", []bool{false, true}, true},
		{"", []bool{false, true}, true},
		{"sticky_cookie", []bool{false, true}, true},
		{"ip_hash", []bool{false, false}, true},
		{"ip_hash", []bool{false, true}, false},
		{"random", []bool{false, true}, false},
		{"round_robin", []bool{true, true}, false},
		{"round_robin", nil, true},
	} {
		req := &model.CreateUpstreamRequest{LoadBalance: c.method}
		for _, standby := range c.standby {
			req.Servers = append(req.Servers, server(standby))
		}
		if err := checkStandbyServers(req); (err == nil) != c.ok {
			t.Errorf("%q with standby %v: %v", c.method, c.standby, err)
		}
	}
}
