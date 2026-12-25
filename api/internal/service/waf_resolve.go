package service

import (
	"context"
	"log"

	"nginx-proxy-guard/internal/model"
)

// resolveWAF collapses the global WAF default and a host's own WAF columns into
// the effective host used for config generation (#198 slice 6). WAF settings are
// read directly off *model.ProxyHost by the config/manager layer, so an
// inheriting host (waf_use_global=true) gets a COPY with its WAF fields
// overwritten by the global values — the original host row is never mutated.
//
//	waf_use_global=false → host's own WAF columns (override, or disable via waf_enabled=false)
//	waf_use_global=true  → global enabled/mode/paranoia/threshold (inherit)
func resolveWAF(global *model.GlobalWAF, host *model.ProxyHost) *model.ProxyHost {
	return model.ResolveWAF(global, host)
}

// setEffectiveWAF fills in each host's WAFEffective for the host list (#369):
// what nginx runs. It logs only for the exact text "detection" and blocks for
// anything else a script may have stored, such as "DetectionOnly". The stored
// columns stay as they are: the edit form reads and saves those.
func setEffectiveWAF(global *model.GlobalWAF, hosts []model.ProxyHost) {
	for i := range hosts {
		r := resolveWAF(global, &hosts[i])
		mode := "blocking"
		if r.WAFMode == "detection" {
			mode = "detection"
		}
		hosts[i].WAFEffective = &model.HostWAFState{Enabled: r.WAFEnabled, Mode: mode}
	}
}

// DescribeProtection fills in what a host is protected with, as nginx runs it.
// Without the default for all hosts it says nothing rather than guess.
func (s *ProxyHostService) DescribeProtection(ctx context.Context, hosts ...*model.ProxyHost) {
	if s.globalWAFRepo == nil || len(hosts) == 0 {
		return
	}
	global, err := s.globalWAFRepo.GetGlobal(ctx)
	if err != nil {
		log.Printf("[ProxyHost] protection: the default for all hosts is unavailable: %v", err)
		return
	}
	var running []string
	for _, h := range hosts {
		if h == nil {
			continue
		}
		if h.Protection = model.ProtectionOf(global, h); h.Protection != nil && h.Protection.WAF != model.WAFStateOff {
			running = append(running, h.ID)
		}
	}
	if len(running) == 0 {
		return
	}
	since, err := s.repo.WAFSince(ctx, running)
	if err != nil {
		log.Printf("[ProxyHost] protection: %v", err)
		return
	}
	for _, h := range hosts {
		if h != nil && h.Protection != nil {
			if t, ok := since[h.ID]; ok {
				h.Protection.Since = &t
			}
		}
	}
}
