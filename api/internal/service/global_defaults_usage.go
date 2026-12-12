package service

import (
	"context"

	"nginx-proxy-guard/internal/model"
	"nginx-proxy-guard/internal/repository"
)

// globalDefaultsUsageReader is the part of ProxyHostRepository the counts read.
type globalDefaultsUsageReader interface {
	ListHostWAFFlags(ctx context.Context) ([]model.ProxyHost, error)
	ListHostToggles(ctx context.Context, table string) ([]*repository.HostToggle, error)
	ListHostCloudProviderSettings(ctx context.Context) ([]*repository.CloudProviderBlockingSettings, error)
}

// GlobalDefaultsUsage counts, for each global security default, the proxy
// hosts that follow it, run their own settings, or turned it off for
// themselves. Each host is classified by the mode function its resolver
// branches on (global_default_mode.go), so these numbers describe the config
// the hosts are generated with. One query per feature.
func (s *SecurityService) GlobalDefaultsUsage(ctx context.Context) (*model.GlobalDefaultsUsage, error) {
	return countGlobalDefaultsUsage(ctx, s.proxyHostRepo)
}

func countGlobalDefaultsUsage(ctx context.Context, r globalDefaultsUsageReader) (*model.GlobalDefaultsUsage, error) {
	var u model.GlobalDefaultsUsage

	hosts, err := r.ListHostWAFFlags(ctx)
	if err != nil {
		return nil, err
	}
	u.TotalHosts = len(hosts)
	for i := range hosts {
		countMode(&u.WAF, wafMode(&hosts[i]))
	}

	toggles := []struct {
		table string
		usage *model.GlobalDefaultUsage
		mode  func(*repository.HostToggle) globalDefaultMode
	}{
		{"geo_restrictions", &u.Geo, func(t *repository.HostToggle) globalDefaultMode {
			if t == nil {
				return geoMode(nil)
			}
			return geoMode(&model.GeoRestriction{Enabled: t.Enabled, DisableGlobal: t.DisableGlobal})
		}},
		{"bot_filters", &u.BotFilter, func(t *repository.HostToggle) globalDefaultMode {
			if t == nil {
				return botFilterMode(nil)
			}
			return botFilterMode(&model.BotFilter{Enabled: t.Enabled, DisableGlobal: t.DisableGlobal})
		}},
		{"rate_limits", &u.RateLimit, func(t *repository.HostToggle) globalDefaultMode {
			if t == nil {
				return rateLimitMode(nil)
			}
			return rateLimitMode(&model.RateLimit{Enabled: t.Enabled, DisableGlobal: t.DisableGlobal})
		}},
		{"security_headers", &u.SecurityHeaders, func(t *repository.HostToggle) globalDefaultMode {
			if t == nil {
				return securityHeadersMode(nil)
			}
			return securityHeadersMode(&model.SecurityHeaders{Enabled: t.Enabled, DisableGlobal: t.DisableGlobal})
		}},
	}
	for _, f := range toggles {
		rows, err := r.ListHostToggles(ctx, f.table)
		if err != nil {
			return nil, err
		}
		for _, t := range rows {
			countMode(f.usage, f.mode(t))
		}
	}

	cloud, err := r.ListHostCloudProviderSettings(ctx)
	if err != nil {
		return nil, err
	}
	for _, c := range cloud {
		countMode(&u.CloudProviders, cloudProvidersMode(c))
	}
	return &u, nil
}

func countMode(u *model.GlobalDefaultUsage, m globalDefaultMode) {
	switch m {
	case modeOverride:
		u.Override++
	case modeDisable:
		u.Disable++
	default:
		u.Inherit++
	}
}
