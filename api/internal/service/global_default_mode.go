package service

import (
	"nginx-proxy-guard/internal/model"
	"nginx-proxy-guard/internal/repository"
)

// globalDefaultMode is where one proxy host stands toward a global security
// default (#198): it follows the default, runs its own settings, or has turned
// the feature off for itself. The functions below are the decision each
// resolver branches on, and the usage counts on the global default pages
// (GlobalDefaultsUsage) read the same functions, so the page can never count a
// host differently from how its config is generated.
type globalDefaultMode int

const (
	modeInherit globalDefaultMode = iota
	modeOverride
	modeDisable
)

// The per-host row types share one rule: an enabled row is the host's own
// configuration, a row with disable_global opts out, and a missing row or a
// row that is neither follows the global default.

func geoMode(host *model.GeoRestriction) globalDefaultMode {
	return toggleMode(host != nil, host != nil && host.Enabled, host != nil && host.DisableGlobal)
}

func botFilterMode(host *model.BotFilter) globalDefaultMode {
	return toggleMode(host != nil, host != nil && host.Enabled, host != nil && host.DisableGlobal)
}

func rateLimitMode(host *model.RateLimit) globalDefaultMode {
	return toggleMode(host != nil, host != nil && host.Enabled, host != nil && host.DisableGlobal)
}

func securityHeadersMode(host *model.SecurityHeaders) globalDefaultMode {
	return toggleMode(host != nil, host != nil && host.Enabled, host != nil && host.DisableGlobal)
}

func toggleMode(hasRow, enabled, disableGlobal bool) globalDefaultMode {
	switch {
	case hasRow && enabled:
		return modeOverride
	case hasRow && disableGlobal:
		return modeDisable
	default:
		return modeInherit
	}
}

// cloudProvidersMode: cloud blocking has no enabled flag. A host blocking any
// provider runs its own list, even with cloud_disable_global also set.
func cloudProvidersMode(host *repository.CloudProviderBlockingSettings) globalDefaultMode {
	switch {
	case host != nil && len(host.BlockedProviders) > 0:
		return modeOverride
	case host != nil && host.CloudDisableGlobal:
		return modeDisable
	default:
		return modeInherit
	}
}

// wafMode: model.ResolveWAF applies the global default exactly when
// waf_use_global is set; otherwise the host's own waf_enabled decides, which
// the host form shows as "override" (on) or "disable" (off).
func wafMode(host *model.ProxyHost) globalDefaultMode {
	switch {
	case host.WAFUseGlobal:
		return modeInherit
	case host.WAFEnabled:
		return modeOverride
	default:
		return modeDisable
	}
}
