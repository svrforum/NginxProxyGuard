package service

import "nginx-proxy-guard/internal/model"

// resolveFail2ban returns the config a host's jail runs with. A host that
// follows the global settings takes max retries, find time and ban time from
// them, whether or not the global jail itself is switched on: that switch
// starts the jail for traffic matching no host, and should not also decide
// what the hosts use. Fail codes and action stay the host's own (see
// model.Fail2banConfig.UseGlobal). The stored config is never modified.
func resolveFail2ban(global *model.GlobalFail2banConfig, host *model.Fail2banConfig) *model.Fail2banConfig {
	if host == nil || !host.UseGlobal || global == nil {
		return host
	}
	resolved := *host
	resolved.MaxRetries = global.MaxRetries
	resolved.FindTime = global.FindTime
	resolved.BanTime = global.BanTime
	return &resolved
}
