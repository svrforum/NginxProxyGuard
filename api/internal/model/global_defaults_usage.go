package model

// GlobalDefaultUsage counts the proxy hosts in each state toward one global
// security default (#198), as the config generator resolves them.
type GlobalDefaultUsage struct {
	// Inherit: hosts that follow the global default.
	Inherit int `json:"inherit"`
	// Override: hosts that run their own settings instead.
	Override int `json:"override"`
	// Disable: hosts that turned the feature off for themselves.
	Disable int `json:"disable"`
}

// GlobalDefaultsUsage is GET /settings/global-defaults/usage: for each global
// default page, how many proxy hosts it reaches. Every proxy host is counted
// once per feature, so the three numbers of a feature add up to TotalHosts.
// Fail2ban is not here: a host without its own fail2ban row has no jail at
// all rather than following the global one, so it has no "follows" state.
type GlobalDefaultsUsage struct {
	TotalHosts      int                `json:"total_hosts"`
	WAF             GlobalDefaultUsage `json:"waf"`
	Geo             GlobalDefaultUsage `json:"geo"`
	BotFilter       GlobalDefaultUsage `json:"bot_filter"`
	RateLimit       GlobalDefaultUsage `json:"rate_limit"`
	CloudProviders  GlobalDefaultUsage `json:"cloud_providers"`
	SecurityHeaders GlobalDefaultUsage `json:"security_headers"`
}
