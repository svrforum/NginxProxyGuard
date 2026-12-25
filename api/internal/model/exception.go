package model

import "time"

// The kinds of exception GET /exceptions lists: who may pass, and what is not
// looked at. Each has its own storage and its own page; this is a reading of
// all of them.
const (
	ExceptionTrusted      = "trusted"       // an address let in on every host
	ExceptionPriority     = "priority"      // an address let in on one host
	ExceptionCountry      = "country"       // left out of the country rule of all hosts
	ExceptionAccessList   = "access_list"   // an allow entry of an access list
	ExceptionRateLimit    = "rate_limit"    // not counted by a rate limit
	ExceptionPaths        = "paths"         // may open blocked paths
	ExceptionWAFRule      = "waf_rule"      // a WAF rule that is off
	ExceptionExploitRule  = "exploit_rule"  // an exploit rule that is off
	ExceptionExploitPaths = "exploit_paths" // addresses exploit blocking does not look at
	ExceptionBot          = "bot"           // a bot that is let in
	ExceptionSignIn       = "sign_in"       // a path without a sign-in
	ExceptionBlocklist    = "blocklist"     // an entry left out of a blocklist
)

// Why an exception changes nothing at the moment.
const (
	UnusedHostOff    = "host_off"    // the host is off
	UnusedFeatureOff = "feature_off" // what it is an exception from is off
	UnusedNoHost     = "no_host"     // no host uses the list it belongs to
	UnusedIgnored    = "ignored"     // neither an address nor a range: nginx never gets it
)

// Exception is one row of the list. Without a host it applies to all hosts, or
// to the Hosts that use what it belongs to.
type Exception struct {
	Kind   string `json:"kind"`
	Value  string `json:"value,omitempty"`
	IsName bool   `json:"is_name,omitempty"` // a domain name, let in at whatever address it has
	HostID string `json:"host_id,omitempty"`
	Host   string `json:"host,omitempty"`
	Hosts  int    `json:"hosts,omitempty"`
	// What it belongs to: an access list, a blocklist, an exploit rule.
	RefID   string `json:"ref_id,omitempty"`
	RefName string `json:"ref_name,omitempty"`
	// A WAF rule, and where it is off.
	RuleID     string     `json:"rule_id,omitempty"`
	ScopeType  string     `json:"scope_type,omitempty"`
	ScopeValue string     `json:"scope_value,omitempty"`
	Reason     string     `json:"reason,omitempty"`
	By         string     `json:"by,omitempty"`
	At         *time.Time `json:"at,omitempty"`
	Unused     string     `json:"unused,omitempty"`
}

// ExceptionList is the answer of GET /exceptions.
type ExceptionList struct {
	Items []Exception `json:"items"`
	// TrustedSkipWAF: addresses let in on every host are not checked by the WAF either.
	TrustedSkipWAF bool `json:"trusted_skip_waf"`
	// Hidden counts the rows the caller may not see, by the permission they need.
	Hidden map[string]int `json:"hidden"`
}

// NewHostExploitPaths are the addresses exploit blocking leaves alone on every
// host from the start: apps that pass URLs in theirs.
var NewHostExploitPaths = []string{"^/wp-json/", "^/api/v1/challenge/", "^/webapi/"}
