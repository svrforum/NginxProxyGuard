package model

import "time"

// What a check says would happen to a request from the address.
const (
	BlockVerdictBlocks     = "blocks"
	BlockVerdictChallenges = "challenges" // the visitor gets a CAPTCHA page
	BlockVerdictLogin      = "login"      // a username and password is asked for
)

// BlockCheck is one setting that stops an address at a host. The fields after
// Verdict say what matched; which are set depends on Kind.
type BlockCheck struct {
	Kind    string `json:"kind"` // a block_reason of the logs, or host_disabled / maintenance / login
	Verdict string `json:"verdict"`

	BanID     string     `json:"ban_id,omitempty"`
	BanGlobal bool       `json:"ban_global,omitempty"`
	Reason    string     `json:"reason,omitempty"`
	ExpiresAt *time.Time `json:"expires_at,omitempty"`

	SourceID   string `json:"source_id,omitempty"`   // the subscription or access list
	SourceName string `json:"source_name,omitempty"` // its name
	Matched    string `json:"matched,omitempty"`     // the entry, range, rule or country code
	Mode       string `json:"mode,omitempty"`        // geo: whitelist or blacklist
}

// BlockRecord is what was really blocked for an address at a host lately.
type BlockRecord struct {
	// waf, unrecorded, filter_subscription_ua (RuleMessage names the list,
	// Target the entry), or a block_reason.
	Kind        string    `json:"kind"`
	RuleID      int64     `json:"rule_id,omitempty"`
	RuleMessage string    `json:"rule_message,omitempty"`
	// Target is where the WAF rule found it, such as ARGS:content.
	Target string `json:"target,omitempty"`
	// Excepted: the rule has since been switched off for such a request.
	Excepted bool `json:"excepted,omitempty"`
	Count       int       `json:"count"`
	LastSeen    time.Time `json:"last_seen"`
	LastURI     string    `json:"last_uri"` // without the query string
	// The latest log row, to open its detail.
	LogID        string    `json:"log_id"`
	// UserAgent of the latest request, for finding the entry of a list.
	UserAgent string `json:"-"`
	LogCreatedAt time.Time `json:"log_created_at"`
}

// BlockedHost is a domain an address was blocked at lately.
type BlockedHost struct {
	Host     string    `json:"host"`
	Count    int       `json:"count"`
	LastSeen time.Time `json:"last_seen"`
}

// BlockedClient is an address blocked at a host lately.
type BlockedClient struct {
	IP       string    `json:"ip"`
	Count    int       `json:"count"`
	LastSeen time.Time `json:"last_seen"`
}

// BlockCheckResult answers "why is this address blocked at this host".
type BlockCheckResult struct {
	Host      string `json:"host"`
	HostID    string `json:"host_id,omitempty"`
	HostFound bool   `json:"host_found"`
	IP        string `json:"ip,omitempty"`

	CountryCode string `json:"country_code,omitempty"`
	Country     string `json:"country,omitempty"`
	Trusted     bool   `json:"trusted"` // a global trusted IP: passes every check
	// DomainEntries: a domain of a trusted or allow list may let the address
	// in. Those are not looked up here.
	DomainEntries bool `json:"domain_entries"`

	Checks      []BlockCheck    `json:"checks"`
	Recent      []BlockRecord   `json:"recent"`
	Clients     []BlockedClient `json:"clients"` // when no address was given
	Hosts       []BlockedHost   `json:"hosts"`   // when no host was given
	WindowHours int             `json:"window_hours"`
	// LogsHidden: the caller may not read logs, so Recent and Clients are left empty.
	LogsHidden bool `json:"logs_hidden"`
}
