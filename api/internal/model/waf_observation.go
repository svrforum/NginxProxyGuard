package model

import (
	"slices"
	"time"
)

// WAFObservation is what the WAF of one host met in the last seven days.
type WAFObservation struct {
	// WouldBlock are the requests a host that only logs would have blocked.
	WouldBlock int        `json:"would_block"`
	Matched    int        `json:"matched"` // requests with at least one rule
	LastSeen   *time.Time `json:"last_seen,omitempty"`
}

// Verdicts about a group of requests that would have been blocked. They are for
// sorting: nothing is ever allowed because of one.
const (
	ObservedNormal = "normal" // looks like ordinary use
	ObservedUnsure = "unsure"
	ObservedAttack = "attack"
)

// Reasons of a verdict.
const (
	ReasonAnswered     = "answered"      // the site answered these requests normally
	ReasonRefused      = "refused"       // the site refused them itself
	ReasonUnknown      = "unknown_paths" // the site does not know these addresses
	ReasonFromHome     = "from_home"     // from the home network
	ReasonProtocol     = "protocol"      // a rule about the form of a request, not about an attack
	ReasonSeveralDays  = "several_days"
	ReasonScanner      = "scanner"
	ReasonManyFindings = "many_findings" // its visitors tripped many different rules or addresses
)

type WAFObservedRule struct {
	RuleID  int64  `json:"rule_id"`
	Message string `json:"message"`
}

// WAFObservationGroup are requests that look alike: the same first rule, the
// same part of the request, the same first part of the address.
type WAFObservationGroup struct {
	Rules    []WAFObservedRule `json:"rules"` // every rule of the examples, not only the first
	Attack   string            `json:"attack_type,omitempty"`
	Target   string            `json:"target,omitempty"` // ARGS:content
	Path     string            `json:"path"`             // the most frequent one
	Paths    int               `json:"paths"`
	Methods  []string          `json:"methods"`
	Requests int               `json:"requests"`
	Clients  int               `json:"clients"`
	Days     int               `json:"days"`
	Accepted int               `json:"accepted"` // answered with 2xx or 3xx
	Unknown  int               `json:"unknown"`  // 400, 404, 405, 410
	Refused  int               `json:"refused"`  // 401, 403, 429: would not have got through anyway
	FromHome int               `json:"from_home"`
	Verdict  string            `json:"verdict"`
	Reasons  []string          `json:"reasons"`
	// Allowed: exceptions made since cover all its rules.
	Allowed bool `json:"allowed"`
	// Offer is the smallest exception that lets these requests through, nil
	// when none should be made: Body then says that they could not be read.
	Offer *WAFExceptionOffer `json:"offer,omitempty"`
	Body  bool               `json:"unreadable_body,omitempty"`
	LogID string             `json:"log_id"`
	LogAt time.Time          `json:"log_created_at"`

	Segment string `json:"-"`
}

type WAFExceptionOffer struct {
	RuleIDs    []int64 `json:"rule_ids"`
	ScopeType  string  `json:"scope_type"`
	ScopeValue string  `json:"scope_value"`
}

// WAFHostObservation is the page a decision to block is made on.
type WAFHostObservation struct {
	WAFObservation
	RefusedAnyway int                   `json:"refused_anyway"`
	Since         *time.Time            `json:"since,omitempty"` // counted from here, at most seven days back
	Groups        []WAFObservationGroup `json:"groups"`
	TooMany       bool                  `json:"too_many,omitempty"` // counted, but too many to sort in time
	MoreGroups    int                   `json:"more_groups,omitempty"` // smaller groups left out of groups; their requests are counted
	// What else would start with blocking.
	AutoBan *WAFObservationAutoBan `json:"auto_ban,omitempty"`
	// AutoBanHidden: whether automatic bans are on is not for this caller to see.
	AutoBanHidden bool `json:"auto_ban_hidden,omitempty"`
	Fail2ban   bool                   `json:"fail2ban"`
	OneAddress string                 `json:"one_address,omitempty"` // nearly all visitors come from it: a proxy in front NPG does not know of
}

// WAFObservationAutoBan is set when automatic bans are on: a host that only logs
// never causes one, a host that blocks does, and a ban counts on every host.
type WAFObservationAutoBan struct {
	Addresses int  `json:"addresses"` // at least so many would have been banned
	FromHome  bool `json:"from_home"` // one of them is in the home network
}

// protocolRule reports the rules about the form of a request. Ordinary apps
// break them: WebDAV methods, uploads, large bodies.
func protocolRule(id int64) bool {
	return id == 911100 || id/1000 == 920 || id/1000 == 922 || unreadableBody(id)
}

// unreadableBody reports the rules that refuse a body ModSecurity could not
// parse. No exception is offered for them: they are the only thing between such
// a body and the backend.
func unreadableBody(id int64) bool { return id == 200002 || id == 200007 }

// Judge sorts a group. allPrivate: every visitor of the host has a private
// address, so being from home says nothing. spread: how many groups the
// addresses of this one are in.
func (g *WAFObservationGroup) Judge(allPrivate bool, spread int) {
	first := int64(0)
	if len(g.Rules) > 0 {
		first = g.Rules[0].RuleID
	}
	share := func(n int) bool { return g.Requests > 0 && n*10 >= g.Requests*8 } // four in five
	why := []string{} // sent as a list even when nothing applies (#455)
	note := func(on bool, reason string) bool {
		if on {
			why = append(why, reason)
		}
		return on
	}
	scanner := note(first/1000 == 913, ReasonScanner)
	many := note(spread >= 5, ReasonManyFindings)
	turned := note(share(g.Refused), ReasonRefused)
	lost := !turned && note(share(g.Unknown), ReasonUnknown)
	if scanner || many || turned || lost {
		g.Verdict, g.Reasons = ObservedAttack, why
		return
	}
	answered := note(share(g.Accepted), ReasonAnswered)
	protocol := note(slices.ContainsFunc(g.Rules, func(r WAFObservedRule) bool { return protocolRule(r.RuleID) }), ReasonProtocol)
	home := !allPrivate && note(g.FromHome*2 >= g.Requests && g.FromHome > 0, ReasonFromHome)
	days := note(g.Days >= 2 && len(g.Rules) <= 3, ReasonSeveralDays)
	g.Verdict, g.Reasons = ObservedUnsure, why
	if answered && (protocol || home || days) {
		g.Verdict = ObservedNormal
	}
}
