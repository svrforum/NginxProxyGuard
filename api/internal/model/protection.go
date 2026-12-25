package model

import (
	"fmt"
	"sort"
	"time"

	"github.com/google/uuid"
)

// A level of protection is a name for values NPG stores anyway: exploit
// blocking and the WAF of a web host. Nothing is stored under the name, so an
// older version runs the same values, and a script that sets the values itself
// gets the level that goes with them.
const (
	ProtectionOff     = "off"     // neither
	ProtectionMinimal = "minimal" // exploit blocking only
	ProtectionNormal  = "normal"  // and the WAF at sensitivity 1, score 5
	ProtectionStrong  = "strong"  // and the WAF at sensitivity 2, score 5
	ProtectionCustom  = "custom"  // any other mix

	WAFStateOff      = "off"
	WAFStateLogOnly  = "log_only"
	WAFStateBlocking = "blocking"

	ProtectionFromDefault = "default" // the WAF follows the default for all hosts
	ProtectionFromHost    = "host"
)

// These values are fixed for good. If another "normal" is ever wanted, new
// hosts get the new values and the table takes both: a release never changes
// what a host runs by changing what a name means.
var protectionLevels = []struct {
	name               string
	sensitivity, score int
}{
	{ProtectionNormal, 1, 5},
	{ProtectionStrong, 2, 5},
}

// HostProtection is how a web host is checked for attacks, as nginx runs it.
type HostProtection struct {
	Level string `json:"level"`
	WAF   string `json:"waf"`
	// Sensitivity (paranoia level) and score (anomaly threshold) nginx gets;
	// left out while the WAF is off.
	Sensitivity   int    `json:"sensitivity,omitempty"`
	Score         int    `json:"score,omitempty"`
	BlockExploits bool   `json:"block_exploits"`
	Source        string `json:"source"`
	// Since is when the WAF of this host began to run with these values.
	Since *time.Time `json:"since,omitempty"`
}

// RunningWAF is the state, sensitivity and score nginx gets for a host whose
// WAF columns are already resolved (ResolveWAF): it logs only for the exact text
// "detection" and blocks for anything else a script may have stored, and numbers
// out of range become 1 and 5. The config generator does the same;
// TestProtectionMatchesTheGeneratedConfig holds the two together.
func RunningWAF(resolved *ProxyHost) (state string, sensitivity, score int) {
	if !resolved.WAFEnabled {
		return WAFStateOff, 0, 0
	}
	state, sensitivity, score = WAFStateBlocking, resolved.WAFParanoiaLevel, resolved.WAFAnomalyThreshold
	if resolved.WAFMode == "detection" {
		state = WAFStateLogOnly
	}
	if sensitivity < 1 || sensitivity > 4 {
		sensitivity = 1
	}
	if score < 1 {
		score = 5
	}
	return state, sensitivity, score
}

// ProtectionOf names the protection of a host. TCP/UDP hosts have none: nil.
func ProtectionOf(global *GlobalWAF, host *ProxyHost) *HostProtection {
	if host == nil || host.IsStream() {
		return nil
	}
	p := &HostProtection{BlockExploits: host.BlockExploits, Source: ProtectionFromHost, Level: ProtectionCustom}
	if host.WAFUseGlobal {
		p.Source = ProtectionFromDefault
	}
	p.WAF, p.Sensitivity, p.Score = RunningWAF(ResolveWAF(global, host))
	switch {
	case p.WAF == WAFStateOff && !p.BlockExploits:
		p.Level = ProtectionOff
	case p.WAF == WAFStateOff:
		p.Level = ProtectionMinimal
	case p.BlockExploits:
		for _, l := range protectionLevels {
			if p.Sensitivity == l.sensitivity && p.Score == l.score {
				p.Level = l.name
			}
		}
	}
	return p
}

// StoredProtection are the columns a level is a name for. The JSON names are
// those of the host, so an answer can be sent back as it is to undo a change.
type StoredProtection struct {
	BlockExploits       bool   `json:"block_exploits"`
	WAFUseGlobal        bool   `json:"waf_use_global"`
	WAFEnabled          bool   `json:"waf_enabled"`
	WAFMode             string `json:"waf_mode"`
	WAFParanoiaLevel    int    `json:"waf_paranoia_level"`
	WAFAnomalyThreshold int    `json:"waf_anomaly_threshold"`
}

func StoredProtectionOf(h *ProxyHost) StoredProtection {
	return StoredProtection{h.BlockExploits, h.WAFUseGlobal, h.WAFEnabled, h.WAFMode, h.WAFParanoiaLevel, h.WAFAnomalyThreshold}
}

// With returns the host as it is with other values.
func (v StoredProtection) With(h *ProxyHost) *ProxyHost {
	c := *h
	c.BlockExploits, c.WAFUseGlobal, c.WAFEnabled = v.BlockExploits, v.WAFUseGlobal, v.WAFEnabled
	c.WAFMode, c.WAFParanoiaLevel, c.WAFAnomalyThreshold = v.WAFMode, v.WAFParanoiaLevel, v.WAFAnomalyThreshold
	return &c
}

// ValuesOfProtection returns the values a level stands for. ok is false for a
// name that stands for none (custom, or an unknown one). The levels without a
// WAF carry the numbers of a new host, for the day somebody switches it on.
func ValuesOfProtection(level, wafState string) (v StoredProtection, ok bool) {
	v = StoredProtection{WAFMode: "detection", WAFParanoiaLevel: 1, WAFAnomalyThreshold: 5}
	if wafState == WAFStateBlocking {
		v.WAFMode = "blocking"
	}
	switch level {
	case ProtectionOff:
		return v, true
	case ProtectionMinimal:
		v.BlockExploits = true
		return v, true
	}
	for _, l := range protectionLevels {
		if l.name == level {
			v.BlockExploits, v.WAFEnabled, v.WAFParanoiaLevel, v.WAFAnomalyThreshold = true, true, l.sensitivity, l.score
			return v, true
		}
	}
	return StoredProtection{}, false
}

// ChangeProtectionRequest changes the protection of web hosts, all or none of
// them. One of UseDefault, Level and Values says how; WAF alone switches between
// logging and blocking and keeps the rest.
type ChangeProtectionRequest struct {
	HostIDs []string `json:"host_ids,omitempty"`
	// UseDefault lets the WAF of the hosts follow the default for all hosts.
	UseDefault bool `json:"use_default,omitempty"`
	// Level is off, minimal, normal or strong, for these hosts only.
	Level string `json:"level,omitempty"`
	// WAF is log_only or blocking. Empty: a host that blocks now goes on
	// blocking unless the level is stricter than what it runs, and every other
	// host only logs at first.
	WAF string `json:"waf,omitempty"`
	// BlockExploits also switches exploit blocking on with UseDefault, which
	// leaves it alone otherwise: there is no default for it.
	BlockExploits bool `json:"block_exploits,omitempty"`
	// Values are the stored values by host id, as an earlier answer gave them:
	// this undoes a change.
	Values map[string]StoredProtection `json:"values,omitempty"`
	// Expected go with values: what the hosts have to have now. One that has
	// something else was changed since and stays as it is.
	Expected map[string]StoredProtection `json:"expected,omitempty"`
	// DryRun answers what would change and changes nothing.
	DryRun bool `json:"dry_run,omitempty"`
}

// Notes of a change: what an operator would want to know before.
const (
	NoteStopsBlocking  = "stops_blocking"    // the WAF blocks now and would only log, or be off
	NoteStartsBlocking = "starts_blocking"   // the WAF only logs now and would block
	NoteBlocksUnseen   = "blocks_unseen"     // the WAF is off now and would block without having logged first
	NoteExploitsOff    = "exploits_off"      // exploit blocking is on now and would be off
	NoteExploitsStay   = "exploits_stay_off" // it is off and the change leaves it off
	NoteHoldsUploads   = "holds_uploads"     // uploads go straight to the backend now; with the WAF they are received first
)

type ProtectionChange struct {
	ID      string          `json:"id"`
	Name    string          `json:"name"`
	Enabled bool            `json:"enabled"`
	Before  *HostProtection `json:"before"`
	After   *HostProtection `json:"after"`
	// Stored is what the host had and Written what it has now: sent back as
	// values and expected they undo the change.
	Stored  StoredProtection `json:"stored"`
	Written StoredProtection `json:"written"`
	Notes  []string         `json:"notes,omitempty"`
}

// Reasons a host was left out of a change.
const (
	SkippedStream    = "stream"    // TCP/UDP hosts have no protection level
	SkippedMissing   = "missing"   // deleted in the meantime
	SkippedUnchanged = "unchanged" // has these values already
	SkippedChanged   = "changed"   // somebody else changed it in the meantime
)

type ProtectionSkip struct {
	ID     string `json:"id"`
	Name   string `json:"name,omitempty"`
	Reason string `json:"reason"`
}

type ChangeProtectionResponse struct {
	Changes []ProtectionChange `json:"changes"`
	Skipped []ProtectionSkip   `json:"skipped"`
}

// MaxProtectionHosts bounds one change.
const MaxProtectionHosts = 1000

// Validate checks a change and returns the hosts it names, each once.
func (r *ChangeProtectionRequest) Validate() ([]string, error) {
	ways := 0
	for _, used := range []bool{r.UseDefault, r.Level != "", len(r.Values) > 0} {
		if used {
			ways++
		}
	}
	if ways > 1 || ways == 0 && r.WAF == "" {
		return nil, fmt.Errorf("%w: give one of use_default, level and values, or waf alone", ErrInvalidInput)
	}
	if r.Level != "" {
		if _, ok := ValuesOfProtection(r.Level, WAFStateLogOnly); !ok {
			return nil, fmt.Errorf("%w: level must be off, minimal, normal or strong", ErrInvalidInput)
		}
	}
	if r.WAF != "" && r.WAF != WAFStateLogOnly && r.WAF != WAFStateBlocking {
		return nil, fmt.Errorf("%w: waf must be log_only or blocking", ErrInvalidInput)
	}
	if len(r.Expected) > 0 && len(r.Values) == 0 {
		return nil, fmt.Errorf("%w: expected goes with values", ErrInvalidInput)
	}
	ids := r.HostIDs
	if len(r.Values) > 0 {
		if len(ids) > 0 {
			return nil, fmt.Errorf("%w: values name their hosts themselves", ErrInvalidInput)
		}
		for id, v := range r.Values {
			// What nginx makes of odd values is settled (RunningWAF); the
			// columns only take numbers in this range.
			if len(v.WAFMode) > 20 || v.WAFParanoiaLevel < 1 || v.WAFParanoiaLevel > 4 || v.WAFAnomalyThreshold < 1 || v.WAFAnomalyThreshold > 100 {
				return nil, fmt.Errorf("%w: these are not values a host had", ErrInvalidInput)
			}
			ids = append(ids, id)
		}
		sort.Strings(ids)
	}
	seen := make(map[string]bool, len(ids))
	var out []string
	for _, id := range ids {
		if _, err := uuid.Parse(id); err != nil {
			return nil, fmt.Errorf("%w: host_ids must be ids of hosts", ErrInvalidInput)
		}
		if !seen[id] {
			seen[id] = true
			out = append(out, id)
		}
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("%w: host_ids is required", ErrInvalidInput)
	}
	if len(out) > MaxProtectionHosts {
		return nil, fmt.Errorf("%w: at most %d hosts at once", ErrInvalidInput, MaxProtectionHosts)
	}
	return out, nil
}

// ChangedSince reports whether a host no longer has the values an undo expects.
func (r *ChangeProtectionRequest) ChangedSince(h *ProxyHost) bool {
	expected, ok := r.Expected[h.ID]
	return ok && expected != StoredProtectionOf(h)
}

// SameWAF reports whether the WAF runs the same way, wherever its values come from.
func (p *HostProtection) SameWAF(other *HostProtection) bool {
	return p != nil && other != nil && p.WAF == other.WAF && p.Sensitivity == other.Sensitivity && p.Score == other.Score
}

// PlanProtection says what a change does to one host. ok is false when it does
// nothing. holdsUploads: the host passes uploads straight on while the WAF is off.
func (r *ChangeProtectionRequest) PlanProtection(global *GlobalWAF, h *ProxyHost, holdsUploads bool) (c ProtectionChange, to StoredProtection, ok bool) {
	from := StoredProtectionOf(h)
	before := ProtectionOf(global, h)
	switch {
	case len(r.Values) > 0:
		to = r.Values[h.ID]
	case !r.UseDefault && r.Level == "":
		// Only logging or blocking: a host that follows the default goes on with
		// the same values on its own. There is nothing to switch without a WAF.
		if before.WAF == WAFStateOff || before.WAF == r.WAF {
			return c, from, false
		}
		to = StoredProtection{BlockExploits: from.BlockExploits, WAFEnabled: true, WAFMode: "detection", WAFParanoiaLevel: before.Sensitivity, WAFAnomalyThreshold: before.Score}
		if r.WAF == WAFStateBlocking {
			to.WAFMode = "blocking"
		}
	case r.UseDefault:
		to = from
		to.WAFUseGlobal = true
		to.BlockExploits = from.BlockExploits || r.BlockExploits
	default:
		state := r.WAF
		to, _ = ValuesOfProtection(r.Level, WAFStateBlocking)
		if state == "" {
			state = WAFStateLogOnly
			if to.WAFEnabled && before.WAF == WAFStateBlocking && to.WAFParanoiaLevel <= before.Sensitivity && to.WAFAnomalyThreshold >= before.Score {
				state = WAFStateBlocking
			}
		}
		to, _ = ValuesOfProtection(r.Level, state)
	}
	if to == from {
		return c, to, false
	}
	after := ProtectionOf(global, to.With(h))
	c = ProtectionChange{ID: h.ID, Enabled: h.Enabled, Before: before, After: after, Stored: from, Written: to}
	if len(h.DomainNames) > 0 {
		c.Name = h.DomainNames[0]
	}
	note := func(on bool, code string) {
		if on {
			c.Notes = append(c.Notes, code)
		}
	}
	blocks := after.WAF == WAFStateBlocking
	note(before.WAF == WAFStateBlocking && !blocks, NoteStopsBlocking)
	note(before.WAF == WAFStateLogOnly && blocks, NoteStartsBlocking)
	note(before.WAF == WAFStateOff && blocks, NoteBlocksUnseen)
	note(before.BlockExploits && !after.BlockExploits, NoteExploitsOff)
	note(r.UseDefault && !after.BlockExploits, NoteExploitsStay)
	note(holdsUploads && before.WAF == WAFStateOff && after.WAF != WAFStateOff, NoteHoldsUploads)
	return c, to, true
}

// States of one protection of a host in the overview.
const (
	StateOn         = "on"          // the host's own settings
	StateOff        = "off"         // off on this host, whatever the default says
	StateDefaultOn  = "default_on"  // follows the default for all hosts, which is on
	StateDefaultOff = "default_off" // follows the default for all hosts, which is off
	StateDefault    = "default"     // follows a default the caller may not read
)

// ProtectionOverview is what every host is protected with, and the defaults
// they follow or do not.
type ProtectionOverview struct {
	// Default is the attack check of a host that follows; exploit blocking has
	// no default for all hosts.
	Default  *HostProtection          `json:"default,omitempty"`
	Defaults map[string]bool          `json:"defaults,omitempty"` // country, cloud, bots, rate_limit, headers: is the default on
	Hosts    []ProtectionOverviewHost `json:"hosts"`
}

// ProtectionHidden is the level of a host that follows a default the caller may
// not read. What its WAF does, block or log, is told all the same.
const ProtectionHidden = "default"

// WithoutDefault returns p without what only the default for all hosts says.
func (p *HostProtection) WithoutDefault() *HostProtection {
	if p == nil || p.Source != ProtectionFromDefault || p.WAF == WAFStateOff {
		return p
	}
	return &HostProtection{Level: ProtectionHidden, WAF: p.WAF, BlockExploits: p.BlockExploits, Source: p.Source}
}

// WithoutDefaults leaves out what the defaults for all hosts are, for a caller
// who may read the hosts and not the WAF: their own pages are closed to them.
func (o *ProtectionOverview) WithoutDefaults() {
	o.Default, o.Defaults = nil, nil
	for i := range o.Hosts {
		o.Hosts[i].Protection = o.Hosts[i].Protection.WithoutDefault()
		for kind, state := range o.Hosts[i].States {
			if state == StateDefaultOn || state == StateDefaultOff {
				o.Hosts[i].States[kind] = StateDefault
			}
		}
	}
}

type ProtectionOverviewHost struct {
	ID           string          `json:"id"`
	Name         string          `json:"name"`
	Enabled      bool            `json:"enabled"`
	ProxyType    string          `json:"proxy_type"`
	ConfigStatus string          `json:"config_status,omitempty"`
	Tags         []string        `json:"tags"`
	Protection   *HostProtection `json:"protection,omitempty"` // none for TCP/UDP
	// States of country, cloud, bots, rate_limit, headers, fail2ban, sign_in and
	// access_list; the last three have no default. None for TCP/UDP hosts: only
	// bans apply to them.
	States map[string]string `json:"states,omitempty"`
}

// ProtectionFilters are the values ?protection= takes: a level, or what the WAF
// does.
var ProtectionFilters = []string{ProtectionOff, ProtectionMinimal, ProtectionNormal, ProtectionStrong, ProtectionCustom, WAFStateLogOnly, WAFStateBlocking}

// Matches reports whether a host is of a kind in ProtectionFilters.
func (p *HostProtection) Matches(filter string) bool {
	return p != nil && (p.Level == filter || p.WAF == filter && filter != WAFStateOff)
}
