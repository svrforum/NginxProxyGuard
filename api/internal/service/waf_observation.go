package service

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"nginx-proxy-guard/internal/model"
	"nginx-proxy-guard/internal/repository"
)

// WAFObservationService tells what a host that only logs would have blocked, so
// that somebody can decide to switch it to blocking. It decides nothing itself.
type WAFObservationService struct {
	repo     *repository.BlockCheckRepository
	hosts    *repository.ProxyHostRepository
	waf      *repository.WAFRepository
	logs     *repository.LogRepository
	limits   *repository.RateLimitRepository
	settings *repository.SystemSettingsRepository
	proxy    *ProxyHostService

	mu     sync.Mutex
	names  map[string]model.WAFObservation // by the name asked for
	readAt time.Time
}

func NewWAFObservationService(repo *repository.BlockCheckRepository, hosts *repository.ProxyHostRepository, waf *repository.WAFRepository, logs *repository.LogRepository, limits *repository.RateLimitRepository, settings *repository.SystemSettingsRepository, proxy *ProxyHostService) *WAFObservationService {
	return &WAFObservationService{repo: repo, hosts: hosts, waf: waf, logs: logs, limits: limits, settings: settings, proxy: proxy}
}

const (
	// The counts of all hosts are read once for everybody who looks within
	// these five minutes: they cover seven days of WAF events.
	observationKept    = 5 * time.Minute
	observationTimeout = 10 * time.Second
	observationDays    = 7 * 24 * time.Hour
)

func (s *WAFObservationService) observed(ctx context.Context) (map[string]model.WAFObservation, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.names != nil && time.Since(s.readAt) < observationKept {
		return s.names, nil
	}
	ctx, cancel := context.WithTimeout(ctx, observationTimeout)
	defer cancel()
	names, err := s.repo.ObservedNames(ctx)
	if err != nil {
		return nil, err
	}
	s.names, s.readAt = names, time.Now()
	return names, nil
}

// namesOf returns, by host id, the names among these that lead to each host: its
// own domains first, a wildcard for the rest, as nginx picks the server.
func namesOf(names map[string]model.WAFObservation, hosts []model.ProxyHost) map[string][]string {
	exact := map[string]string{}
	var wildcards []wildcardHost
	for i := range hosts {
		if hosts[i].IsStream() {
			continue
		}
		for _, d := range hosts[i].DomainNames {
			d = strings.ToLower(d)
			if suffix, ok := strings.CutPrefix(d, "*"); ok {
				wildcards = append(wildcards, wildcardHost{suffix: suffix, hostID: hosts[i].ID})
			} else {
				exact[d] = hosts[i].ID
			}
		}
	}
	out := map[string][]string{}
	for name := range names {
		id := exact[name]
		if id == "" {
			id = matchWildcardHost(name, wildcards)
		}
		if id != "" {
			out[id] = append(out[id], name)
		}
	}
	return out
}

// withOwnNames adds the names a host has itself. The names the log knows are read
// every five minutes: somebody who sends a request and looks would see nothing.
func withOwnNames(seen []string, host *model.ProxyHost) []string {
	for _, d := range host.DomainNames {
		if d = strings.ToLower(d); !strings.HasPrefix(d, "*") && !slices.Contains(seen, d) {
			seen = append(seen, d)
		}
	}
	return seen
}

// Counts returns, by host id, what the WAF met within seven days.
func (s *WAFObservationService) Counts(ctx context.Context) (map[string]model.WAFObservation, error) {
	names, err := s.observed(ctx)
	if err != nil {
		return nil, err
	}
	hosts, err := s.hosts.GetAllEnabled(ctx)
	if err != nil {
		return nil, fmt.Errorf("failed to read the hosts: %w", err)
	}
	out := map[string]model.WAFObservation{}
	for id, list := range namesOf(names, hosts) {
		var sum model.WAFObservation
		for _, name := range list {
			o := names[name]
			sum.WouldBlock += o.WouldBlock
			sum.Matched += o.Matched
			if o.LastSeen != nil && (sum.LastSeen == nil || o.LastSeen.After(*sum.LastSeen)) {
				sum.LastSeen = o.LastSeen
			}
		}
		out[id] = sum
	}
	return out, nil
}

// Host returns what one host would have blocked, sorted into what looks like
// ordinary use and what does not. details: the caller may read the logs, where
// addresses and paths come from. system: the caller may read the system
// settings, where automatic bans are switched on.
func (s *WAFObservationService) Host(ctx context.Context, id string, details, system bool) (*model.WAFHostObservation, error) {
	host, err := s.hosts.GetByID(ctx, id)
	if err != nil {
		return nil, fmt.Errorf("failed to read the host: %w", err)
	}
	if host == nil || host.IsStream() {
		return nil, model.ErrNotFound
	}
	s.proxy.DescribeProtection(ctx, host)
	since := time.Now().Add(-observationDays)
	if p := host.Protection; p != nil && p.Since != nil && p.Since.After(since) {
		since = *p.Since
	}
	out := &model.WAFHostObservation{Since: &since, Groups: []model.WAFObservationGroup{}, AutoBanHidden: !system}
	if jail, err := s.limits.GetFail2banByProxyHostID(ctx, id); err == nil && jail != nil {
		out.Fail2ban = jail.Enabled && strings.Contains(jail.FailCodes, "403")
	}

	names, err := s.observed(ctx)
	if err != nil {
		return nil, err
	}
	all, err := s.hosts.GetAllEnabled(ctx)
	if err != nil {
		return nil, fmt.Errorf("failed to read the hosts: %w", err)
	}
	own := withOwnNames(namesOf(names, all)[id], host)
	for _, name := range own {
		out.WouldBlock += names[name].WouldBlock
		out.Matched += names[name].Matched
		if at := names[name].LastSeen; at != nil && (out.LastSeen == nil || at.After(*out.LastSeen)) {
			out.LastSeen = at
		}
	}
	if len(own) == 0 {
		return out, nil
	}

	// Only the questions to the log are cut off in time; what is known by then is
	// answered with the rest.
	logs, cancel := context.WithTimeout(ctx, observationTimeout)
	defer cancel()
	late := func(err error) bool {
		return err != nil && ctx.Err() == nil && (errors.Is(err, context.DeadlineExceeded) || logs.Err() != nil)
	}
	groups, sums, err := s.repo.ObservedGroups(logs, own, since)
	if late(err) {
		out.TooMany = true
		return out, nil
	}
	if err != nil {
		return nil, err
	}
	visitors := append([]string{}, own...)
	for _, d := range host.DomainNames {
		visitors = append(visitors, strings.ToLower(d))
	}
	address, share, allPrivate, err := s.repo.MainVisitor(logs, visitors)
	if err != nil && !late(err) {
		return nil, err
	}
	if share >= 0.8 && details {
		out.OneAddress = address
	}
	spread, err := s.repo.ObservedSpread(logs, own, since)
	if err != nil && !late(err) {
		return nil, err
	}

	global, err := s.waf.GetGlobalExclusions(ctx)
	if err != nil {
		return nil, err
	}
	mine, err := s.waf.GetExclusionsByProxyHost(ctx, id)
	if err != nil {
		return nil, err
	}
	out.WouldBlock, out.RefusedAnyway, out.MoreGroups = sums.Requests, sums.Refused, sums.Groups-len(groups)
	examples, cancelExamples := context.WithTimeout(ctx, observationTimeout)
	defer cancelExamples()
	for i := range groups {
		g := &groups[i]
		s.readRules(examples, g)
		g.Judge(allPrivate, spread[fmt.Sprint(g.Rules[0].RuleID, " ", g.Segment)])
		g.Allowed = !slices.ContainsFunc(g.Rules, func(r model.WAFObservedRule) bool {
			return !slices.ContainsFunc(global, func(e model.GlobalWAFRuleExclusion) bool { return int64(e.RuleID) == r.RuleID }) &&
				!slices.ContainsFunc(mine, func(e model.WAFRuleExclusion) bool {
					return exceptionCovers(e, model.BlockRecord{RuleID: r.RuleID, LastURI: g.Path, Target: g.Target})
				})
		})
	}
	if details {
		out.Groups = groups
	}

	if !system {
		return out, nil
	}
	if settings, err := s.settings.Get(ctx); err == nil && settings.WAFAutoBanEnabled {
		exempt := []string{"127.0.0.0/8", "::1/128"} // model.UnbannableReason, and LogCollector.isTrustedIP
		for _, entry := range append(ParseGlobalTrustedIPs(settings.GlobalTrustedIPs), ResolveTrustedProxyConfig(settings).CIDRs...) {
			if isValidIPOrCIDR(entry) {
				exempt = append(exempt, entry)
			}
		}
		n, private, err := s.repo.WouldBan(logs, own, since, settings.WAFAutoBanWindow, settings.WAFAutoBanThreshold, exempt)
		if err != nil && !late(err) {
			return nil, err
		}
		out.AutoBan = &model.WAFObservationAutoBan{Addresses: n, FromHome: private}
	}
	return out, nil
}

var withinArgument = regexp.MustCompile(`within ARGS:([A-Za-z0-9_.\[\]-]+)`)

// readRules reads the example of a group: the row only names the first rule, and
// an exception for that one alone leaves the request blocked under the next.
func (s *WAFObservationService) readRules(ctx context.Context, g *model.WAFObservationGroup) {
	arguments := map[string]bool{}
	if m := withinArgument.FindStringSubmatch("within " + g.Target); m != nil {
		arguments[m[1]] = true
	} else {
		arguments[""] = true
	}
	ev, err := s.logs.GetModSecEventRaw(ctx, g.LogID, g.LogAt)
	if err != nil {
		log.Printf("[WAFObservation] Could not read an example: %v", err)
	}
	var audit ModSecAuditLog
	if ev != nil && json.Unmarshal([]byte(ev.RawLog), &audit) == nil {
		rules := []model.WAFObservedRule{}
		clear(arguments)
		for _, m := range audit.Transaction.Messages {
			id, err := strconv.ParseInt(m.Details.RuleID, 10, 64)
			if err != nil || onlyCounts(id, m.Message) || slices.ContainsFunc(rules, func(r model.WAFObservedRule) bool { return r.RuleID == id }) {
				continue
			}
			rules = append(rules, model.WAFObservedRule{RuleID: id, Message: strings.TrimSpace(strings.TrimPrefix(m.Message, "[EXCLUDED]"))})
			argument := ""
			if found := withinArgument.FindStringSubmatch(m.Details.Data); found != nil {
				argument = found[1]
			}
			arguments[argument] = true
		}
		if len(rules) > 0 {
			g.Rules = rules
		} else {
			clear(arguments)
			arguments[""] = true
		}
	}
	g.Offer, g.Body = offerException(g, arguments)
}

// onlyCounts reports the rules that add up what others found.
func onlyCounts(id int64, message string) bool {
	return id == 949110 || id == 949111 || id == 959100 || id == 959101 || id/1000 == 980 || strings.Contains(message, "Anomaly Score Exceeded")
}

// offerException returns the smallest exception that lets a group through: one
// argument when every rule found its match in the same one, else the address,
// else its first part, else the host.
func offerException(g *model.WAFObservationGroup, arguments map[string]bool) (offer *model.WAFExceptionOffer, unreadable bool) {
	offer = &model.WAFExceptionOffer{}
	for _, r := range g.Rules {
		if r.RuleID == 200002 || r.RuleID == 200007 {
			return nil, true
		}
		one := model.CreateWAFRuleExclusionRequest{RuleID: int(r.RuleID)}
		if one.ValidateScope() != nil {
			return nil, false // a rule of NPG or of the operator: no exception can be stored for it
		}
		offer.RuleIDs = append(offer.RuleIDs, r.RuleID)
	}
	var scopes []model.WAFRuleExclusion
	if len(arguments) == 1 {
		for name := range arguments {
			if name != "" {
				scopes = append(scopes, model.WAFRuleExclusion{ScopeType: model.WAFScopeParam, ScopeValue: name})
			}
		}
	}
	if g.Paths == 1 && g.Path != "/" {
		scopes = append(scopes, model.WAFRuleExclusion{ScopeType: model.WAFScopeURI, ScopeValue: g.Path})
	}
	if g.Segment != "" {
		scopes = append(scopes, model.WAFRuleExclusion{ScopeType: model.WAFScopeURI, ScopeValue: "/" + g.Segment})
	}
	for _, scope := range scopes {
		if scope.ValidateScope() == nil && scope.ScopeType != model.WAFScopeHost {
			offer.ScopeType, offer.ScopeValue = scope.ScopeType, scope.ScopeValue
			return offer, false
		}
	}
	offer.ScopeType = model.WAFScopeHost
	return offer, false
}
