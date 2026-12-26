package service

import (
	"context"
	"fmt"
	"net/netip"
	"slices"
	"strings"

	"nginx-proxy-guard/internal/model"
	"nginx-proxy-guard/internal/nginx"
	"nginx-proxy-guard/internal/repository"
)

// blockCheckWindowHours is how far back the block check looks in the logs.
const blockCheckWindowHours = 24

// BlockCheckService answers why an address is blocked at a host. It judges
// from the same data the host's nginx config is rendered from, so that the
// answer and nginx cannot disagree about which setting applies.
type BlockCheckService struct {
	repo       *repository.BlockCheckRepository
	hosts      *repository.ProxyHostRepository
	subs       *repository.FilterSubscriptionRepository
	waf        *repository.WAFRepository
	proxyHosts *ProxyHostService
	geoIP      *GeoIPService
}

func NewBlockCheckService(repo *repository.BlockCheckRepository, hosts *repository.ProxyHostRepository, subs *repository.FilterSubscriptionRepository, waf *repository.WAFRepository, proxyHosts *ProxyHostService, geoIP *GeoIPService) *BlockCheckService {
	return &BlockCheckService{repo: repo, hosts: hosts, subs: subs, waf: waf, proxyHosts: proxyHosts, geoIP: geoIP}
}

// BlockCheckAccess is what the caller may read besides the blocking settings.
type BlockCheckAccess struct {
	Logs        bool // visitors' requests
	AccessLists bool // the names and rules of access lists
}

// Check looks at one address at one host. Without the address it lists the ones
// blocked there lately, without the host the domains the address was blocked at.
func (s *BlockCheckService) Check(ctx context.Context, domain, ip string, may BlockCheckAccess) (*model.BlockCheckResult, error) {
	domain = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(domain), "."))
	ip = strings.TrimSpace(ip)
	if domain == "" && ip == "" {
		return nil, fmt.Errorf("host is required")
	}
	result := &model.BlockCheckResult{
		Host: domain, Checks: []model.BlockCheck{}, Recent: []model.BlockRecord{}, Hosts: []model.BlockedHost{},
		Clients: []model.BlockedClient{}, WindowHours: blockCheckWindowHours, LogsHidden: !may.Logs,
	}
	if ip != "" {
		addr, err := netip.ParseAddr(ip)
		if err != nil || addr.Zone() != "" {
			return nil, fmt.Errorf("invalid ip: %q is not an IP address", ip)
		}
		result.IP = addr.Unmap().String()
	}
	if domain == "" {
		var err error
		if may.Logs {
			result.Hosts, err = s.repo.Hosts(ctx, result.IP, blockCheckWindowHours)
		}
		return result, err
	}

	host, err := s.hosts.GetByDomain(ctx, domain) // by name or by wildcard
	if err != nil {
		return nil, err
	}
	if host != nil {
		result.HostFound, result.HostID = true, host.ID
	}
	if ip == "" {
		if may.Logs {
			result.Clients, err = s.repo.Clients(ctx, domain, blockCheckWindowHours)
		}
		return result, err
	}

	if may.Logs {
		if result.Recent, err = s.repo.Recent(ctx, domain, result.IP, blockCheckWindowHours); err != nil {
			return nil, err
		}
	}
	if s.geoIP != nil {
		if info := s.geoIP.LookupWithContext(ctx, result.IP); info != nil {
			result.CountryCode, result.Country = info.CountryCode, info.Country
		}
	}
	if host == nil {
		return result, nil
	}

	if err := s.markExcepted(ctx, host.ID, result.Recent); err != nil {
		return nil, err
	}

	data, err := s.proxyHosts.BuildConfigData(ctx, host)
	if err != nil {
		return nil, err
	}
	data = data.Renderable()
	var match *repository.FilterMatch
	if data.UseFilterSubscription {
		if match, err = s.repo.SubscriptionMatch(ctx, host.ID, result.IP); err != nil {
			return nil, err
		}
		if match != nil && isPrivateIPOrCIDR(result.IP) {
			if skip, err := s.subs.HasExcludePrivateIPsEnabled(ctx); err == nil && skip {
				match = nil
			}
		}
	}
	if match == nil {
		if err := s.explainUserAgent(ctx, host.ID, result.Recent); err != nil {
			return nil, err
		}
	}
	result.Trusted, result.DomainEntries, result.Checks = evaluateBlocks(data, netip.MustParseAddr(result.IP), result.CountryCode, match)
	if !may.AccessLists {
		for i := range result.Checks {
			if c := &result.Checks[i]; c.Kind == "access_denied" {
				c.SourceID, c.SourceName, c.Matched = "", "", ""
			}
		}
	}
	return result, nil
}

// markExcepted notes the WAF rules that have been switched off for such a
// request since: for the host or everywhere, for its path or its argument.
func (s *BlockCheckService) markExcepted(ctx context.Context, hostID string, records []model.BlockRecord) error {
	if !slices.ContainsFunc(records, func(r model.BlockRecord) bool { return r.RuleID != 0 }) {
		return nil
	}
	global, err := s.waf.GetGlobalExclusions(ctx)
	if err != nil {
		return err
	}
	own, err := s.waf.GetExclusionsByProxyHost(ctx, hostID)
	if err != nil {
		return err
	}
	for i := range records {
		r := &records[i]
		r.Excepted = r.RuleID != 0 &&
			(slices.ContainsFunc(global, func(e model.GlobalWAFRuleExclusion) bool { return int64(e.RuleID) == r.RuleID }) ||
				slices.ContainsFunc(own, func(e model.WAFRuleExclusion) bool { return exceptionCovers(e, *r) }))
	}
	return nil
}

// explainUserAgent finds the entry behind the hits of a subscribed list when
// no address of one matches: they were for the User-Agent, so they go on.
func (s *BlockCheckService) explainUserAgent(ctx context.Context, hostID string, records []model.BlockRecord) error {
	for i := range records {
		r := &records[i]
		if r.Kind != "filter_subscription" || r.UserAgent == "" {
			continue
		}
		matches, err := s.subs.MatchUserAgent(ctx, r.UserAgent)
		if err != nil {
			return err
		}
		excluded, err := s.subs.ExcludedSubscriptionIDs(ctx, hostID)
		if err != nil {
			return err
		}
		for _, m := range matches {
			if m.Enabled && !slices.Contains(excluded, m.SubscriptionID) {
				r.Kind, r.RuleMessage, r.Target = "filter_subscription_ua", m.SubscriptionName, m.MatchedValue
				break
			}
		}
	}
	return nil
}

func exceptionCovers(e model.WAFRuleExclusion, r model.BlockRecord) bool {
	if int64(e.RuleID) != r.RuleID {
		return false
	}
	switch e.ScopeType {
	case model.WAFScopeURI:
		path := strings.TrimRight(e.ScopeValue, "/")
		return r.LastURI == path || strings.HasPrefix(r.LastURI, path+"/")
	case model.WAFScopeParam:
		return r.Target == "ARGS:"+e.ScopeValue
	default: // the whole host
		return true
	}
}

// evaluateBlocks goes through the settings that stop an address whatever it
// asks for, with the exceptions the config template gives them. What depends
// on the request itself (WAF, bots, exploits, paths, rate) is only in the logs.
func evaluateBlocks(d nginx.ProxyHostConfigData, addr netip.Addr, country string, match *repository.FilterMatch) (trusted, domainEntries bool, checks []model.BlockCheck) {
	checks = []model.BlockCheck{}
	if country == "" {
		country = geoUnknown
	}
	add := func(c model.BlockCheck) { checks = append(checks, c) }

	if !d.Host.Enabled {
		add(model.BlockCheck{Kind: "host_disabled", Verdict: model.BlockVerdictBlocks})
	}

	trusted = firstContaining(d.GlobalTrustedIPs, addr) != ""
	if trusted {
		// Only a login is left, unless the access list lets addresses skip it.
		if c, _ := accessCheck(d, addr, true); c != nil {
			add(*c)
		}
		return trusted, false, checks
	}
	if d.Maintenance != nil && d.Maintenance.Enabled {
		add(model.BlockCheck{Kind: "maintenance", Verdict: model.BlockVerdictBlocks})
	}

	for _, ban := range d.BannedIPs {
		if firstContaining([]string{ban.IPAddress}, addr) != "" {
			add(model.BlockCheck{
				Kind: "banned_ip", Verdict: model.BlockVerdictBlocks, BanID: ban.ID, BanGlobal: ban.ProxyHostID == nil,
				Reason: ban.Reason, ExpiresAt: ban.ExpiresAt, Matched: ban.IPAddress,
			})
		}
	}
	if d.Host.IsStream() {
		return trusted, false, checks
	}
	if match != nil {
		add(model.BlockCheck{
			Kind: "filter_subscription", Verdict: model.BlockVerdictBlocks,
			SourceID: match.SubscriptionID, SourceName: match.SubscriptionName, Matched: match.MatchedValue,
		})
	}

	priority := false
	if g := d.GeoRestriction; g != nil {
		priority = firstContaining(g.AllowedIPs, addr) != ""
		domainEntries = len(g.AllowedDNS) > 0
		if g.Enabled && !priority && geoStops(g, country, addr) {
			verdict := model.BlockVerdictBlocks
			if g.ChallengeMode {
				verdict = model.BlockVerdictChallenges
			}
			add(model.BlockCheck{Kind: "geo_block", Verdict: verdict, Matched: country, Mode: g.Mode})
		}
	}
	if cidr := firstContaining(d.BlockedCloudIPRanges, addr); cidr != "" && !priority {
		kind, verdict := "cloud_provider_block", model.BlockVerdictBlocks
		if d.CloudChallenge() {
			kind, verdict = "cloud_provider_challenge", model.BlockVerdictChallenges
		}
		add(model.BlockCheck{Kind: kind, Verdict: verdict, Matched: cidr})
	}
	if c, byDomain := accessCheck(d, addr, false); c != nil || byDomain {
		domainEntries = domainEntries || byDomain
		if c != nil {
			add(*c)
		}
	}
	return trusted, domainEntries || len(d.TrustedHostnames) > 0, checks
}

// accessCheck applies the access list and the host's login. nginx takes the
// first rule that matches, and "deny all" after the last one; with "satisfy
// any" an allowed address skips the login, and one that is not allowed gets the
// login instead of a 403. byDomain says the list has domains, which come after
// the address rules and may let the address in.
func accessCheck(d nginx.ProxyHostConfigData, addr netip.Addr, trusted bool) (check *model.BlockCheck, byDomain bool) {
	list := d.AccessList
	denied, matched, decided := list != nil && len(list.Items) > 0 && !trusted, "", trusted
	if list != nil {
		for _, item := range list.Items {
			if item.Hostname != "" {
				byDomain = true
				continue
			}
			if !decided && (item.Address == "all" || firstContaining([]string{item.Address}, addr) != "") {
				decided, denied, matched = true, item.Directive != "allow", item.Address
			}
		}
	}
	byDomain = byDomain && !decided

	anyOf := list != nil && list.SatisfyAny && !d.ChallengeGate()
	if denied && !(anyOf && d.AccessPhaseAuth()) {
		return &model.BlockCheck{Kind: "access_denied", Verdict: model.BlockVerdictBlocks, SourceID: list.ID, SourceName: list.Name, Matched: matched}, byDomain
	}
	allowedByList := list != nil && !denied && (len(list.Items) > 0 || trusted && d.BasicAuth())
	if !d.AccessPhaseAuth() || anyOf && allowedByList {
		return nil, byDomain
	}
	if d.BasicAuth() {
		return &model.BlockCheck{Kind: "access_denied", Verdict: model.BlockVerdictLogin, SourceID: list.ID, SourceName: list.Name}, byDomain
	}
	c := &model.BlockCheck{Kind: "login", Verdict: model.BlockVerdictLogin} // in Advanced Config
	if d.AuthProvider != nil {
		c.SourceID, c.SourceName = d.AuthProvider.ID, d.AuthProvider.Name
	}
	return c, byDomain
}

// geoUnknown is the country code nginx has for an address that is not in the
// GeoIP database, such as a private one, and for all of them without one.
const geoUnknown = "--"

// geoStops mirrors the template's test on the country and on the address.
func geoStops(g *model.GeoRestriction, country string, addr netip.Addr) bool {
	if g.AllowPrivateIPs && (firstContaining(model.LocalNetworks, addr) != "" || g.NoDatabase) {
		return false
	}
	return slices.Contains(g.Countries, country) != (g.Mode == "whitelist")
}

// firstContaining returns the first address or range that covers addr, "" when none does.
func firstContaining(ranges []string, addr netip.Addr) string {
	for _, r := range ranges {
		r = strings.TrimSpace(r)
		if p, err := netip.ParsePrefix(r); err == nil {
			if p.Contains(addr) {
				return r
			}
		} else if a, err := netip.ParseAddr(r); err == nil && a.Unmap() == addr {
			return r
		}
	}
	return ""
}
