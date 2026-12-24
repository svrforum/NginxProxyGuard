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

	host, err := s.findHost(ctx, domain)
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

// findHost returns the host that serves the domain, by name or by wildcard.
func (s *BlockCheckService) findHost(ctx context.Context, domain string) (*model.ProxyHost, error) {
	host, err := s.hosts.GetByDomain(ctx, domain)
	if err != nil || host != nil {
		return host, err
	}
	for rest := domain; ; {
		_, parent, ok := strings.Cut(rest, ".")
		if !ok || !strings.Contains(parent, ".") {
			return nil, nil
		}
		if host, err = s.hosts.GetByDomain(ctx, "*."+parent); err != nil || host != nil {
			return host, err
		}
		rest = parent
	}
}

// evaluateBlocks goes through the settings that stop an address whatever it
// asks for, with the exceptions the config template gives them. What depends
// on the request itself (WAF, bots, exploits, paths, rate) is only in the logs.
func evaluateBlocks(d nginx.ProxyHostConfigData, addr netip.Addr, country string, match *repository.FilterMatch) (trusted, domainEntries bool, checks []model.BlockCheck) {
	checks = []model.BlockCheck{}
	add := func(c model.BlockCheck) { checks = append(checks, c) }

	if !d.Host.Enabled {
		add(model.BlockCheck{Kind: "host_disabled", Verdict: model.BlockVerdictBlocks})
	}
	if d.Maintenance != nil && d.Maintenance.Enabled {
		add(model.BlockCheck{Kind: "maintenance", Verdict: model.BlockVerdictBlocks})
	}

	trusted = firstContaining(d.GlobalTrustedIPs, addr) != ""
	if trusted {
		// The access list alone keeps its login for a trusted address.
		if d.BasicAuth() && !d.AccessList.SatisfyAny {
			add(loginCheck(d.AccessList))
		}
		return trusted, false, checks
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
		if g.Enabled && !priority && geoStops(g, addr, country) {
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
	if c, byDomain := accessListCheck(d, addr); c != nil || byDomain {
		domainEntries = domainEntries || byDomain
		if c != nil {
			add(*c)
		}
	}
	return trusted, domainEntries || len(d.TrustedHostnames) > 0, checks
}

func loginCheck(list *model.AccessList) model.BlockCheck {
	return model.BlockCheck{Kind: "access_denied", Verdict: model.BlockVerdictLogin, SourceID: list.ID, SourceName: list.Name}
}

// accessListCheck applies nginx's order: the first rule that matches, and
// "deny all" after the last one. byDomain says the list has domains, which
// come after the address rules and may let the address in.
func accessListCheck(d nginx.ProxyHostConfigData, addr netip.Addr) (check *model.BlockCheck, byDomain bool) {
	list := d.AccessList
	if list == nil || (len(list.Items) == 0 && !d.BasicAuth()) {
		return nil, false
	}
	denied, matched, decided := len(list.Items) > 0, "", false
	for _, item := range list.Items {
		if item.Hostname != "" {
			byDomain = true
			continue
		}
		if !decided && (item.Address == "all" || firstContaining([]string{item.Address}, addr) != "") {
			decided, denied, matched = true, item.Directive != "allow", item.Address
		}
	}
	byDomain = byDomain && !decided
	switch {
	case denied && d.BasicAuth() && list.SatisfyAny:
		c := loginCheck(list)
		return &c, byDomain
	case denied:
		return &model.BlockCheck{Kind: "access_denied", Verdict: model.BlockVerdictBlocks, SourceID: list.ID, SourceName: list.Name, Matched: matched}, byDomain
	case d.BasicAuth() && (!list.SatisfyAny || len(list.Items) == 0):
		c := loginCheck(list)
		return &c, byDomain
	}
	return nil, byDomain
}

// geoStops mirrors the template's test on the country code, "--" being an
// address the database does not know, such as a private one.
func geoStops(g *model.GeoRestriction, addr netip.Addr, country string) bool {
	private := addr.IsPrivate() || addr.IsLoopback() || addr.IsLinkLocalUnicast()
	if private || country == "" || country == "--" {
		return !g.AllowPrivateIPs && g.Mode == "whitelist" && private
	}
	listed := slices.Contains(g.Countries, country)
	return listed != (g.Mode == "whitelist")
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
