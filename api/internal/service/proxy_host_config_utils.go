package service

import (
	"context"
	"net"
	"regexp"
	"slices"
	"strings"

	"nginx-proxy-guard/internal/model"
	"nginx-proxy-guard/internal/nginx"
)

// hostConfigFilename matches the config files of proxy and stream hosts.
var hostConfigFilename = regexp.MustCompile(`(?:proxy|stream)_host_[a-zA-Z0-9._-]+?\.conf\b`)

// findHostByConfigError returns the host whose config file an nginx error
// message names, or nil.
func findHostByConfigError(hosts []model.ProxyHost, errorMsg string) *model.ProxyHost {
	for _, file := range hostConfigFilename.FindAllString(errorMsg, -1) {
		for i := range hosts {
			if nginx.GetConfigFilename(&hosts[i]) == file {
				return &hosts[i]
			}
		}
	}
	return nil
}

// mergeURIBlocks merges global and host-specific URI block settings
// Global rules are applied first (higher priority), then host-specific rules
//
// The exception domains (#320) come from the same blocks: ExceptionDNS holds
// the host's names with the host's scope when the host's block is on, and the
// global names with the scope uri:global when the global block is on. A name
// on both lists is rendered once, with the host's scope.
func mergeURIBlocks(global *model.GlobalURIBlock, host *model.URIBlock) *model.URIBlock {
	// If both are nil or disabled, return nil
	globalEnabled := global != nil && global.Enabled
	hostEnabled := host != nil && host.Enabled

	if !globalEnabled && !hostEnabled {
		return nil
	}

	// Create merged result
	result := &model.URIBlock{
		Enabled:      true,
		Rules:        []model.URIBlockRule{},
		ExceptionIPs: []string{},
		// AllowPrivateIPs defaults to false; set from global/host below via OR logic
		AllowPrivateIPs: false,
	}

	// If host has settings, use its ID and other properties
	if host != nil {
		result.ID = host.ID
		result.ProxyHostID = host.ProxyHostID
		result.CreatedAt = host.CreatedAt
		result.UpdatedAt = host.UpdatedAt
	}

	// Add global rules first (higher priority - checked first by nginx)
	if globalEnabled {
		for _, rule := range global.Rules {
			if rule.Enabled {
				result.Rules = append(result.Rules, rule)
			}
		}
		// Merge global exception IPs
		result.ExceptionIPs = append(result.ExceptionIPs, global.ExceptionIPs...)
		result.AllowPrivateIPs = global.AllowPrivateIPs
	}

	// Add host-specific rules
	if hostEnabled {
		for _, rule := range host.Rules {
			if rule.Enabled {
				// Check if rule already exists (by pattern and match type) to avoid duplicates
				exists := false
				for i, existing := range result.Rules {
					if existing.Pattern == rule.Pattern && existing.MatchType == rule.MatchType {
						// One location blocks the path, so the host's
						// exceptions for it join the ones it has (#343).
						result.Rules[i].ExceptionIPs = unionStrings(existing.ExceptionIPs, rule.ExceptionIPs)
						exists = true
						break
					}
				}
				if !exists {
					result.Rules = append(result.Rules, rule)
				}
			}
		}
		// Merge host exception IPs (avoid duplicates)
		for _, ip := range host.ExceptionIPs {
			exists := false
			for _, existing := range result.ExceptionIPs {
				if existing == ip {
					exists = true
					break
				}
			}
			if !exists {
				result.ExceptionIPs = append(result.ExceptionIPs, ip)
			}
		}
		// AllowPrivateIPs: OR logic - true if EITHER global OR host enables it
		// Global acts as a safety net that cannot be overridden by host
		if host.Enabled {
			result.AllowPrivateIPs = host.AllowPrivateIPs || result.AllowPrivateIPs
		}
	}

	var hostDNS, globalDNS []model.DNSRef
	if hostEnabled {
		hostDNS = dnsRefs(model.DNSScopeKindURIBlock+":"+host.ProxyHostID, host.ExceptionHostnames)
	}
	if globalEnabled {
		globalDNS = dnsRefs(model.DNSScopeKindURIBlock+":global", global.ExceptionHostnames)
	}
	result.ExceptionDNS = unionDNSRefs(hostDNS, globalDNS)

	return result
}

// ownFilterSubscription collects the entries for a host that some, but not all,
// of the enabled subscriptions exclude.
func (s *ProxyHostService) ownFilterSubscription(ctx context.Context, hostID string) (*nginx.OwnFilterSubscription, error) {
	own := &nginx.OwnFilterSubscription{}
	for _, t := range []string{"ip", "cidr"} {
		values, err := s.filterSubscriptionRepo.GetEntriesForHost(ctx, hostID, t)
		if err != nil {
			return nil, err
		}
		own.IPs = append(own.IPs, values...)
	}
	excludePrivate, err := s.filterSubscriptionRepo.HasExcludePrivateIPsEnabled(ctx)
	if err != nil {
		return nil, err
	}
	if excludePrivate {
		own.IPs = withoutPrivateIPs(own.IPs)
	}
	slices.Sort(own.IPs)
	own.IPs = slices.Compact(own.IPs)
	own.UserAgents, err = s.filterSubscriptionRepo.GetEntriesForHost(ctx, hostID, "user_agent")
	return own, err
}

// filterBannedByFilterSubscription removes banned IPs that already exist in filter subscription entries.
// This prevents nginx "duplicate network" errors in geo blocks where both the include file
// (filter_sub_ips.conf with value=2) and inline BannedIPs (value=1) contain the same IP.
func filterBannedByFilterSubscription(banned []model.BannedIP, filterSubIPs []string) []model.BannedIP {
	subSet := make(map[string]bool, len(filterSubIPs))
	for _, ip := range filterSubIPs {
		subSet[strings.TrimSpace(ip)] = true
	}

	filtered := make([]model.BannedIP, 0, len(banned))
	for _, b := range banned {
		ip := strings.TrimSpace(b.IPAddress)
		if !subSet[ip] {
			filtered = append(filtered, b)
		}
	}
	return filtered
}

// filterBannedByTrustedIPs removes banned IPs that match any trusted IP or fall within a trusted CIDR.
func filterBannedByTrustedIPs(banned []model.BannedIP, trusted []string) []model.BannedIP {
	exactTrusted := make(map[string]bool)
	var trustedNets []*net.IPNet
	for _, entry := range trusted {
		if strings.Contains(entry, "/") {
			_, network, err := net.ParseCIDR(entry)
			if err == nil {
				trustedNets = append(trustedNets, network)
			}
		} else {
			exactTrusted[entry] = true
		}
	}

	filtered := make([]model.BannedIP, 0, len(banned))
	for _, b := range banned {
		ip := strings.TrimSpace(b.IPAddress)
		// Strip CIDR suffix if present (e.g., "1.2.3.4/32" → "1.2.3.4")
		if idx := strings.Index(ip, "/"); idx > 0 {
			ip = ip[:idx]
		}
		if exactTrusted[ip] {
			continue
		}
		parsedIP := net.ParseIP(ip)
		if parsedIP != nil {
			skip := false
			for _, network := range trustedNets {
				if network.Contains(parsedIP) {
					skip = true
					break
				}
			}
			if skip {
				continue
			}
		}
		filtered = append(filtered, b)
	}
	return filtered
}
