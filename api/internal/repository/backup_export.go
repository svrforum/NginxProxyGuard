package repository

import (
	"context"
	"fmt"
	"slices"
	"time"

	"nginx-proxy-guard/internal/model"
)

// ExportAllData exports all configuration data for backup
func (r *BackupRepository) ExportAllData(ctx context.Context) (*model.ExportData, error) {
	export := &model.ExportData{
		Version:    "1.0",
		ExportedAt: time.Now(),
	}

	// Export Global Settings
	globalSettings, err := r.exportGlobalSettings(ctx)
	if err != nil {
		return nil, fmt.Errorf("failed to export global settings: %w", err)
	}
	export.GlobalSettings = globalSettings

	// Export System Settings
	systemSettings, err := r.exportSystemSettings(ctx)
	if err != nil {
		return nil, fmt.Errorf("failed to export system settings: %w", err)
	}
	export.SystemSettings = systemSettings

	// Export Log Settings (log retention / auto-cleanup)
	logSettings, err := r.exportLogSettings(ctx)
	if err != nil {
		return nil, fmt.Errorf("failed to export log settings: %w", err)
	}
	export.LogSettings = logSettings

	// Export Proxy Hosts with all related configurations
	proxyHosts, err := r.exportProxyHosts(ctx)
	if err != nil {
		return nil, fmt.Errorf("failed to export proxy hosts: %w", err)
	}
	export.ProxyHosts = proxyHosts

	// Export the hosts' log rules (#347)
	hostLogRules, err := r.exportHostLogRules(ctx)
	if err != nil {
		return nil, fmt.Errorf("failed to export host log rules: %w", err)
	}
	export.HostLogRules = hostLogRules

	// Export maintenance mode (#419)
	hostMaintenance, maintenancePage, err := r.exportMaintenance(ctx)
	if err != nil {
		return nil, fmt.Errorf("failed to export maintenance mode: %w", err)
	}
	export.HostMaintenance = hostMaintenance
	export.MaintenancePage = maintenancePage

	// Export the hosts the monitor leaves alone
	muted, err := NewHostMonitorRepository(r.db).MutedHostIDs(ctx)
	if err != nil {
		return nil, fmt.Errorf("failed to export unwatched hosts: %w", err)
	}
	for id := range muted {
		export.UnwatchedHosts = append(export.UnwatchedHosts, id)
	}
	slices.Sort(export.UnwatchedHosts)

	// Export Redirect Hosts
	redirectHosts, err := r.exportRedirectHosts(ctx)
	if err != nil {
		return nil, fmt.Errorf("failed to export redirect hosts: %w", err)
	}
	export.RedirectHosts = redirectHosts

	// Export Access Lists
	accessLists, err := r.exportAccessLists(ctx)
	if err != nil {
		return nil, fmt.Errorf("failed to export access lists: %w", err)
	}
	export.AccessLists = accessLists

	// Export Auth Providers (#179)
	authProviders, err := r.exportAuthProviders(ctx)
	if err != nil {
		return nil, fmt.Errorf("failed to export auth providers: %w", err)
	}
	export.AuthProviders = authProviders

	// Export DNS Providers (without sensitive credentials)
	dnsProviders, err := r.exportDNSProviders(ctx)
	if err != nil {
		return nil, fmt.Errorf("failed to export dns providers: %w", err)
	}
	export.DNSProviders = dnsProviders

	// Export Certificates
	certificates, err := r.exportCertificates(ctx)
	if err != nil {
		return nil, fmt.Errorf("failed to export certificates: %w", err)
	}
	export.Certificates = certificates

	// Export WAF Rule Exclusions
	wafExclusions, err := r.exportWAFExclusions(ctx)
	if err != nil {
		return nil, fmt.Errorf("failed to export waf exclusions: %w", err)
	}
	export.WAFExclusions = wafExclusions

	// Export Banned IPs
	bannedIPs, err := r.exportBannedIPs(ctx)
	if err != nil {
		return nil, fmt.Errorf("failed to export banned ips: %w", err)
	}
	export.BannedIPs = bannedIPs

	// Export URI Blocks (per proxy host)
	uriBlocks, err := r.exportURIBlocks(ctx)
	if err != nil {
		return nil, fmt.Errorf("failed to export uri blocks: %w", err)
	}
	export.URIBlocks = uriBlocks

	// Export Global URI Block
	globalURIBlock, err := r.exportGlobalURIBlock(ctx)
	if err != nil {
		return nil, fmt.Errorf("failed to export global uri block: %w", err)
	}
	export.GlobalURIBlock = globalURIBlock

	// Export Global Geo default (#198)
	globalGeo, err := r.exportGlobalGeo(ctx)
	if err != nil {
		return nil, fmt.Errorf("failed to export global geo restriction: %w", err)
	}
	export.GlobalGeoRestriction = globalGeo

	// Export Global Bot Filter default (#198)
	globalBotFilter, err := r.exportGlobalBotFilter(ctx)
	if err != nil {
		return nil, fmt.Errorf("failed to export global bot filter: %w", err)
	}
	export.GlobalBotFilter = globalBotFilter

	// Export Global Security Headers default (#198)
	globalSecHeaders, err := r.exportGlobalSecurityHeaders(ctx)
	if err != nil {
		return nil, fmt.Errorf("failed to export global security headers: %w", err)
	}
	export.GlobalSecurityHeaders = globalSecHeaders

	// Export Global Cloud Provider default (#198)
	globalCloud, err := r.exportGlobalCloudProviders(ctx)
	if err != nil {
		return nil, fmt.Errorf("failed to export global cloud providers: %w", err)
	}
	export.GlobalCloudProviders = globalCloud

	// Export Global Rate Limit default (#198 slice 5)
	globalRateLimit, err := r.exportGlobalRateLimit(ctx)
	if err != nil {
		return nil, fmt.Errorf("failed to export global rate limit: %w", err)
	}
	export.GlobalRateLimit = globalRateLimit

	// Export custom error pages (#335)
	customPages, err := r.exportCustomErrorPages(ctx)
	if err != nil {
		return nil, fmt.Errorf("failed to export custom error pages: %w", err)
	}
	export.CustomErrorPages = customPages

	// Export Global Fail2ban jail (#275)
	globalFail2ban, err := r.exportGlobalFail2ban(ctx)
	if err != nil {
		return nil, fmt.Errorf("failed to export global fail2ban: %w", err)
	}
	export.GlobalFail2ban = globalFail2ban

	// Export Global WAF default (#198 slice 6)
	globalWAF, err := r.exportGlobalWAF(ctx)
	if err != nil {
		return nil, fmt.Errorf("failed to export global WAF: %w", err)
	}
	export.GlobalWAF = globalWAF

	// Export Cloudflare Tunnel (Phase 1 token mode singleton)
	cloudflareTunnel, err := r.exportCloudflareTunnel(ctx)
	if err != nil {
		return nil, fmt.Errorf("failed to export cloudflare tunnel: %w", err)
	}
	export.CloudflareTunnel = cloudflareTunnel

	// Export RBAC roles (#222)
	roles, err := r.exportRoles(ctx)
	if err != nil {
		return nil, fmt.Errorf("failed to export roles: %w", err)
	}
	export.Roles = roles

	// Export SSO providers (#227)
	ssoProviders, err := r.exportSSOProviders(ctx)
	if err != nil {
		return nil, fmt.Errorf("failed to export sso providers: %w", err)
	}
	export.SSOProviders = ssoProviders

	// Export Cloud Providers
	cloudProviders, err := r.exportCloudProviders(ctx)
	if err != nil {
		return nil, fmt.Errorf("failed to export cloud providers: %w", err)
	}
	export.CloudProviders = cloudProviders

	// Export Exploit Block Rules
	exploitRules, err := r.exportExploitBlockRules(ctx)
	if err != nil {
		return nil, fmt.Errorf("failed to export exploit block rules: %w", err)
	}
	export.ExploitBlockRules = exploitRules

	// Export Global WAF Rule Exclusions
	globalWAFExclusions, err := r.exportGlobalWAFExclusions(ctx)
	if err != nil {
		return nil, fmt.Errorf("failed to export global waf exclusions: %w", err)
	}
	export.GlobalWAFExclusions = globalWAFExclusions

	// Export Global Exploit Rule Exclusions
	globalExploitExclusions, err := r.exportGlobalExploitExclusions(ctx)
	if err != nil {
		return nil, fmt.Errorf("failed to export global exploit exclusions: %w", err)
	}
	export.GlobalExploitExclusions = globalExploitExclusions

	// Export Host Exploit Rule Exclusions
	hostExploitExclusions, err := r.exportHostExploitExclusions(ctx)
	if err != nil {
		return nil, fmt.Errorf("failed to export host exploit exclusions: %w", err)
	}
	export.HostExploitExclusions = hostExploitExclusions

	// Export Global Challenge Config (CAPTCHA)
	globalChallengeConfig, err := r.exportGlobalChallengeConfig(ctx)
	if err != nil {
		return nil, fmt.Errorf("failed to export global challenge config: %w", err)
	}
	export.GlobalChallengeConfig = globalChallengeConfig

	// Export Notification Channels
	notificationChannels, err := r.exportNotificationChannels(ctx)
	if err != nil {
		return nil, fmt.Errorf("failed to export notification channels: %w", err)
	}
	export.NotificationChannels = notificationChannels

	// Export Filter Subscriptions
	filterSubscriptions, err := r.exportFilterSubscriptions(ctx)
	if err != nil {
		return nil, fmt.Errorf("failed to export filter subscriptions: %w", err)
	}
	export.FilterSubscriptions = filterSubscriptions

	// Export DDNS Records (#154)
	ddnsRecords, err := r.exportDDNSRecords(ctx)
	if err != nil {
		return nil, fmt.Errorf("failed to export ddns records: %w", err)
	}
	export.DDNSRecords = ddnsRecords

	// Export the state of the domain entries (#320). Read last, for the
	// names the lists exported above use (access lists, exception lists,
	// global trusted IPs), so the records match the lists this backup
	// carries.
	dnsEntryStates, err := r.exportDNSEntryStates(ctx, exportedDNSNames(export))
	if err != nil {
		return nil, fmt.Errorf("failed to export dns entry states: %w", err)
	}
	export.DNSEntryStates = dnsEntryStates

	return export, nil
}
