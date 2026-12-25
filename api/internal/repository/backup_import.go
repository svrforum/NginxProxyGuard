package repository

import (
	"context"
	"database/sql"
	"fmt"
	"log"

	"nginx-proxy-guard/internal/model"
)

// ImportAllData imports all configuration data from backup. It returns the
// certificate ID mapping (old backup ID -> newly generated ID) so the caller
// can materialize certificate files from the exported PEMs after the import.
func (r *BackupRepository) ImportAllData(ctx context.Context, data *model.ExportData) (map[string]string, error) {
	tx, err := r.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, fmt.Errorf("failed to begin transaction: %w", err)
	}
	defer tx.Rollback()

	// Clear existing data before import (in correct order for FK constraints)
	if err := r.clearExistingData(ctx, tx); err != nil {
		return nil, fmt.Errorf("failed to clear existing data: %w", err)
	}

	// Create ID mappings for foreign key references
	certificateIDMap := make(map[string]string) // old ID -> new ID
	accessListIDMap := make(map[string]string)  // old ID -> new ID
	authProviderIDMap := make(map[string]string) // old ID -> new ID (#179)
	dnsProviderIDMap := make(map[string]string) // old ID -> new ID
	proxyHostIDMap := make(map[string]string)   // old ID -> new ID
	exploitRuleIDMap := make(map[string]string) // old ID -> new ID

	// Import Global Settings (update existing)
	if data.GlobalSettings != nil {
		if err := r.importGlobalSettings(ctx, tx, data.GlobalSettings); err != nil {
			return nil, fmt.Errorf("failed to import global settings: %w", err)
		}
	}

	// Import Notification Channels (nothing refers to them)
	if err := r.importNotificationChannels(ctx, tx, data.NotificationChannels); err != nil {
		return nil, fmt.Errorf("failed to import notification channels: %w", err)
	}

	// Import DNS Providers first (certificates depend on them).
	// Postgres aborts the whole transaction on a unique violation, so a backup
	// carrying two is_default=true providers cannot be repaired by an in-tx
	// INSERT retry — demote duplicates to is_default=false here instead.
	defaultDNSProviderSeen := false
	for _, dp := range data.DNSProviders {
		if dp.IsDefault {
			if defaultDNSProviderSeen {
				dp.IsDefault = false
			}
			defaultDNSProviderSeen = true
		}
		newID, err := r.importDNSProvider(ctx, tx, &dp)
		if err != nil {
			return nil, fmt.Errorf("failed to import dns provider %s: %w", dp.Name, err)
		}
		dnsProviderIDMap[dp.ID] = newID
	}

	// Import Certificates (proxy hosts depend on them)
	for _, cert := range data.Certificates {
		// Remap DNS provider ID
		if cert.DNSProviderID != "" {
			if newID, ok := dnsProviderIDMap[cert.DNSProviderID]; ok {
				cert.DNSProviderID = newID
			}
		}
		newID, err := r.importCertificate(ctx, tx, &cert)
		if err != nil {
			return nil, fmt.Errorf("failed to import certificate %v: %w", cert.DomainNames, err)
		}
		certificateIDMap[cert.ID] = newID
	}

	// Import Access Lists (proxy hosts depend on them). dnsNames collects
	// the domain names the restored lists use (#320): the access lists'
	// here, each exception list's where it is imported below.
	var dnsNames []string
	for _, al := range data.AccessLists {
		newID, names, err := r.importAccessList(ctx, tx, &al)
		if err != nil {
			return nil, fmt.Errorf("failed to import access list %s: %w", al.AccessList.Name, err)
		}
		accessListIDMap[al.AccessList.ID] = newID
		dnsNames = append(dnsNames, names...)
	}

	// Import Auth Providers (proxy hosts depend on them) (#179)
	for _, ap := range data.AuthProviders {
		newID, err := r.importAuthProvider(ctx, tx, &ap)
		if err != nil {
			return nil, fmt.Errorf("failed to import auth provider %s: %w", ap.AuthProvider.Name, err)
		}
		authProviderIDMap[ap.AuthProvider.ID] = newID
	}

	// Import Proxy Hosts with all related configurations
	for _, ph := range data.ProxyHosts {
		// Remap certificate ID
		if ph.ProxyHost.CertificateID != "" {
			if newID, ok := certificateIDMap[ph.ProxyHost.CertificateID]; ok {
				ph.ProxyHost.CertificateID = newID
			}
		}
		// Remap access list ID
		if ph.ProxyHost.AccessListID != "" {
			if newID, ok := accessListIDMap[ph.ProxyHost.AccessListID]; ok {
				ph.ProxyHost.AccessListID = newID
			}
		}
		// Remap auth provider ID (#179). Drop the link if the provider wasn't imported.
		if ph.ProxyHost.AuthProviderID != "" {
			if newID, ok := authProviderIDMap[ph.ProxyHost.AuthProviderID]; ok {
				ph.ProxyHost.AuthProviderID = newID
			} else {
				ph.ProxyHost.AuthProviderID = ""
			}
		}
		// Remap DDNS provider ID (#157). If the provider wasn't imported, drop the
		// link and disable DDNS so the host doesn't reference a dangling provider.
		if ph.ProxyHost.DDNSProviderID != "" {
			if newID, ok := dnsProviderIDMap[ph.ProxyHost.DDNSProviderID]; ok {
				ph.ProxyHost.DDNSProviderID = newID
			} else {
				ph.ProxyHost.DDNSProviderID = ""
				ph.ProxyHost.DDNSEnabled = false
			}
		} else {
			ph.ProxyHost.DDNSEnabled = false
		}

		newID, names, err := r.importProxyHost(ctx, tx, &ph)
		if err != nil {
			return nil, fmt.Errorf("failed to import proxy host %v: %w", ph.ProxyHost.DomainNames, err)
		}
		proxyHostIDMap[ph.ProxyHost.ID] = newID
		dnsNames = append(dnsNames, names...)
	}

	// Import the hosts' log rules (#347). Rules of a host the backup does not
	// hold are left out: there is no host for them.
	for _, lr := range data.HostLogRules {
		newID, ok := proxyHostIDMap[lr.ProxyHostID]
		if !ok {
			log.Printf("[Backup] Skipped the log rules of proxy host %s: the backup does not hold the host.", lr.ProxyHostID)
			continue
		}
		lr.ProxyHostID = newID
		if err := r.importHostLogRules(ctx, tx, &lr); err != nil {
			return nil, fmt.Errorf("failed to import log rules for proxy host %s: %w", lr.ProxyHostID, err)
		}
	}

	// Import the hosts' maintenance mode (#419), as the log rules above.
	for _, hm := range data.HostMaintenance {
		newID, ok := proxyHostIDMap[hm.ProxyHostID]
		if !ok {
			log.Printf("[Backup] Skipped the maintenance mode of proxy host %s: the backup does not hold the host.", hm.ProxyHostID)
			continue
		}
		hm.ProxyHostID = newID
		if err := r.importHostMaintenance(ctx, tx, &hm); err != nil {
			return nil, fmt.Errorf("failed to import maintenance mode for proxy host %s: %w", hm.ProxyHostID, err)
		}
	}

	// Import the hosts' outage alert switches
	for _, m := range data.HostMonitor {
		if newID, ok := proxyHostIDMap[m.ProxyHostID]; ok {
			if _, err := tx.ExecContext(ctx, `INSERT INTO proxy_host_monitor (proxy_host_id, alerts) VALUES ($1, $2)
				ON CONFLICT (proxy_host_id) DO UPDATE SET alerts = EXCLUDED.alerts`, newID, m.Alerts); err != nil {
				return nil, fmt.Errorf("failed to import an outage alert switch: %w", err)
			}
		}
	}

	// Import Redirect Hosts
	for _, rh := range data.RedirectHosts {
		// Remap certificate ID
		if rh.RedirectHost.CertificateID != "" {
			if newID, ok := certificateIDMap[rh.RedirectHost.CertificateID]; ok {
				rh.RedirectHost.CertificateID = newID
			}
		}
		if err := r.importRedirectHost(ctx, tx, &rh); err != nil {
			return nil, fmt.Errorf("failed to import redirect host %v: %w", rh.RedirectHost.DomainNames, err)
		}
	}

	// Import WAF Exclusions
	for _, we := range data.WAFExclusions {
		// Remap proxy host ID
		if newID, ok := proxyHostIDMap[we.ProxyHostID]; ok {
			we.ProxyHostID = newID
		}
		if err := r.importWAFExclusion(ctx, tx, &we); err != nil {
			return nil, fmt.Errorf("failed to import waf exclusion for rule %d: %w", we.RuleID, err)
		}
	}

	// Import System Settings (update existing)
	if data.SystemSettings != nil {
		names, err := r.importSystemSettings(ctx, tx, data.SystemSettings)
		if err != nil {
			return nil, fmt.Errorf("failed to import system settings: %w", err)
		}
		dnsNames = append(dnsNames, names...)
	}

	// Import Log Settings (update existing; nil for old backups keeps current values)
	if data.LogSettings != nil {
		if err := r.importLogSettings(ctx, tx, data.LogSettings); err != nil {
			return nil, fmt.Errorf("failed to import log settings: %w", err)
		}
	}

	// Import Banned IPs
	for _, bip := range data.BannedIPs {
		// Remap proxy host ID if present
		if bip.ProxyHostID != "" {
			if newID, ok := proxyHostIDMap[bip.ProxyHostID]; ok {
				bip.ProxyHostID = newID
			}
		}
		if err := r.importBannedIP(ctx, tx, &bip); err != nil {
			return nil, fmt.Errorf("failed to import banned ip %s: %w", bip.IPAddress, err)
		}
	}

	// Import URI Blocks
	for _, ub := range data.URIBlocks {
		// Remap proxy host ID
		if newID, ok := proxyHostIDMap[ub.ProxyHostID]; ok {
			ub.ProxyHostID = newID
		}
		names, err := r.importURIBlock(ctx, tx, &ub)
		if err != nil {
			return nil, fmt.Errorf("failed to import uri block for proxy host %s: %w", ub.ProxyHostID, err)
		}
		dnsNames = append(dnsNames, names...)
	}

	// Import Global URI Block
	if data.GlobalURIBlock != nil {
		names, err := r.importGlobalURIBlock(ctx, tx, data.GlobalURIBlock)
		if err != nil {
			return nil, fmt.Errorf("failed to import global uri block: %w", err)
		}
		dnsNames = append(dnsNames, names...)
	}

	// Import Global Geo default (#198)
	if data.GlobalGeoRestriction != nil {
		names, err := r.importGlobalGeo(ctx, tx, data.GlobalGeoRestriction)
		if err != nil {
			return nil, fmt.Errorf("failed to import global geo restriction: %w", err)
		}
		dnsNames = append(dnsNames, names...)
	}

	// Import Global Bot Filter default (#198)
	if data.GlobalBotFilter != nil {
		if err := r.importGlobalBotFilter(ctx, tx, data.GlobalBotFilter); err != nil {
			return nil, fmt.Errorf("failed to import global bot filter: %w", err)
		}
	}

	// Import Global Security Headers default (#198)
	if data.GlobalSecurityHeaders != nil {
		if err := r.importGlobalSecurityHeaders(ctx, tx, data.GlobalSecurityHeaders); err != nil {
			return nil, fmt.Errorf("failed to import global security headers: %w", err)
		}
	}

	// Import Global Cloud Provider default (#198)
	if data.GlobalCloudProviders != nil {
		if err := r.importGlobalCloudProviders(ctx, tx, data.GlobalCloudProviders); err != nil {
			return nil, fmt.Errorf("failed to import global cloud providers: %w", err)
		}
	}

	// Import the shared maintenance page (#419). nil: a backup from before it.
	if data.MaintenancePage != nil {
		if err := r.importMaintenancePage(ctx, tx, data.MaintenancePage); err != nil {
			return nil, fmt.Errorf("failed to import the maintenance page: %w", err)
		}
	}

	// Import custom error pages (#335). nil: a backup from before them.
	if data.CustomErrorPages != nil {
		if err := r.importCustomErrorPages(ctx, tx, data.CustomErrorPages); err != nil {
			return nil, fmt.Errorf("failed to import custom error pages: %w", err)
		}
	}

	// Import Global Fail2ban jail (#275)
	if data.GlobalFail2ban != nil {
		if err := r.importGlobalFail2ban(ctx, tx, data.GlobalFail2ban); err != nil {
			return nil, fmt.Errorf("failed to import global fail2ban: %w", err)
		}
	}

	// Import Global Rate Limit default (#198 slice 5)
	if data.GlobalRateLimit != nil {
		names, err := r.importGlobalRateLimit(ctx, tx, data.GlobalRateLimit)
		if err != nil {
			return nil, fmt.Errorf("failed to import global rate limit: %w", err)
		}
		dnsNames = append(dnsNames, names...)
	}

	// Import Global WAF default (#198 slice 6)
	if data.GlobalWAF != nil {
		if err := r.importGlobalWAF(ctx, tx, data.GlobalWAF); err != nil {
			return nil, fmt.Errorf("failed to import global WAF: %w", err)
		}
	} else if _, err := tx.ExecContext(ctx, `DELETE FROM global_waf WHERE id = $1 AND updated_at = created_at`, model.SeededGlobalWAFID); err != nil {
		// The backup is from an install that had no default. The one a new
		// install begins with would start checking the restored hosts, so it
		// goes, unless somebody has set it by hand.
		return nil, fmt.Errorf("failed to clear the global WAF default: %w", err)
	}

	// Import Cloudflare Tunnel (Phase 1 token mode singleton)
	if data.CloudflareTunnel != nil {
		if err := r.importCloudflareTunnel(ctx, tx, data.CloudflareTunnel); err != nil {
			return nil, fmt.Errorf("failed to import cloudflare tunnel: %w", err)
		}
	}

	// Import RBAC roles (#222). Assignments are not part of a backup.
	if len(data.Roles) > 0 {
		if err := r.importRoles(ctx, tx, data.Roles); err != nil {
			return nil, fmt.Errorf("failed to import roles: %w", err)
		}
	}

	// Import SSO providers (#227). Kept out of the roles branch: a backup can
	// carry providers without carrying roles, and the provider's roles are
	// resolved by name against whatever the target install already has.
	if len(data.SSOProviders) > 0 {
		if err := r.importSSOProviders(ctx, tx, data.SSOProviders); err != nil {
			return nil, fmt.Errorf("failed to import sso providers: %w", err)
		}
	}

	// Import Cloud Providers
	for _, cp := range data.CloudProviders {
		if err := r.importCloudProvider(ctx, tx, &cp); err != nil {
			return nil, fmt.Errorf("failed to import cloud provider %s: %w", cp.Name, err)
		}
	}

	// Import Exploit Block Rules
	for _, rule := range data.ExploitBlockRules {
		newID, err := r.importExploitBlockRule(ctx, tx, &rule)
		if err != nil {
			return nil, fmt.Errorf("failed to import exploit block rule %s: %w", rule.Name, err)
		}
		if newID != "" {
			exploitRuleIDMap[rule.ID] = newID
		}
	}

	// Import Global WAF Exclusions
	for _, we := range data.GlobalWAFExclusions {
		if err := r.importGlobalWAFExclusion(ctx, tx, &we); err != nil {
			return nil, fmt.Errorf("failed to import global waf exclusion for rule %d: %w", we.RuleID, err)
		}
	}

	// Import Global Exploit Exclusions
	for _, ee := range data.GlobalExploitExclusions {
		// Remap rule ID
		if newID, ok := exploitRuleIDMap[ee.RuleID]; ok {
			ee.RuleID = newID
		} else {
			// Skip if rule doesn't exist
			continue
		}
		if err := r.importGlobalExploitExclusion(ctx, tx, &ee); err != nil {
			return nil, fmt.Errorf("failed to import global exploit exclusion for rule %s: %w", ee.RuleID, err)
		}
	}

	// Import Host Exploit Exclusions
	for _, he := range data.HostExploitExclusions {
		// Remap proxy host ID
		if newID, ok := proxyHostIDMap[he.ProxyHostID]; ok {
			he.ProxyHostID = newID
		}
		// Remap rule ID
		if newID, ok := exploitRuleIDMap[he.RuleID]; ok {
			he.RuleID = newID
		} else {
			// Skip if rule doesn't exist (might be a deleted rule)
			continue
		}
		if err := r.importHostExploitExclusion(ctx, tx, &he); err != nil {
			return nil, fmt.Errorf("failed to import host exploit exclusion: %w", err)
		}
	}

	// Import Global Challenge Config (CAPTCHA)
	if data.GlobalChallengeConfig != nil {
		if err := r.importGlobalChallengeConfig(ctx, tx, data.GlobalChallengeConfig); err != nil {
			return nil, fmt.Errorf("failed to import global challenge config: %w", err)
		}
	}

	// Import Filter Subscriptions
	for _, fs := range data.FilterSubscriptions {
		if err := r.importFilterSubscription(ctx, tx, &fs, proxyHostIDMap); err != nil {
			return nil, fmt.Errorf("failed to import filter subscription %s: %w", fs.Name, err)
		}
	}

	// Import DDNS Records (#154) — depend on dns_providers and (for managed
	// records) proxy_hosts, both imported above.
	for _, rec := range data.DDNSRecords {
		// Remap DNS provider ID
		if newID, ok := dnsProviderIDMap[rec.DNSProviderID]; ok {
			rec.DNSProviderID = newID
		} else {
			// Skip if the referenced provider wasn't imported (FK would fail)
			continue
		}
		// Remap proxy host ID for managed records (#157). If the host wasn't
		// imported, skip the managed record entirely — it would otherwise be an
		// orphaned managed record with no owning host to reconcile it.
		if rec.ProxyHostID != nil && *rec.ProxyHostID != "" {
			if newID, ok := proxyHostIDMap[*rec.ProxyHostID]; ok {
				rec.ProxyHostID = &newID
			} else {
				continue
			}
		}
		if err := r.importDDNSRecord(ctx, tx, &rec); err != nil {
			return nil, fmt.Errorf("failed to import ddns record %s: %w", rec.Hostname, err)
		}
	}

	// Merge the state of the restored domain entries (#320), after every
	// list section, in this transaction: a restore that fails leaves the
	// live rows as they were.
	if err := r.importDNSEntryStates(ctx, tx, data.DNSEntryStates, dnsNames); err != nil {
		return nil, fmt.Errorf("failed to import dns entry states: %w", err)
	}

	if err := tx.Commit(); err != nil {
		return nil, fmt.Errorf("failed to commit transaction: %w", err)
	}

	return certificateIDMap, nil
}

// clearExistingData removes existing configuration data in correct order for FK constraints
func (r *BackupRepository) clearExistingData(ctx context.Context, tx *sql.Tx) error {
	// Delete in order respecting foreign key constraints
	// 1. Delete proxy host related tables (they reference proxy_hosts)
	tables := []string{
		"filter_subscription_entry_exclusions", // references filter_subscriptions
		"filter_subscription_host_exclusions",  // references filter_subscriptions + proxy_hosts
		"filter_subscription_entries",          // references filter_subscriptions
		"filter_subscriptions",
		"waf_rule_exclusions",
		"host_exploit_rule_exclusions", // references proxy_hosts
		"challenge_configs",            // references proxy_hosts
		"upstream_servers",             // references upstreams
		"upstreams",
		"geo_restrictions",
		"security_headers",
		"bot_filters",
		"fail2ban_configs",
		"rate_limits",       // correct table name
		"uri_blocks",        // references proxy_hosts
		"banned_ips",        // references proxy_hosts
		"redirect_hosts",    // references certificates
		"ddns_records",      // references dns_providers (#154) + proxy_hosts (#157) — clear before proxy_hosts
		"proxy_host_log_rules", // references proxy_hosts (#347)
		"proxy_hosts",       // references certificates and access_lists; ddns_provider_id -> dns_providers
		"access_list_items", // references access_lists
		"access_lists",
		"auth_providers",    // referenced by proxy_hosts.auth_provider_id (deleted above) (#179)
		"certificates", // references dns_providers
		"dns_providers",
		"global_uri_blocks",              // standalone table
		"global_waf_rule_exclusions",     // standalone table
		"global_exploit_rule_exclusions", // standalone table
		"cloud_providers",                // standalone table
		"exploit_block_rules",            // standalone table (only non-builtin)
	}

	for _, table := range tables {
		var query string
		if table == "exploit_block_rules" {
			// Keep system rules, only delete user-defined rules
			query = "DELETE FROM exploit_block_rules WHERE is_system = false"
		} else {
			query = fmt.Sprintf("DELETE FROM %s", table)
		}
		_, err := tx.ExecContext(ctx, query)
		if err != nil {
			return fmt.Errorf("failed to clear %s: %w", table, err)
		}
	}

	return nil
}
