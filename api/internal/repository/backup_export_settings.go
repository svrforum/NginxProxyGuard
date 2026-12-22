package repository

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"sort"

	"github.com/lib/pq"
	"nginx-proxy-guard/internal/model"
)

func (r *BackupRepository) exportGlobalSettings(ctx context.Context) (*model.GlobalSettingsExport, error) {
	query := `
		SELECT worker_processes, worker_connections, worker_rlimit_nofile,
		       multi_accept, use_epoll, sendfile, tcp_nopush, tcp_nodelay,
		       keepalive_timeout, keepalive_requests, types_hash_max_size, server_tokens,
		       client_body_buffer_size, client_header_buffer_size, client_max_body_size,
		       large_client_header_buffers, client_body_timeout, client_header_timeout,
		       send_timeout, proxy_connect_timeout, proxy_send_timeout, proxy_read_timeout,
		       gzip_enabled, gzip_vary, gzip_proxied, gzip_comp_level, gzip_buffers,
		       gzip_http_version, gzip_min_length, gzip_types,
		       ssl_protocols, ssl_ciphers, ssl_prefer_server_ciphers, ssl_session_cache,
		       ssl_session_timeout, ssl_session_tickets, ssl_stapling, ssl_stapling_verify,
		       COALESCE(ssl_ecdh_curve, 'X25519MLKEM768:X25519:secp256r1:secp384r1') as ssl_ecdh_curve,
		       access_log_enabled, COALESCE(access_log_strip_query, false) as access_log_strip_query, error_log_level, resolver, resolver_timeout,
		       custom_http_config, custom_stream_config,
		       COALESCE(enable_ipv6, true) as enable_ipv6,
		       worker_shutdown_timeout,
		       COALESCE(direct_ip_access_action, 'allow') as direct_ip_access_action
		FROM global_settings LIMIT 1
	`

	var gs model.GlobalSettingsExport
	var resolver, resolverTimeout, customHttp, customStream sql.NullString
	var customInt, shutdownTimeout sql.NullInt64
	var enableIPv6 bool

	err := r.db.QueryRowContext(ctx, query).Scan(
		&gs.WorkerProcesses, &gs.WorkerConnections, &customInt,
		&gs.MultiAccept, &gs.UseEpoll, &gs.Sendfile, &gs.TCPNopush, &gs.TCPNodelay,
		&gs.KeepaliveTimeout, &gs.KeepaliveRequests, &gs.TypesHashMaxSize, &gs.ServerTokens,
		&gs.ClientBodyBufferSize, &gs.ClientHeaderBufferSize, &gs.ClientMaxBodySize,
		&gs.LargeClientHeaderBuffers, &gs.ClientBodyTimeout, &gs.ClientHeaderTimeout,
		&gs.SendTimeout, &gs.ProxyConnectTimeout, &gs.ProxySendTimeout, &gs.ProxyReadTimeout,
		&gs.GzipEnabled, &gs.GzipVary, &gs.GzipProxied, &gs.GzipCompLevel, &gs.GzipBuffers,
		&gs.GzipHTTPVersion, &gs.GzipMinLength, &gs.GzipTypes,
		&gs.SSLProtocols, &gs.SSLCiphers, &gs.SSLPreferServerCiphers, &gs.SSLSessionCache,
		&gs.SSLSessionTimeout, &gs.SSLSessionTickets, &gs.SSLStapling, &gs.SSLStaplingVerify,
		&gs.SSLECDHCurve,
		&gs.AccessLogEnabled, &gs.AccessLogStripQuery, &gs.ErrorLogLevel, &resolver, &resolverTimeout,
		&customHttp, &customStream,
		&enableIPv6,
		&shutdownTimeout,
		&gs.DirectIPAccessAction,
	)
	if err == sql.ErrNoRows {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}

	if customInt.Valid {
		v := int(customInt.Int64)
		gs.WorkerRlimitNofile = &v
	}
	if shutdownTimeout.Valid {
		v := int(shutdownTimeout.Int64)
		gs.WorkerShutdownTimeout = &v
	}
	gs.Resolver = resolver.String
	gs.ResolverTimeout = resolverTimeout.String
	gs.CustomHTTPConfig = customHttp.String
	gs.CustomStreamConfig = customStream.String
	gs.EnableIPv6 = &enableIPv6
	if gs.GlobalTuningExport, err = r.exportGlobalTuning(ctx); err != nil {
		return nil, err
	}

	return &gs, nil
}

func (r *BackupRepository) exportSystemSettings(ctx context.Context) (*model.SystemSettingsExport, error) {
	query := `
		SELECT geoip_enabled, geoip_auto_update, geoip_update_interval,
		       COALESCE(maxmind_account_id, '') as maxmind_account_id,
		       COALESCE(maxmind_license_key, '') as maxmind_license_key,
		       acme_enabled, acme_email, acme_staging, acme_auto_renew, acme_renew_days_before,
		       notification_email, notify_cert_expiry, notify_cert_expiry_days,
		       notify_security_events, notify_backup_complete,
		       log_retention_days, stats_retention_days, backup_retention_count,
		       auto_backup_enabled, auto_backup_schedule,
		       access_log_retention_days, waf_log_retention_days, error_log_retention_days,
		       system_log_retention_days, audit_log_retention_days,
		       raw_log_enabled, raw_log_retention_days, raw_log_max_size_mb,
		       raw_log_rotate_count, raw_log_compress_rotated,
		       COALESCE(raw_log_archive_enabled, false) as raw_log_archive_enabled,
		       COALESCE(raw_log_archive_retention_days, 365) as raw_log_archive_retention_days,
		       bot_filter_default_enabled, bot_filter_default_block_bad_bots,
		       bot_filter_default_block_ai_bots, bot_filter_default_allow_search_engines,
		       bot_filter_default_block_suspicious_clients, bot_filter_default_challenge_suspicious,
		       bot_filter_default_custom_blocked_agents,
		       bot_list_bad_bots, bot_list_ai_bots, bot_list_search_engines, bot_list_suspicious_clients,
		       waf_auto_ban_enabled, waf_auto_ban_threshold, waf_auto_ban_window, waf_auto_ban_duration,
		       direct_ip_access_action, system_logs_enabled,
		       COALESCE(ddns_check_interval_minutes, 5) as ddns_check_interval_minutes,
		       COALESCE(global_trusted_ips, '') as global_trusted_ips,
		       COALESCE(global_trusted_ips_bypass_waf, false) as global_trusted_ips_bypass_waf,
		       COALESCE(trusted_proxy_cidrs, '') as trusted_proxy_cidrs,
		       COALESCE(trusted_proxy_preset, 'none') as trusted_proxy_preset,
		       COALESCE(NULLIF(real_ip_header, ''), 'X-Forwarded-For') as real_ip_header,
		       COALESCE(global_block_exploits_exceptions, '^/wp-json/
^/api/v1/challenge/
^/wp-admin/admin-ajax.php
^/webapi/') as global_block_exploits_exceptions,
		       COALESCE(ui_font_family, 'system') as ui_font_family,
		       COALESCE(ui_error_page_language, 'auto') as ui_error_page_language,
		       COALESCE(system_logs_levels, '{"npg-proxy": "info", "npg-api": "info", "npg-db": "warn", "npg-ui": "warn"}'::jsonb) as system_logs_levels,
		       COALESCE(system_logs_exclude_patterns, ARRAY['/health', '/nginx_status', '/.well-known/', 'HEAD /']) as system_logs_exclude_patterns,
		       COALESCE(system_logs_stdout_excluded, ARRAY['npg-proxy']) as system_logs_stdout_excluded,
		       COALESCE(dns_entry_settings, '{}'::jsonb) as dns_entry_settings,
		       global_trusted_hostnames,
		       COALESCE(instance_name, '') as instance_name
		FROM system_settings LIMIT 1
	`

	var ss model.SystemSettingsExport
	var acmeEmail, notificationEmail sql.NullString
	var geoipUpdateInterval, autoBackupSchedule, directIPAccessAction sql.NullString
	var maxmindAccountID, maxmindLicenseKey sql.NullString
	var botFilterDefaultCustomBlockedAgents sql.NullString
	var botListBadBots, botListAIBots, botListSearchEngines, botListSuspiciousClients sql.NullString
	var globalTrustedIPs, globalBlockExploitsExceptions, uiFontFamily, uiErrorPageLanguage string
	var instanceName string
	var globalTrustedIPsBypassWAF bool
	var trustedProxyCIDRs, trustedProxyPreset, realIPHeader string
	var systemLogsLevels, dnsEntrySettings []byte
	var systemLogsExcludePatterns, systemLogsStdoutExcluded pq.StringArray
	globalTrustedHostnames := []string{}
	var rawLogArchiveEnabled bool
	var rawLogArchiveRetentionDays int

	err := r.db.QueryRowContext(ctx, query).Scan(
		&ss.GeoIPEnabled, &ss.GeoIPAutoUpdate, &geoipUpdateInterval,
		&maxmindAccountID, &maxmindLicenseKey,
		&ss.ACMEEnabled, &acmeEmail, &ss.ACMEStaging, &ss.ACMEAutoRenew, &ss.ACMERenewDaysBefore,
		&notificationEmail, &ss.NotifyCertExpiry, &ss.NotifyCertExpiryDays,
		&ss.NotifySecurityEvents, &ss.NotifyBackupComplete,
		&ss.LogRetentionDays, &ss.StatsRetentionDays, &ss.BackupRetentionCount,
		&ss.AutoBackupEnabled, &autoBackupSchedule,
		&ss.AccessLogRetentionDays, &ss.WAFLogRetentionDays, &ss.ErrorLogRetentionDays,
		&ss.SystemLogRetentionDays, &ss.AuditLogRetentionDays,
		&ss.RawLogEnabled, &ss.RawLogRetentionDays, &ss.RawLogMaxSizeMB,
		&ss.RawLogRotateCount, &ss.RawLogCompressRotated,
		&rawLogArchiveEnabled, &rawLogArchiveRetentionDays,
		&ss.BotFilterDefaultEnabled, &ss.BotFilterDefaultBlockBadBots,
		&ss.BotFilterDefaultBlockAIBots, &ss.BotFilterDefaultAllowSearchEngines,
		&ss.BotFilterDefaultBlockSuspiciousClients, &ss.BotFilterDefaultChallengeSuspicious,
		&botFilterDefaultCustomBlockedAgents,
		&botListBadBots, &botListAIBots, &botListSearchEngines, &botListSuspiciousClients,
		&ss.WAFAutoBanEnabled, &ss.WAFAutoBanThreshold, &ss.WAFAutoBanWindow, &ss.WAFAutoBanDuration,
		&directIPAccessAction, &ss.SystemLogsEnabled,
		&ss.DDNSCheckIntervalMinutes,
		&globalTrustedIPs, &globalTrustedIPsBypassWAF,
		&trustedProxyCIDRs, &trustedProxyPreset, &realIPHeader,
		&globalBlockExploitsExceptions,
		&uiFontFamily, &uiErrorPageLanguage,
		&systemLogsLevels, &systemLogsExcludePatterns, &systemLogsStdoutExcluded,
		&dnsEntrySettings,
		pq.Array(&globalTrustedHostnames),
		&instanceName,
	)
	if err == sql.ErrNoRows {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}

	ss.GeoIPUpdateInterval = geoipUpdateInterval.String
	ss.MaxmindAccountID = maxmindAccountID.String
	ss.MaxmindLicenseKey = maxmindLicenseKey.String
	ss.ACMEEmail = acmeEmail.String
	ss.NotificationEmail = notificationEmail.String
	ss.AutoBackupSchedule = autoBackupSchedule.String
	ss.DirectIPAccessAction = directIPAccessAction.String
	ss.BotFilterDefaultCustomBlockedAgents = botFilterDefaultCustomBlockedAgents.String
	ss.BotListBadBots = botListBadBots.String
	ss.BotListAIBots = botListAIBots.String
	ss.BotListSearchEngines = botListSearchEngines.String
	ss.BotListSuspiciousClients = botListSuspiciousClients.String
	ss.GlobalTrustedIPs = &globalTrustedIPs
	ss.GlobalTrustedIPsBypassWAF = &globalTrustedIPsBypassWAF
	ss.TrustedProxyCIDRs = &trustedProxyCIDRs
	ss.TrustedProxyPreset = &trustedProxyPreset
	ss.RealIPHeader = &realIPHeader
	ss.GlobalBlockExploitsExceptions = &globalBlockExploitsExceptions
	ss.UIFontFamily = &uiFontFamily
	ss.UIErrorPageLanguage = &uiErrorPageLanguage
	ss.InstanceName = &instanceName
	ss.SystemLogsLevels = json.RawMessage(systemLogsLevels)
	ss.SystemLogsExcludePatterns = []string(systemLogsExcludePatterns)
	ss.SystemLogsStdoutExcluded = []string(systemLogsStdoutExcluded)
	ss.RawLogArchiveEnabled = &rawLogArchiveEnabled
	ss.RawLogArchiveRetentionDays = &rawLogArchiveRetentionDays
	ss.DNSEntrySettings = json.RawMessage(dnsEntrySettings)
	ss.GlobalTrustedHostnames = &globalTrustedHostnames

	return &ss, nil
}

// exportDNSEntryStates exports, for the domain names the exported lists use
// (exportedDNSNames), the part of their dns_entry_states rows a restore
// needs to keep them closed until an operator has looked at them (#320): the
// review flag and its reason, the pinned CNAME target and the last
// published addresses.
// Nothing the state machine derives travels: a restored name starts empty
// and earns its addresses on its own answers.
func (r *BackupRepository) exportDNSEntryStates(ctx context.Context, names []string) ([]model.DNSEntryStateExport, error) {
	if len(names) == 0 {
		return nil, nil
	}
	rows, err := r.db.QueryContext(ctx, `
		SELECT hostname, status, COALESCE(review_reason, ''), COALESCE(canonical_name, ''), last_applied
		FROM dns_entry_states WHERE hostname = ANY($1) ORDER BY hostname
	`, pq.Array(names))
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []model.DNSEntryStateExport
	for rows.Next() {
		var rec model.DNSEntryStateExport
		var status, reason string
		var lastApplied pq.StringArray
		if err := rows.Scan(&rec.Hostname, &status, &reason, &rec.CanonicalName, &lastApplied); err != nil {
			return nil, err
		}
		if status == model.DNSStatusNeedsReview {
			rec.NeedsReview, rec.ReviewReason = true, reason
		}
		if len(lastApplied) > 0 {
			rec.LastApplied = []string(lastApplied)
		}
		out = append(out, rec)
	}
	return out, rows.Err()
}

// exportedDNSNames returns the domain names the exported lists use (#320),
// sorted, each once: the access lists' domain rows, the URI block
// exceptions, priority allow lists and rate limit exceptions of the hosts
// and the global ones, and the global trusted IPs' names.
func exportedDNSNames(data *model.ExportData) []string {
	seen := make(map[string]bool)
	var names []string
	add := func(list ...string) {
		for _, name := range list {
			if name != "" && !seen[name] {
				seen[name] = true
				names = append(names, name)
			}
		}
	}
	for _, l := range data.AccessLists {
		for _, item := range l.AccessList.Items {
			add(item.Hostname)
		}
	}
	for _, ph := range data.ProxyHosts {
		if ph.GeoRestriction != nil {
			add(ph.GeoRestriction.AllowedHostnames...)
		}
		if ph.RateLimit != nil {
			add(ph.RateLimit.WhitelistHostnames...)
		}
	}
	for _, ub := range data.URIBlocks {
		add(ub.ExceptionHostnames...)
	}
	if data.GlobalURIBlock != nil {
		add(data.GlobalURIBlock.ExceptionHostnames...)
	}
	if data.GlobalGeoRestriction != nil {
		add(data.GlobalGeoRestriction.AllowedHostnames...)
	}
	if data.GlobalRateLimit != nil {
		add(data.GlobalRateLimit.WhitelistHostnames...)
	}
	if data.SystemSettings != nil && data.SystemSettings.GlobalTrustedHostnames != nil {
		add(*data.SystemSettings.GlobalTrustedHostnames...)
	}
	sort.Strings(names)
	return names
}

// exportLogSettings exports the singleton log_settings row (log retention /
// auto-cleanup). Returns nil when the row hasn't been created yet (it is
// lazily created on first read), in which case nothing is exported.
func (r *BackupRepository) exportLogSettings(ctx context.Context) (*model.LogSettingsExport, error) {
	query := `
		SELECT retention_days, max_logs_per_type, auto_cleanup_enabled
		FROM log_settings LIMIT 1
	`

	var ls model.LogSettingsExport
	var maxLogsPerType sql.NullInt64

	err := r.db.QueryRowContext(ctx, query).Scan(&ls.RetentionDays, &maxLogsPerType, &ls.AutoCleanupEnabled)
	if err == sql.ErrNoRows {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}

	if maxLogsPerType.Valid {
		ls.MaxLogsPerType = &maxLogsPerType.Int64
	}

	return &ls, nil
}

func (r *BackupRepository) exportFilterSubscriptions(ctx context.Context) ([]model.FilterSubscriptionExport, error) {
	query := `
		SELECT id, name, COALESCE(description, '') as description, url, format, type,
		       enabled, COALESCE(exclude_private_ips, false), refresh_type, refresh_value
		FROM filter_subscriptions
		ORDER BY created_at`

	rows, err := r.db.QueryContext(ctx, query)
	if err != nil {
		return nil, fmt.Errorf("failed to query filter subscriptions: %w", err)
	}
	defer rows.Close()

	var subs []model.FilterSubscriptionExport
	for rows.Next() {
		var sub model.FilterSubscriptionExport
		var id string
		if err := rows.Scan(&id, &sub.Name, &sub.Description, &sub.URL, &sub.Format, &sub.Type,
			&sub.Enabled, &sub.ExcludePrivateIPs, &sub.RefreshType, &sub.RefreshValue); err != nil {
			return nil, fmt.Errorf("failed to scan filter subscription: %w", err)
		}

		// Export entries
		entryQuery := `SELECT value, COALESCE(reason, '') FROM filter_subscription_entries WHERE subscription_id = $1 ORDER BY created_at`
		entryRows, err := r.db.QueryContext(ctx, entryQuery, id)
		if err != nil {
			return nil, fmt.Errorf("failed to export entries for subscription %s: %w", sub.Name, err)
		}
		for entryRows.Next() {
			var e model.FilterSubscriptionEntryExport
			if err := entryRows.Scan(&e.Value, &e.Reason); err != nil {
				entryRows.Close()
				return nil, err
			}
			sub.Entries = append(sub.Entries, e)
		}
		if err := entryRows.Err(); err != nil {
			entryRows.Close()
			return nil, fmt.Errorf("error iterating entries for subscription %s: %w", sub.Name, err)
		}
		entryRows.Close()

		// Export exclusions (as proxy_host_id list)
		exclQuery := `SELECT proxy_host_id FROM filter_subscription_host_exclusions WHERE subscription_id = $1`
		exclRows, err := r.db.QueryContext(ctx, exclQuery, id)
		if err != nil {
			return nil, fmt.Errorf("failed to export exclusions for subscription %s: %w", sub.Name, err)
		}
		for exclRows.Next() {
			var hostID string
			if err := exclRows.Scan(&hostID); err != nil {
				exclRows.Close()
				return nil, err
			}
			sub.Exclusions = append(sub.Exclusions, hostID)
		}
		if err := exclRows.Err(); err != nil {
			exclRows.Close()
			return nil, fmt.Errorf("error iterating exclusions for subscription %s: %w", sub.Name, err)
		}
		exclRows.Close()

		// Export entry exclusions
		entryExclQuery := `SELECT value FROM filter_subscription_entry_exclusions WHERE subscription_id = $1`
		entryExclRows, err := r.db.QueryContext(ctx, entryExclQuery, id)
		if err != nil {
			return nil, fmt.Errorf("failed to export entry exclusions for subscription %s: %w", sub.Name, err)
		}
		for entryExclRows.Next() {
			var excl model.FilterSubscriptionEntryExclusionExport
			if err := entryExclRows.Scan(&excl.Value); err != nil {
				entryExclRows.Close()
				return nil, err
			}
			sub.EntryExclusions = append(sub.EntryExclusions, excl)
		}
		if err := entryExclRows.Err(); err != nil {
			entryExclRows.Close()
			return nil, fmt.Errorf("error iterating entry exclusions for subscription %s: %w", sub.Name, err)
		}
		entryExclRows.Close()

		subs = append(subs, sub)
	}
	return subs, rows.Err()
}

// exportRoles exports RBAC roles and their permissions (#222). User accounts and
// their role assignments are deliberately excluded — see model.RoleExport.
func (r *BackupRepository) exportRoles(ctx context.Context) ([]model.RoleExport, error) {
	rows, err := r.db.QueryContext(ctx, `
		SELECT id, name, COALESCE(description, ''), is_superuser, is_builtin
		FROM roles ORDER BY is_builtin DESC, name
	`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []model.RoleExport
	ids := make([]string, 0, 8)
	for rows.Next() {
		var id string
		var e model.RoleExport
		if err := rows.Scan(&id, &e.Name, &e.Description, &e.IsSuperuser, &e.IsBuiltin); err != nil {
			return nil, err
		}
		out = append(out, e)
		ids = append(ids, id)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}

	for i, id := range ids {
		permRows, err := r.db.QueryContext(ctx,
			`SELECT permission FROM role_permissions WHERE role_id = $1 ORDER BY permission`, id)
		if err != nil {
			return nil, err
		}
		for permRows.Next() {
			var perm string
			if err := permRows.Scan(&perm); err != nil {
				permRows.Close()
				return nil, err
			}
			out[i].Permissions = append(out[i].Permissions, perm)
		}
		if err := permRows.Err(); err != nil {
			permRows.Close()
			return nil, err
		}
		permRows.Close()
	}
	return out, nil
}

// exportSSOProviders exports the OIDC provider registry (#227). Roles travel by
// name because a restore into another install has different role uuids.
//
// Returns an empty slice when the table is absent: SSO shipped after this backup
// format existed, and migrations warn-and-continue, so an install missing the
// table must still be able to take a backup.
func (r *BackupRepository) exportSSOProviders(ctx context.Context) ([]model.SSOProviderExport, error) {
	var present bool
	if err := r.db.QueryRowContext(ctx,
		`SELECT to_regclass('public.sso_providers') IS NOT NULL`).Scan(&present); err != nil || !present {
		return nil, nil
	}

	rows, err := r.db.QueryContext(ctx, `
		SELECT p.slug, p.name, p.issuer_url, p.client_id, p.client_secret, p.scopes,
		       COALESCE(p.callback_base_url, ''), p.enabled, p.allow_jit, p.trust_provider_email,
		       p.allowed_email_domains, p.allowed_emails, p.group_claim,
		       COALESCE(p.required_group, ''), COALESCE(dr.name, ''), p.group_role_mappings
		FROM sso_providers p
		LEFT JOIN roles dr ON dr.id = p.default_role_id
		ORDER BY p.slug`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []model.SSOProviderExport
	var rawMappings [][]byte
	for rows.Next() {
		var e model.SSOProviderExport
		var domains, emails pq.StringArray
		var mappings []byte
		if err := rows.Scan(&e.Slug, &e.Name, &e.IssuerURL, &e.ClientID, &e.ClientSecret, &e.Scopes,
			&e.CallbackBaseURL, &e.Enabled, &e.AllowJIT, &e.TrustProviderEmail, &domains, &emails, &e.GroupClaim,
			&e.RequiredGroup, &e.DefaultRoleName, &mappings); err != nil {
			return nil, err
		}
		e.AllowedEmailDomains = domains
		e.AllowedEmails = emails
		out = append(out, e)
		rawMappings = append(rawMappings, mappings)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}

	// The stored mappings hold role ids; resolve each to a name so the export is
	// portable.
	for i, raw := range rawMappings {
		var stored []model.GroupRoleMapping
		if len(raw) > 0 {
			if err := json.Unmarshal(raw, &stored); err != nil {
				return nil, err
			}
		}
		for _, m := range stored {
			var name string
			if err := r.db.QueryRowContext(ctx, `SELECT name FROM roles WHERE id = $1`, m.RoleID).Scan(&name); err != nil {
				continue // a mapping pointing at a deleted role is dropped, not fatal
			}
			out[i].GroupRoleMappings = append(out[i].GroupRoleMappings,
				model.GroupRoleMappingExport{Group: m.Group, RoleName: name})
		}
	}
	return out, nil
}

// exportCloudflareTunnel exports the singleton Cloudflare Tunnel setting
// (Phase 1 token mode). Returns nil when no row exists.
func (r *BackupRepository) exportCloudflareTunnel(ctx context.Context) (*model.CloudflareTunnelExport, error) {
	query := `
		SELECT enabled, token, mode, api_token, catchall_enabled, catchall_applied_service
		FROM cloudflare_tunnel LIMIT 1
	`
	var e model.CloudflareTunnelExport
	err := r.db.QueryRowContext(ctx, query).Scan(&e.Enabled, &e.Token, &e.Mode,
		&e.APIToken, &e.CatchallEnabled, &e.CatchallAppliedService)
	if err == sql.ErrNoRows {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &e, nil
}
