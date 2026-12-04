package repository

import (
	"context"
	"database/sql"
	"encoding/json"
	"log"
	"slices"
	"sort"
	"strings"
	"unicode/utf8"

	"github.com/lib/pq"
	"nginx-proxy-guard/internal/model"
)

// importAuthProvider imports a ForwardAuth provider, returning the new ID (#179)
func (r *BackupRepository) importAuthProvider(ctx context.Context, tx *sql.Tx, ap *model.AuthProviderExport) (string, error) {
	cfgJSON, err := json.Marshal(ap.AuthProvider.Config)
	if err != nil {
		return "", err
	}
	timeout := ap.AuthProvider.TimeoutMs
	if timeout <= 0 {
		timeout = 5000 // older/zero-value backups
	}
	var newID string
	err = tx.QueryRowContext(ctx, `
		INSERT INTO auth_providers (name, type, provider_url, config, timeout_ms, enabled,
			container_name, container_network, container_port, container_scheme)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)
		RETURNING id
	`, ap.AuthProvider.Name, ap.AuthProvider.Type, ap.AuthProvider.ProviderURL, cfgJSON, timeout, ap.AuthProvider.Enabled,
		ap.AuthProvider.ContainerName, ap.AuthProvider.ContainerNetwork, ap.AuthProvider.ContainerPort, ap.AuthProvider.ContainerScheme).Scan(&newID)
	if err != nil {
		return "", err
	}
	return newID, nil
}

// importAccessList inserts a backup's access list and its rules, and returns
// the new list's id and the domain names its rules use (#320).
func (r *BackupRepository) importAccessList(ctx context.Context, tx *sql.Tx, al *model.AccessListExport) (string, []string, error) {
	query := `
		INSERT INTO access_lists (name, description, satisfy_any, pass_auth)
		VALUES ($1, $2, $3, $4)
		RETURNING id
	`

	// The list is written into the nginx config of each host using it: the
	// name as a comment, each rule as an allow/deny line with its description
	// as a comment. The backup file is checked as the API checks a request:
	// text is folded onto one line, and a rule that is not allow/deny with an
	// IP address, a CIDR range or "all" is not restored as it is — nginx would
	// refuse the config of every host using the list, and failing the restore
	// would roll back everything else in it. Such a rule fails closed, as the
	// renderer's accessListRules does: an allow is left out, anything else is
	// restored as "deny all" in its place, so an allow after it cannot admit
	// the address it was meant to stop. Domain rows follow their own rule
	// (restorableAccessListRules).
	var newID string
	err := tx.QueryRowContext(ctx, query,
		model.SingleLine(al.AccessList.Name), model.SingleLine(al.AccessList.Description), al.AccessList.SatisfyAny, al.AccessList.PassAuth,
	).Scan(&newID)
	if err != nil {
		return "", nil, err
	}

	// Import access list items, numbered in the order they are written.
	rules, names := restorableAccessListRules(model.SingleLine(al.AccessList.Name), al.AccessList.Items)
	itemQuery := `
		INSERT INTO access_list_items (access_list_id, directive, address, description, sort_order, hostname)
		VALUES ($1, $2, $3, $4, $5, $6)
	`
	for i, rule := range rules {
		var hostname interface{} // NULL on every rule but a domain row
		if rule.hostname != "" {
			hostname = rule.hostname
		}
		if _, err := tx.ExecContext(ctx, itemQuery, newID, rule.directive, rule.address, rule.description, i, hostname); err != nil {
			return "", nil, err
		}
	}
	if err := importAccessListAuthUsers(ctx, tx, newID, al.AccessList); err != nil {
		return "", nil, err
	}

	return newID, names, nil
}

// restoredAccessListRule is one access list rule as the import writes it.
type restoredAccessListRule struct {
	directive, address, description string
	hostname                        string // a domain row's name, else ""
}

// restorableAccessListRules returns the rules a backup's access list is
// restored with, in the order they are written, and the domain names among
// them (#320). listName is the list's name on one line, for the log.
//
// A domain row is restored as (deny, all, hostname) whatever the file says
// around the name, before the address check (which would drop it as an
// allow of a non-address). A name this version refuses keeps its place as a
// plain "deny all": the list stays closed and never shrinks — a list left
// without rules opens its hosts. For the same reason a list none of whose
// rules can be restored comes back as one "deny all", as it rendered live
// (only allows of a name are skipped, and nginx never used them). A name
// twice keeps its first row. Address rules come first, then domain rows,
// each in the file's sort_order (file order on a tie), so an older version
// that renders the rows in that order never sees a domain placeholder ahead
// of an address rule.
func restorableAccessListRules(listName string, items []model.AccessListItemData) ([]restoredAccessListRule, []string) {
	type candidate struct {
		rule   restoredAccessListRule
		domain bool
		order  int // the file's sort_order
	}
	candidates := make([]candidate, 0, len(items))
	for _, item := range items {
		description := model.SingleLine(item.Description)
		if item.Hostname != "" {
			name := model.NormalizeDNSName(item.Hostname)
			if err := model.ValidateDNSName(name); err != nil {
				log.Printf("[Backup] Restored a domain rule of access list %.80q as \"deny all\": %.60q is not a domain name this version accepts. Correct it if it is still needed.", listName, item.Hostname)
				name = ""
			}
			candidates = append(candidates, candidate{restoredAccessListRule{"deny", "all", description, name}, true, item.SortOrder})
			continue
		}
		directive := item.Directive
		address := strings.TrimSpace(item.Address)
		if !model.IsAccessListDirective(directive) || !model.IsAccessListAddress(address) {
			if directive == "allow" {
				log.Printf("[Backup] Skipped a rule of access list %.80q: %.20q %.60q is not \"allow\" or \"deny\" with an IP address, a CIDR range or \"all\". Add it again if it is still needed.", listName, item.Directive, item.Address)
				continue
			}
			log.Printf("[Backup] Restored a rule of access list %.80q as \"deny all\": %.20q %.60q is not \"allow\" or \"deny\" with an IP address, a CIDR range or \"all\". Correct it if it is still needed.", listName, item.Directive, item.Address)
			directive, address = "deny", "all"
		}
		candidates = append(candidates, candidate{restoredAccessListRule{directive, address, description, ""}, false, item.SortOrder})
	}
	sort.SliceStable(candidates, func(i, j int) bool {
		if candidates[i].domain != candidates[j].domain {
			return !candidates[i].domain
		}
		return candidates[i].order < candidates[j].order
	})

	rules := make([]restoredAccessListRule, 0, len(candidates))
	var names []string
	seen := make(map[string]bool)
	for _, c := range candidates {
		if name := c.rule.hostname; name != "" {
			if seen[name] {
				log.Printf("[Backup] Skipped a domain rule of access list %.80q: %.60q is already in the list.", listName, name)
				continue
			}
			seen[name] = true
			names = append(names, name)
		}
		rules = append(rules, c.rule)
	}
	if len(rules) == 0 && len(items) > 0 {
		// Every rule was skipped (names an older version saved as allows,
		// which nginx never used): live, the list rendered as "deny all".
		log.Printf("[Backup] Restored access list %.80q as \"deny all\": none of its rules could be restored. Correct it if it is still needed.", listName)
		rules = append(rules, restoredAccessListRule{directive: "deny", address: "all"})
	}
	return rules, names
}

func (r *BackupRepository) importWAFExclusion(ctx context.Context, tx *sql.Tx, we *model.WAFExclusionExport) error {
	query := `
		INSERT INTO waf_rule_exclusions (proxy_host_id, rule_id, rule_category, rule_description, reason, disabled_by,
			scope_type, scope_value)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8)
		ON CONFLICT (proxy_host_id, rule_id, scope_type, scope_value) DO NOTHING
	`
	// Validate rather than trust the file. scope_value is rendered verbatim into
	// a ModSecurity directive and the column carries no CHECK, so restore was the
	// one write path that could put an arbitrary string there. ValidateScope also
	// maps an absent scope to host — a backup written before scoped exclusions
	// existed carries none, and host is what those exclusions were. (#286)
	scope := model.WAFRuleExclusion{ScopeType: we.ScopeType, ScopeValue: we.ScopeValue}
	if err := scope.ValidateScope(); err != nil {
		// Two things must not happen here. Failing the restore is one:
		// ImportAllData runs after clearExistingData in a single transaction, so
		// returning an error rolls back proxy hosts, certificates — everything,
		// over one exclusion row. Widening the row to a host-wide exclusion is
		// the other: that would switch a CRS rule off for the entire host on the
		// strength of a value we could not parse. So the row is dropped and
		// logged — the rule keeps protecting, and the operator can re-create the
		// exemption from a message that names it.
		//
		// Note this branch is for corrupt input only: a backup predating scoped
		// exclusions carries no scope and normalises to host, and a legacy uri
		// scope of "/" normalises too. (#286)
		log.Printf("[Backup] Skipped WAF exclusion for rule %d: unusable scope (%v). The rule stays enabled on that host; re-create the exemption if it is still needed.", we.RuleID, err)
		return nil
	}
	// The rule's description and category and the reason are written into
	// comments of the host's ModSecurity file, so they are kept on one line.
	_, err := tx.ExecContext(ctx, query, we.ProxyHostID, we.RuleID, model.SingleLine(we.RuleCategory), model.SingleLine(we.RuleDescription), model.SingleLine(we.Reason), we.DisabledBy,
		scope.ScopeType, scope.ScopeValue)
	return err
}

func (r *BackupRepository) importBannedIP(ctx context.Context, tx *sql.Tx, bip *model.BannedIPExport) error {
	// The address is written as a network into the config of every host the
	// ban covers. It is restored without the whitespace around it, and a ban
	// whose address is then not an IP address or a CIDR range is left out, as
	// the config generator would leave it out: failing the restore would roll
	// back everything else in it.
	address := strings.TrimSpace(bip.IPAddress)
	if !model.IsIPOrCIDR(address) {
		log.Printf("[Backup] Skipped the ban of %.60q: it is not an IP address or CIDR range. Ban the address again if it is still needed.", bip.IPAddress)
		return nil
	}

	// Check if already exists (partial unique indexes require manual check)
	var exists bool
	var proxyHostID interface{}
	if bip.ProxyHostID != "" {
		proxyHostID = bip.ProxyHostID
		err := tx.QueryRowContext(ctx,
			"SELECT EXISTS(SELECT 1 FROM banned_ips WHERE ip_address = $1 AND proxy_host_id = $2)",
			address, proxyHostID).Scan(&exists)
		if err != nil {
			return err
		}
	} else {
		err := tx.QueryRowContext(ctx,
			"SELECT EXISTS(SELECT 1 FROM banned_ips WHERE ip_address = $1 AND proxy_host_id IS NULL)",
			address).Scan(&exists)
		if err != nil {
			return err
		}
	}

	if exists {
		return nil // Skip duplicate
	}

	query := `
		INSERT INTO banned_ips (proxy_host_id, ip_address, reason, fail_count, banned_at, expires_at, is_permanent, is_auto_banned)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8)
	`

	// The reason is written as a comment after the address in the config of
	// every host the ban covers, so it is kept on one line.
	_, err := tx.ExecContext(ctx, query, proxyHostID, address, model.SingleLine(bip.Reason), bip.FailCount,
		bip.BannedAt, bip.ExpiresAt, bip.IsPermanent, bip.IsAutoBanned)
	return err
}

// importURIBlock restores a host's URI block and returns the domain names of
// its exceptions (#320).
func (r *BackupRepository) importURIBlock(ctx context.Context, tx *sql.Tx, ub *model.URIBlockExport) ([]string, error) {
	rulesJSON, _ := json.Marshal(writableURIBlockRules(ub.Rules))
	names := restorableDNSNames("the URI block exceptions of proxy host "+ub.ProxyHostID, ub.ExceptionHostnames)

	query := `
		INSERT INTO uri_blocks (proxy_host_id, enabled, rules, exception_ips, allow_private_ips, exception_hostnames)
		VALUES ($1, $2, $3, $4, $5, $6)
		ON CONFLICT (proxy_host_id) DO UPDATE SET
			enabled = EXCLUDED.enabled,
			rules = EXCLUDED.rules,
			exception_ips = EXCLUDED.exception_ips,
			allow_private_ips = EXCLUDED.allow_private_ips,
			exception_hostnames = EXCLUDED.exception_hostnames,
			updated_at = NOW()
	`

	_, err := tx.ExecContext(ctx, query, ub.ProxyHostID, ub.Enabled, rulesJSON, pq.Array(usableExceptionIPs(ub.ExceptionIPs)), ub.AllowPrivateIPs, pq.Array(names))
	if err != nil {
		return nil, err
	}
	return names, nil
}

// importGlobalURIBlock restores the global URI block and returns the domain
// names of its exceptions (#320).
func (r *BackupRepository) importGlobalURIBlock(ctx context.Context, tx *sql.Tx, ub *model.GlobalURIBlockExport) ([]string, error) {
	rulesJSON, _ := json.Marshal(writableURIBlockRules(ub.Rules))
	names := restorableDNSNames("the global URI block exceptions", ub.ExceptionHostnames)

	// Delete existing and insert new
	_, _ = tx.ExecContext(ctx, "DELETE FROM global_uri_blocks")

	query := `
		INSERT INTO global_uri_blocks (enabled, rules, exception_ips, allow_private_ips, exception_hostnames)
		VALUES ($1, $2, $3, $4, $5)
	`

	_, err := tx.ExecContext(ctx, query, ub.Enabled, rulesJSON, pq.Array(usableExceptionIPs(ub.ExceptionIPs)), ub.AllowPrivateIPs, pq.Array(names))
	if err != nil {
		return nil, err
	}
	return names, nil
}

// writableURIBlockRules returns the URI block rules of a backup whose pattern
// can be written as the argument of a location directive, each pattern
// trimmed and each description folded onto one line. Any other rule, and an
// entry that is not a rule at all, is left out and logged: the config
// generator would leave it out anyway, and only a hand-edited or damaged file
// holds one. Nothing else is checked, so a rule an older version accepted (a
// PCRE-only regex, say) is restored as it was.
func writableURIBlockRules(rules []interface{}) []model.URIBlockRule {
	if rules == nil {
		return nil
	}
	out := make([]model.URIBlockRule, 0, len(rules))
	for _, entry := range rules {
		var rule model.URIBlockRule
		raw, err := json.Marshal(entry)
		if err == nil {
			err = json.Unmarshal(raw, &rule)
		}
		if err != nil {
			log.Printf("[Backup] Skipped a URI block entry that is not a rule: %v", err)
			continue
		}
		pattern, ok := model.RenderableURIBlockPattern(rule.Pattern)
		if !ok {
			log.Printf("[Backup] Skipped URI block rule %.200q: it cannot be written as an nginx location. Add it again if it is still needed.", rule.Pattern)
			continue
		}
		rule.Pattern = pattern
		rule.Description = model.SingleLine(rule.Description)
		rule.ExceptionIPs = usableRuleExceptionIPs(rule)
		out = append(out, rule)
	}
	return out
}

// usableRuleExceptionIPs returns a backup rule's own exception IPs (#343) as
// the API saves them (model.NormalizeURIBlockRuleExceptionIPs): normalized,
// each once and at most model.MaxURIBlockRuleExceptionIPs. An entry that is
// not an IP address or a CIDR range is left out and logged, as are the
// entries past the limit, which only a hand-edited file holds.
func usableRuleExceptionIPs(rule model.URIBlockRule) []string {
	var ips []string
	for _, entry := range rule.ExceptionIPs {
		ip, ok := model.NormalizeIPOrCIDR(strings.TrimSpace(entry))
		if !ok {
			log.Printf("[Backup] Skipped exception IP %.60q of URI block rule %.200q: it is not an IP address or CIDR range. Add it again if it is still needed.", entry, rule.Pattern)
			continue
		}
		if !slices.Contains(ips, ip) {
			ips = append(ips, ip)
		}
	}
	if len(ips) > model.MaxURIBlockRuleExceptionIPs {
		log.Printf("[Backup] Kept the first %d of the %d exception IPs of URI block rule %.200q, the most a rule takes.", model.MaxURIBlockRuleExceptionIPs, len(ips), rule.Pattern)
		ips = ips[:model.MaxURIBlockRuleExceptionIPs]
	}
	return ips
}

// usableExceptionIPs returns the exception IPs of a backup's URI block that
// are an IP address or a CIDR range, without the whitespace around them, and
// logs the rest. Each is written into an if condition of every URI block
// location, and the config generator would leave out any other value.
func usableExceptionIPs(ips []string) []string {
	out := ips[:0:0]
	for _, ip := range ips {
		trimmed := strings.TrimSpace(ip)
		if !model.IsIPOrCIDR(trimmed) {
			log.Printf("[Backup] Skipped URI block exception IP %.60q: it is not an IP address or CIDR range. Add it again if it is still needed.", ip)
			continue
		}
		out = append(out, trimmed)
	}
	return out
}

// restorableDNSNames returns the domain names of one exception list of a
// backup as a save stores them (#320): normalized, each once, in the file's
// order, never nil (the column is NOT NULL). A name a save would refuse is
// left out and logged, and the restore goes on, as for usableExceptionIPs.
// The number of names is not checked. list names the list in the log.
func restorableDNSNames(list string, names []string) []string {
	kept, err := model.ValidateDNSNameList("", names)
	if err != nil {
		for _, name := range names {
			if model.ValidateDNSName(model.NormalizeDNSName(name)) != nil {
				log.Printf("[Backup] Skipped domain name %.60q of %s: it is not a domain name this version accepts. Add it again if it is still needed.", name, list)
			}
		}
	}
	return kept
}

// importGlobalGeo restores the singleton global geo default (#198). Delete-then-
// insert so the singleton stays unique. It returns the domain names of the
// priority allow list (#320).
func (r *BackupRepository) importGlobalGeo(ctx context.Context, tx *sql.Tx, g *model.GlobalGeoRestrictionExport) ([]string, error) {
	_, _ = tx.ExecContext(ctx, "DELETE FROM global_geo_restrictions")

	mode := g.Mode
	if mode != "whitelist" && mode != "blacklist" {
		mode = "blacklist"
	}
	// Countries and priority allow entries are written into the config of
	// every inheriting host; keep the ones the API would accept.
	countries, allowedIPs, dropped := model.UsableGeoLists(g.Countries, g.AllowedIPs)
	if len(dropped) > 0 {
		log.Printf("[Backup] Global geo restriction: skipped %d entr(ies) that are not a country code or an IP address/CIDR range (first: %.60q)", len(dropped), dropped[0])
	}
	names := restorableDNSNames("the global priority allow list", g.AllowedHostnames)
	query := `
		INSERT INTO global_geo_restrictions (enabled, mode, countries, allowed_ips, allow_private_ips, allow_search_bots, challenge_mode, allowed_hostnames)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8)
	`
	_, err := tx.ExecContext(ctx, query, g.Enabled, mode, pq.Array(countries), pq.Array(allowedIPs), g.AllowPrivateIPs, g.AllowSearchBots, g.ChallengeMode, pq.Array(names))
	if err != nil {
		return nil, err
	}
	return names, nil
}

// importGlobalBotFilter restores the singleton global bot-filter default (#198).
// Delete-then-insert so the singleton stays unique.
func (r *BackupRepository) importGlobalBotFilter(ctx context.Context, tx *sql.Tx, g *model.GlobalBotFilterExport) error {
	_, _ = tx.ExecContext(ctx, "DELETE FROM global_bot_filters")

	query := `
		INSERT INTO global_bot_filters (enabled, block_bad_bots, block_ai_bots, allow_search_engines, block_suspicious_clients, custom_blocked_agents, custom_allowed_agents, challenge_suspicious)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8)
	`
	_, err := tx.ExecContext(ctx, query, g.Enabled, g.BlockBadBots, g.BlockAIBots, g.AllowSearchEngines, g.BlockSuspiciousClients, g.CustomBlockedAgents, g.CustomAllowedAgents, g.ChallengeSuspicious)
	return err
}

// importGlobalSecurityHeaders restores the singleton global security-headers
// default (#198). Delete-then-insert so the singleton stays unique.
func (r *BackupRepository) importGlobalSecurityHeaders(ctx context.Context, tx *sql.Tx, g *model.GlobalSecurityHeadersExport) error {
	_, _ = tx.ExecContext(ctx, "DELETE FROM global_security_headers")

	customHeaders, _ := json.Marshal(g.CustomHeaders)
	if len(g.CustomHeaders) == 0 {
		customHeaders = []byte("{}")
	}
	// Each value goes into an add_header directive of every inheriting host.
	if reset := model.ResetUnusableSecurityHeaderValues(&g.XFrameOptions, &g.ReferrerPolicy, &g.ContentSecurityPolicy, &g.PermissionsPolicy); len(reset) > 0 {
		log.Printf("[Backup] Global security headers: %s could not be used as saved and were restored with their defaults", strings.Join(reset, ", "))
	}
	query := `
		INSERT INTO global_security_headers (enabled, hsts_enabled, hsts_max_age, hsts_include_subdomains, hsts_preload,
		                                     x_frame_options, x_content_type_options, x_xss_protection, referrer_policy,
		                                     content_security_policy, permissions_policy, custom_headers)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12)
	`
	_, err := tx.ExecContext(ctx, query, g.Enabled, g.HSTSEnabled, g.HSTSMaxAge, g.HSTSIncludeSubdomains, g.HSTSPreload,
		g.XFrameOptions, g.XContentTypeOptions, g.XXSSProtection, g.ReferrerPolicy,
		g.ContentSecurityPolicy, g.PermissionsPolicy, customHeaders)
	return err
}

// importGlobalCloudProviders restores the singleton global cloud-provider
// default (#198 slice 4). Delete-then-insert so the singleton stays unique.
func (r *BackupRepository) importGlobalCloudProviders(ctx context.Context, tx *sql.Tx, g *model.GlobalCloudProvidersExport) error {
	_, _ = tx.ExecContext(ctx, "DELETE FROM global_cloud_providers")

	providers := g.BlockedProviders
	if providers == nil {
		providers = []string{}
	}
	query := `
		INSERT INTO global_cloud_providers (blocked_providers, challenge_mode, allow_search_bots)
		VALUES ($1, $2, $3)
	`
	_, err := tx.ExecContext(ctx, query, pq.Array(providers), g.ChallengeMode, g.AllowSearchBots)
	return err
}

// importGlobalRateLimit restores the singleton global rate-limit default
// (#198 slice 5). Delete-then-insert so the singleton stays unique. It
// returns the domain names of the exceptions (#320).
func (r *BackupRepository) importGlobalRateLimit(ctx context.Context, tx *sql.Tx, g *model.GlobalRateLimitExport) ([]string, error) {
	_, _ = tx.ExecContext(ctx, "DELETE FROM global_rate_limits")

	whitelist := sql.NullString{String: g.WhitelistIPs, Valid: g.WhitelistIPs != ""}
	names := restorableDNSNames("the global rate limit exceptions", g.WhitelistHostnames)
	query := `
		INSERT INTO global_rate_limits (enabled, requests_per_second, burst_size, zone_size, limit_by, limit_response, whitelist_ips, whitelist_hostnames)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8)
	`
	_, err := tx.ExecContext(ctx, query, g.Enabled, g.RequestsPerSecond, g.BurstSize, g.ZoneSize, g.LimitBy, g.LimitResponse, whitelist, pq.Array(names))
	if err != nil {
		return nil, err
	}
	return names, nil
}

// importGlobalFail2ban restores the singleton global jail (#275).
// Delete-then-insert so the singleton stays unique. Values are coerced rather
// than trusted: this row decides whether addresses get banned on every host, so
// a hand-edited backup must not be able to arm it with nonsense.
func (r *BackupRepository) importGlobalFail2ban(ctx context.Context, tx *sql.Tx, g *model.GlobalFail2banExport) error {
	_, _ = tx.ExecContext(ctx, "DELETE FROM global_fail2ban")

	failCodes := g.FailCodes
	if err := model.ValidateFail2banRequest(&model.CreateFail2banRequest{FailCodes: failCodes}); err != nil || failCodes == "" {
		failCodes = "400,444"
	}
	action := g.Action
	if err := model.ValidateFail2banRequest(&model.CreateFail2banRequest{Action: action}); err != nil || action == "" {
		action = "log"
	}
	maxRetries := g.MaxRetries
	if maxRetries < 1 {
		maxRetries = 5
	}
	findTime := g.FindTime
	if findTime < 1 {
		findTime = 600
	}
	banTime := g.BanTime
	if banTime < 0 {
		banTime = 3600
	}

	// The API refuses to ENABLE this jail while Trusted Proxies are
	// unconfigured, because without them the address it would ban is the CDN
	// edge. A restore must not be a way around that check: system_settings is
	// imported earlier in this same transaction, so the post-restore state is
	// already visible here. A backup that carries an armed jail but no trusted
	// proxies is imported disarmed rather than rejected — losing a setting is
	// recoverable, banning every visitor is not. The exception is a backup that
	// also carries the operator's word that nothing sits in front (#415), which
	// is what the API accepts in place of trusted proxies.
	enabled := g.Enabled
	if enabled && !g.NoProxyConfirmed {
		var trustedCount int
		err := tx.QueryRowContext(ctx, `
			SELECT COUNT(*) FROM system_settings
			WHERE COALESCE(NULLIF(trusted_proxy_cidrs, ''), NULL) IS NOT NULL
			   OR COALESCE(trusted_proxy_preset, 'none') <> 'none'
		`).Scan(&trustedCount)
		if err != nil || trustedCount == 0 {
			enabled = false
			log.Printf("[Backup] global fail2ban restored DISABLED: the backup had it enabled but this instance has no trusted proxies configured, and the jail bans on every host")
		}
	}

	query := `
		INSERT INTO global_fail2ban (enabled, max_retries, find_time, ban_time, fail_codes, action, ignore_private_ips, no_proxy_confirmed, count_binary_requests)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)
	`
	_, err := tx.ExecContext(ctx, query, enabled, maxRetries, findTime, banTime, failCodes, action, g.IgnorePrivateIPs, g.NoProxyConfirmed, g.CountBinaryRequests)
	return err
}

// importGlobalWAF restores the singleton global WAF default (#198 slice 6).
// Delete-then-insert so the singleton stays unique. Clamps paranoia/threshold to
// the column CHECK ranges so a malformed or zero-value backup cannot fail import.
func (r *BackupRepository) importGlobalWAF(ctx context.Context, tx *sql.Tx, g *model.GlobalWAFExport) error {
	_, _ = tx.ExecContext(ctx, "DELETE FROM global_waf")

	mode := g.Mode
	if mode == "" {
		mode = "detection"
	}
	paranoia := g.ParanoiaLevel
	if paranoia < 1 || paranoia > 4 {
		paranoia = 1
	}
	threshold := g.AnomalyThreshold
	if threshold < 1 || threshold > 100 {
		threshold = 5
	}
	query := `
		INSERT INTO global_waf (enabled, mode, paranoia_level, anomaly_threshold)
		VALUES ($1, $2, $3, $4)
	`
	_, err := tx.ExecContext(ctx, query, g.Enabled, mode, paranoia, threshold)
	return err
}

func (r *BackupRepository) importCloudProvider(ctx context.Context, tx *sql.Tx, cp *model.CloudProviderExport) error {
	query := `
		INSERT INTO cloud_providers (name, slug, description, region, ip_ranges_url, enabled)
		VALUES ($1, $2, $3, $4, $5, $6)
		ON CONFLICT (slug) DO UPDATE SET
			name = EXCLUDED.name,
			description = EXCLUDED.description,
			region = EXCLUDED.region,
			ip_ranges_url = EXCLUDED.ip_ranges_url,
			enabled = EXCLUDED.enabled,
			updated_at = NOW()
	`
	_, err := tx.ExecContext(ctx, query, cp.Name, cp.Slug, cp.Description, cp.Region, cp.IPRangesURL, cp.Enabled)
	return err
}

func (r *BackupRepository) importExploitBlockRule(ctx context.Context, tx *sql.Tx, rule *model.ExploitBlockRuleExport) (string, error) {
	// Skip system rules - they're already in the database
	if rule.IsBuiltin {
		// Just update enabled status for system rules and keep the same ID.
		// Built-in IDs are hardcoded and seeded by the migrations, so a backup
		// taken on a NEWER version can name a built-in this install does not
		// have. Returning its ID anyway put a dangling entry in the caller's
		// rule map and the following exclusion INSERT then failed the FK,
		// killing the whole restore — so report "not found" (empty ID) when the
		// UPDATE matched nothing, which makes the caller skip its exclusions.
		query := `UPDATE exploit_block_rules SET enabled = $1, updated_at = NOW() WHERE id = $2 AND is_system = true`
		res, err := tx.ExecContext(ctx, query, rule.Enabled, rule.ID)
		if err != nil {
			return "", err
		}
		affected, err := res.RowsAffected()
		if err != nil {
			return "", err
		}
		if affected == 0 {
			log.Printf("[Backup Import] built-in exploit rule %q (%s) does not exist on this version — skipping it and any exclusions referencing it", rule.Name, rule.ID)
			return "", nil
		}
		// For system rules, the ID remains the same
		return rule.ID, nil
	}

	// Plain INSERT, no upsert: ImportAllData runs clearExistingData in this same
	// transaction, and that does `DELETE FROM exploit_block_rules WHERE
	// is_system = false`, so no user rule can survive to conflict with. An
	// ON CONFLICT (name, category) clause used to sit here and there is no
	// unique index behind those columns, so Postgres rejected it at plan time
	// (42P10) — every restore carrying a user-created rule failed (#259).
	query := `
		INSERT INTO exploit_block_rules (name, category, pattern, pattern_type, description, severity, enabled, is_system)
		VALUES ($1, $2, $3, $4, $5, $6, $7, false)
		RETURNING id
	`
	// The name is written as a comment in the config of every host with Block
	// Exploits on, so it is kept on one line.
	var newID string
	err := tx.QueryRowContext(ctx, query, model.SingleLine(rule.Name), rule.Category, rule.Pattern, rule.PatternType,
		rule.Description, rule.Severity, rule.Enabled).Scan(&newID)
	return newID, err
}

func (r *BackupRepository) importGlobalWAFExclusion(ctx context.Context, tx *sql.Tx, we *model.GlobalWAFExclusionExport) error {
	query := `
		INSERT INTO global_waf_rule_exclusions (rule_id, rule_category, rule_description, reason, disabled_by)
		VALUES ($1, $2, $3, $4, $5)
		ON CONFLICT (rule_id) DO NOTHING
	`
	// Written into comments of every WAF host's ModSecurity file, so kept on
	// one line.
	_, err := tx.ExecContext(ctx, query, we.RuleID, model.SingleLine(we.RuleCategory), model.SingleLine(we.RuleDescription), model.SingleLine(we.Reason), we.DisabledBy)
	return err
}

// importGlobalExploitExclusion imports a single global exploit rule exclusion.
// Pre-v2.13.2 backups lack the uri_pattern field; ee.URIPattern will be nil,
// which inserts NULL — preserving the legacy full-exclusion semantic.
func (r *BackupRepository) importGlobalExploitExclusion(ctx context.Context, tx *sql.Tx, ee *model.GlobalExploitExclusionExport) error {
	query := `
		INSERT INTO global_exploit_rule_exclusions (rule_id, uri_pattern, reason, disabled_by)
		VALUES ($1, $2, $3, $4)
		ON CONFLICT (rule_id, COALESCE(uri_pattern, '')) DO NOTHING
	`
	_, err := tx.ExecContext(ctx, query, ee.RuleID, ee.URIPattern, ee.Reason, ee.DisabledBy)
	return err
}

// importHostExploitExclusion imports a single host-level exploit rule exclusion.
// Pre-v2.13.2 backups lack the uri_pattern field; he.URIPattern will be nil,
// which inserts NULL — preserving the legacy full-exclusion semantic.
func (r *BackupRepository) importHostExploitExclusion(ctx context.Context, tx *sql.Tx, he *model.HostExploitExclusionExport) error {
	query := `
		INSERT INTO host_exploit_rule_exclusions (proxy_host_id, rule_id, uri_pattern, reason, disabled_by)
		VALUES ($1, $2, $3, $4, $5)
		ON CONFLICT (proxy_host_id, rule_id, COALESCE(uri_pattern, '')) DO NOTHING
	`
	_, err := tx.ExecContext(ctx, query, he.ProxyHostID, he.RuleID, he.URIPattern, he.Reason, he.DisabledBy)
	return err
}

func (r *BackupRepository) importGlobalChallengeConfig(ctx context.Context, tx *sql.Tx, cc *model.ChallengeConfigExport) error {
	query := `
		INSERT INTO challenge_configs (
			proxy_host_id, enabled, challenge_type, site_key, secret_key,
			token_validity, min_score, apply_to, page_title, page_message, theme
		) VALUES (NULL, $1, $2, $3, $4, $5, $6, $7, $8, $9, $10)
	`
	_, err := tx.ExecContext(ctx, query,
		cc.Enabled, cc.ChallengeType, cc.SiteKey, cc.SecretKey,
		cc.TokenValidity, cc.MinScore, cc.ApplyTo, cc.PageTitle, cc.PageMessage, cc.Theme,
	)
	return err
}

// importAccessListAuthUsers restores a list's basic auth accounts (#387). A
// hash is kept as it is even when it is not one the API writes: the config
// generator leaves such an account out of the htpasswd file, so the list
// still asks for a password and nobody gets in with that account. Dropping it
// here instead could leave the list with no accounts, and its hosts would no
// longer ask for one. Only what the table cannot hold is skipped.
func importAccessListAuthUsers(ctx context.Context, tx *sql.Tx, listID string, al model.AccessListData) error {
	seen := map[string]bool{}
	for _, u := range al.AuthUsers {
		if u.Username == "" || utf8.RuneCountInString(u.Username) > 64 || seen[u.Username] || u.PasswordHash == "" {
			log.Printf("[Backup] Access list %q: skipped account %q: the username is empty, too long or repeated, or it has no hash", model.SingleLine(al.Name), u.Username)
			continue
		}
		seen[u.Username] = true
		if _, err := tx.ExecContext(ctx, `
			INSERT INTO access_list_auth_users (access_list_id, username, password_hash)
			VALUES ($1, $2, $3)
		`, listID, u.Username, u.PasswordHash); err != nil {
			return err
		}
	}
	return nil
}
