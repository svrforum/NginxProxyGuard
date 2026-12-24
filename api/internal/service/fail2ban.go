package service

import (
	"context"
	"database/sql"
	"fmt"
	"log"
	"net"
	"strconv"
	"strings"
	"sync"
	"time"

	"nginx-proxy-guard/internal/model"
	"nginx-proxy-guard/internal/repository"
	"nginx-proxy-guard/pkg/cache"
)

// Fail2banService handles automatic IP banning based on HTTP error responses
type Fail2banService struct {
	db               *sql.DB
	rateLimitRepo    *repository.RateLimitRepository
	proxyHostRepo    *repository.ProxyHostRepository
	proxyHostService *ProxyHostService
	redisCache       *cache.RedisClient
	historyRepo      *repository.IPBanHistoryRepository

	// In-memory tracking of failed requests per IP per host (fallback when Redis unavailable)
	mu       sync.RWMutex
	ipEvents map[string]map[string][]time.Time // hostID -> IP -> list of fail timestamps

	// isConfiguredHost reports whether a hostname belongs to any configured
	// host, proxy or redirect. Supplied by the log collector, which owns the
	// domain snapshot. nil disables the global jail's safety check, so the
	// global jail refuses to run without it.
	isConfiguredHost func(context.Context, string) bool

	// systemSettingsRepo supplies the operator's declared trusted proxies so a
	// proxy address is never auto-banned (banning one bans every client behind
	// it). Optional: nil means no guard beyond loopback.
	systemSettingsRepo *repository.SystemSettingsRepository

	// Cache of fail2ban configs per host
	configMu          sync.RWMutex
	configCache       map[string]*model.Fail2banConfig // hostID -> config
	trustedProxyCIDRs []string                        // refreshed alongside configCache
	globalConfig      *model.GlobalFail2banConfig     // singleton jail for unmatched-host traffic (#275)
	lastInertWarning  time.Time                       // rate-limits the "armed but inert" warning
	lastConfigRefresh time.Time
	// notify is optional: nil means notifications are not configured.
	notify *NotificationService
}

// NewFail2banService creates a new Fail2ban service
func NewFail2banService(
	db *sql.DB,
	rateLimitRepo *repository.RateLimitRepository,
	proxyHostRepo *repository.ProxyHostRepository,
	proxyHostService *ProxyHostService,
	redisCache *cache.RedisClient,
	historyRepo *repository.IPBanHistoryRepository,
	systemSettingsRepo *repository.SystemSettingsRepository,
) *Fail2banService {
	return &Fail2banService{
		db:                 db,
		rateLimitRepo:      rateLimitRepo,
		proxyHostRepo:      proxyHostRepo,
		proxyHostService:   proxyHostService,
		redisCache:         redisCache,
		historyRepo:        historyRepo,
		systemSettingsRepo: systemSettingsRepo,
		ipEvents:           make(map[string]map[string][]time.Time),
		configCache:        make(map[string]*model.Fail2banConfig),
	}
}

// Start begins the Fail2ban service background tasks
func (s *Fail2banService) Start(ctx context.Context) {
	// Load initial configs
	s.refreshConfigs(ctx)

	// Periodically refresh configs and cleanup old events
	configTicker := time.NewTicker(30 * time.Second)
	cleanupTicker := time.NewTicker(1 * time.Minute)

	go func() {
		for {
			select {
			case <-ctx.Done():
				configTicker.Stop()
				cleanupTicker.Stop()
				return
			case <-configTicker.C:
				s.refreshConfigs(ctx)
			case <-cleanupTicker.C:
				s.cleanupOldEvents()
				s.cleanupExpiredBans(ctx)
			}
		}
	}()

	log.Println("[Fail2ban] Service started")
}

// refreshConfigs reloads fail2ban configs from database for all hosts
func (s *Fail2banService) refreshConfigs(ctx context.Context) {
	// Get all proxy hosts
	hosts, _, err := s.proxyHostRepo.List(ctx, 1, 1000, "", "", "", model.ProxyHostListFilter{})
	if err != nil {
		log.Printf("[Fail2ban] Failed to list proxy hosts: %v", err)
		return
	}

	s.configMu.Lock()
	defer s.configMu.Unlock()

	// The global settings first: hosts that follow them read their values.
	if g, err := s.rateLimitRepo.GetGlobalFail2ban(ctx); err == nil {
		s.globalConfig = g
	}

	// Clear old cache
	s.configCache = make(map[string]*model.Fail2banConfig)

	// Load config for each host
	for _, host := range hosts {
		if !host.Enabled {
			continue
		}
		config, err := s.rateLimitRepo.GetFail2banByProxyHostID(ctx, host.ID)
		if err != nil {
			continue
		}
		if config != nil && config.Enabled {
			s.configCache[host.ID] = resolveFail2ban(s.globalConfig, config)
		}
	}

	s.trustedProxyCIDRs = s.loadTrustedProxyCIDRs(ctx)
	// With trusted proxies set, "nothing sits in front of NPG" no longer
	// holds. Withdraw it here, not only when the global screen is saved:
	// proxies set and later cleared elsewhere (settings, restore) would
	// otherwise leave the jail armed against a CDN edge address (#415).
	if len(s.trustedProxyCIDRs) > 0 && s.globalConfig != nil && s.globalConfig.NoProxyConfirmed {
		no := false
		if g, err := s.rateLimitRepo.UpdateGlobalFail2ban(ctx, &model.UpdateGlobalFail2banRequest{NoProxyConfirmed: &no}); err == nil {
			s.globalConfig = g
		} else {
			log.Printf("[Fail2ban/global] Failed to withdraw the no-proxy confirmation: %v", err)
		}
	}
	s.lastConfigRefresh = time.Now()
}

// loadTrustedProxyCIDRs reads the operator's declared proxy ranges. On any
// error it returns nil, which only weakens the guard to loopback — it must
// never make the caller skip a ban it would otherwise apply.
func (s *Fail2banService) loadTrustedProxyCIDRs(ctx context.Context) []string {
	if s.systemSettingsRepo == nil {
		return nil
	}
	sys, err := s.systemSettingsRepo.Get(ctx)
	if err != nil || sys == nil {
		return nil
	}
	return ResolveTrustedProxyConfig(sys).CIDRs
}

// unbannable reports why an address must not be auto-banned, or "".
func (s *Fail2banService) unbannable(ip string) string {
	s.configMu.RLock()
	cidrs := s.trustedProxyCIDRs
	ignorePrivate := s.globalConfig != nil && s.globalConfig.IgnorePrivateIPs
	s.configMu.RUnlock()
	if why := model.UnbannableReason(ip, cidrs); why != "" {
		return why
	}
	if ignorePrivate {
		if parsed := net.ParseIP(ip); parsed != nil && (parsed.IsPrivate() || parsed.IsLinkLocalUnicast()) {
			return "private address (fail2ban is set to leave local addresses alone)"
		}
	}
	return ""
}

// SetConfiguredHostResolver wires the domain snapshot the global jail needs to
// tell "matched no host" from "matched a redirect host".
func (s *Fail2banService) SetConfiguredHostResolver(fn func(context.Context, string) bool) {
	s.isConfiguredHost = fn
}

// getConfig returns the fail2ban config for a host (from cache)
func (s *Fail2banService) getConfig(hostID string) *model.Fail2banConfig {
	s.configMu.RLock()
	defer s.configMu.RUnlock()
	return s.configCache[hostID]
}

// RecordFailedRequest records a failed request and checks if IP should be banned
func (s *Fail2banService) RecordFailedRequest(ctx context.Context, hostID string, clientIP string, statusCode int, uri string) {
	config := s.getConfig(hostID)
	if config == nil || !config.Enabled {
		return
	}

	// Check if status code is in fail_codes
	if !s.isFailCode(statusCode, config.FailCodes) {
		return
	}

	findTime := time.Duration(config.FindTime) * time.Second
	var eventCount int

	// Try Redis first for distributed counting
	if s.redisCache != nil && s.redisCache.IsReady() {
		key := fmt.Sprintf("%s:%s", hostID, clientIP)
		count, err := s.redisCache.IncrementCounter(ctx, key, findTime)
		if err == nil {
			eventCount = int(count)
		} else {
			// Fallback to in-memory on Redis error
			eventCount = s.recordFailedRequestInMemory(hostID, clientIP, findTime)
		}
	} else {
		// No Redis, use in-memory tracking
		eventCount = s.recordFailedRequestInMemory(hostID, clientIP, findTime)
	}

	// Check if threshold exceeded
	if eventCount >= config.MaxRetries {
		// The database decides, not a cache: a cached "already banned" that
		// outlived its ban kept the address from ever being banned again.
		if s.isIPBanned(ctx, clientIP, hostID) {
			return
		}

		// Get host domain for logging
		hostDomain := hostID
		host, err := s.proxyHostRepo.GetByID(ctx, hostID)
		if err == nil && host != nil && len(host.DomainNames) > 0 {
			hostDomain = host.DomainNames[0]
		}

		reason := fmt.Sprintf("Fail2ban: %d failed requests (%d status) in %d seconds on %s",
			eventCount, statusCode, config.FindTime, hostDomain)

		// Some addresses must never be auto-banned however they behave.
		// Checked here rather than before counting so the operator gets one
		// line explaining why the ban they expected did not happen, instead of
		// silence — and the counter is cleared so it says it once per window.
		if why := s.unbannable(clientIP); why != "" {
			log.Printf("[Fail2ban] NOT banning IP %s on %s — %s: %s", clientIP, hostDomain, why, reason)
			s.clearIPEvents(ctx, clientIP, hostID)
			return
		}

		// The dropdown promises: block = ban, notify = alert only, log = log only.
		// "notify" used to fall through to a real ban — honor the promise here.
		switch config.Action {
		case "log":
			log.Printf("[Fail2ban] Would ban IP %s on %s (action=log, not banned): %s", clientIP, hostDomain, reason)
			s.clearIPEvents(ctx, clientIP, hostID)
		case "notify":
			log.Printf("[Fail2ban] Threshold reached for IP %s on %s (action=notify, not banned): %s", clientIP, hostDomain, reason)
			if s.notify != nil {
				_ = s.notify.EmitBatched(ctx, "ip.detected", map[string]string{
					"ip": clientIP, "host": hostDomain, "reason": "fail2ban",
				})
			}
			s.clearIPEvents(ctx, clientIP, hostID)
		default: // block
			if err := s.banIP(ctx, clientIP, hostID, reason, eventCount, config.BanTime); err != nil {
				log.Printf("[Fail2ban] Failed to ban IP %s: %v", clientIP, err)
			} else {
				log.Printf("[Fail2ban] Banned IP %s on %s: %s", clientIP, hostDomain, reason)

				// Batched (#221): the peak measured hour held 1,566 blocked
				// requests, so bans are coalesced into one message with a count
				// rather than sent one by one.
				if s.notify != nil {
					_ = s.notify.EmitBatched(ctx, "ip.banned", map[string]string{
						"ip": clientIP, "host": hostDomain, "reason": "fail2ban",
					})
				}

				// Clear events for this IP after banning
				s.clearIPEvents(ctx, clientIP, hostID)
			}
		}
	}
}

// recordFailedRequestInMemory is the fallback when Redis is unavailable
func (s *Fail2banService) recordFailedRequestInMemory(hostID string, clientIP string, findTime time.Duration) int {
	now := time.Now()

	s.mu.Lock()
	defer s.mu.Unlock()

	// Initialize host map if needed
	if s.ipEvents[hostID] == nil {
		s.ipEvents[hostID] = make(map[string][]time.Time)
	}

	// Add new event
	s.ipEvents[hostID][clientIP] = append(s.ipEvents[hostID][clientIP], now)

	// Filter to only events within the find_time window
	windowStart := now.Add(-findTime)
	var recentEvents []time.Time
	for _, t := range s.ipEvents[hostID][clientIP] {
		if t.After(windowStart) {
			recentEvents = append(recentEvents, t)
		}
	}
	s.ipEvents[hostID][clientIP] = recentEvents

	return len(recentEvents)
}

// isFailCode checks if the status code is in the fail_codes list
func (s *Fail2banService) isFailCode(statusCode int, failCodes string) bool {
	codes := strings.Split(failCodes, ",")
	for _, code := range codes {
		code = strings.TrimSpace(code)
		if code == "" {
			continue
		}
		if c, err := strconv.Atoi(code); err == nil && c == statusCode {
			return true
		}
	}
	return false
}

// isIPBanned checks if an IP is already banned for a specific host
func (s *Fail2banService) isIPBanned(ctx context.Context, ip string, hostID string) bool {
	// The global jail passes an empty hostID. Binding "" to a uuid column is a
	// hard Postgres error ("invalid input syntax for type uuid"), which the
	// error branch below would swallow as "not banned" — so the global path
	// gets its own predicate rather than a parameter the column cannot hold.
	query := `
		SELECT COUNT(*) FROM banned_ips
		WHERE ip_address = $1
		AND proxy_host_id IS NULL
		AND (expires_at IS NULL OR expires_at > NOW())
	`
	args := []interface{}{ip}
	if hostID != "" {
		query = `
			SELECT COUNT(*) FROM banned_ips
			WHERE ip_address = $1
			AND (proxy_host_id = $2 OR proxy_host_id IS NULL)
			AND (expires_at IS NULL OR expires_at > NOW())
		`
		args = append(args, hostID)
	}
	var count int
	err := s.db.QueryRowContext(ctx, query, args...).Scan(&count)
	if err != nil {
		log.Printf("[Fail2ban] Error checking banned IP: %v", err)
		return false
	}
	return count > 0
}

// globalJailKey namespaces the global jail's counters so they cannot collide
// with a per-host counter for the same address.
const globalJailKey = "__global__"

// RecordUnattributedFailure is the global jail (#275): it counts failures on
// requests that matched NO configured host — the catch-all traffic a per-host
// jail structurally cannot see, which is why adding 444 to a host's fail codes
// never fires.
//
// The caller has already established that no proxy host owns the request. This
// method establishes the rest, and every condition below exists because a ban
// here applies to EVERY host:
//
//   - a redirect host is a configured host. Its 404s and its cleartext-to-TLS
//     400s are real visitors, and counting them would ban them everywhere.
//   - a request nginx rejected before reading Host has no usable hostname, so
//     it cannot be told apart from a malformed request aimed at a real site.
//     The operator can opt in to counting the binary ones (#411).
//   - the pipeline canary is NPG probing itself.
//   - loopback and declared proxies are never bannable (see unbannable).
func (s *Fail2banService) RecordUnattributedFailure(ctx context.Context, clientIP, host, method, uri string, statusCode int) {
	s.configMu.RLock()
	config := s.globalConfig
	s.configMu.RUnlock()

	if config == nil || !config.Enabled {
		return
	}

	// The enable-time precondition is not enough on its own: Trusted Proxies
	// live behind a different endpoint, so an operator can clear them long
	// after arming the jail and nothing would re-check. Without them the
	// address seen here is the CDN edge, and one ban takes every host down for
	// everyone behind it — so the jail goes inert rather than staying armed
	// against an address it cannot interpret. The operator's word that nothing
	// sits in front (#400) is the one thing that stands in for them (#415).
	s.configMu.RLock()
	haveTrustedProxies := len(s.trustedProxyCIDRs) > 0
	s.configMu.RUnlock()
	if !haveTrustedProxies && !config.NoProxyConfirmed {
		s.warnGlobalJailInert()
		return
	}

	if !s.isFailCode(statusCode, config.FailCodes) {
		return
	}
	// nginx logs the default server_name when it could not read a Host header,
	// and the parser leaves it empty when the request line was unparseable.
	// Both mean "we do not know who this was for".
	if host == "" || host == "_" || host == "-" {
		// Unless the operator opted in and nginx could not read the request
		// as HTTP at all, such as a TLS handshake sent to port 80 (#411). An
		// empty request stays out: a monitor that only opens and closes a
		// connection logs one too, and would be banned on every host.
		if !config.CountBinaryRequests || !binaryRequestMethod(method) {
			return
		}
	}
	if strings.HasPrefix(uri, model.CanaryURIPrefix) {
		return
	}
	if s.isConfiguredHost != nil && s.isConfiguredHost(ctx, host) {
		return
	}

	findTime := time.Duration(config.FindTime) * time.Second
	var eventCount int
	if s.redisCache != nil && s.redisCache.IsReady() {
		key := fmt.Sprintf("%s:%s", globalJailKey, clientIP)
		count, err := s.redisCache.IncrementCounter(ctx, key, findTime)
		if err == nil {
			eventCount = int(count)
		} else {
			eventCount = s.recordFailedRequestInMemory(globalJailKey, clientIP, findTime)
		}
	} else {
		eventCount = s.recordFailedRequestInMemory(globalJailKey, clientIP, findTime)
	}

	if eventCount < config.MaxRetries {
		return
	}
	if s.isIPBanned(ctx, clientIP, "") {
		return
	}

	reason := fmt.Sprintf("Fail2ban (unknown domains): %d failed requests (%d status) in %d seconds",
		eventCount, statusCode, config.FindTime)

	if why := s.unbannable(clientIP); why != "" {
		log.Printf("[Fail2ban/global] NOT banning IP %s — %s: %s", clientIP, why, reason)
		s.clearIPEvents(ctx, clientIP, globalJailKey)
		return
	}

	switch config.Action {
	case "log":
		log.Printf("[Fail2ban/global] Would ban IP %s (action=log, not banned): %s", clientIP, reason)
		s.clearIPEvents(ctx, clientIP, globalJailKey)
	case "notify":
		log.Printf("[Fail2ban/global] Threshold reached for IP %s (action=notify, not banned): %s", clientIP, reason)
		if s.notify != nil {
			_ = s.notify.EmitBatched(ctx, "ip.detected", map[string]string{
				"ip": clientIP, "host": "-", "reason": "fail2ban_global",
			})
		}
		s.clearIPEvents(ctx, clientIP, globalJailKey)
	default: // block
		if err := s.banGlobally(ctx, clientIP, reason, eventCount, config.BanTime); err != nil {
			log.Printf("[Fail2ban/global] Failed to ban IP %s: %v", clientIP, err)
			return
		}
		log.Printf("[Fail2ban/global] Banned IP %s on every host: %s", clientIP, reason)
		if s.notify != nil {
			_ = s.notify.EmitBatched(ctx, "ip.banned", map[string]string{
				"ip": clientIP, "host": "-", "reason": "fail2ban_global",
			})
		}
		s.clearIPEvents(ctx, clientIP, globalJailKey)
	}
}

// binaryRequestMethod reports a request line nginx could not read as HTTP. It
// logs the bytes it cannot print as \xHH, so the method holds those escapes.
func binaryRequestMethod(method string) bool {
	if strings.Contains(method, `\x`) {
		return true
	}
	for i := 0; i < len(method); i++ {
		if method[i] < 0x20 || method[i] == 0x7f {
			return true
		}
	}
	return false
}

// warnGlobalJailInert says once every 10 minutes that the jail is armed but
// cannot act. Silence here would leave an operator believing it is protecting
// them; a line per request would drown the log.
func (s *Fail2banService) warnGlobalJailInert() {
	s.configMu.Lock()
	defer s.configMu.Unlock()
	if time.Since(s.lastInertWarning) < 10*time.Minute {
		return
	}
	s.lastInertWarning = time.Now()
	log.Printf("[Fail2ban/global] on, but counting nothing: Settings › Proxies in front is empty, so the address of a visitor cannot be relied on. Set it, or confirm on the page Fail2ban (unknown domains) that no CDN or reverse proxy sits in front of NPG, or turn it off.")
}

// banGlobally writes a ban with proxy_host_id NULL, which renders into every
// host's geo block.
//
// It goes through the repository rather than issuing SQL directly: the
// repository invalidates the cached ban list, and WAFAutoBanService's
// direct-SQL path does not — so a config regeneration triggered by a ban can
// read a 60s-stale list and render without it.
func (s *Fail2banService) banGlobally(ctx context.Context, ip, reason string, failCount, banTime int) error {
	// proxyHostID nil is what makes the ban global.
	banned, err := s.rateLimitRepo.BanAutoIP(ctx, nil, ip, reason, banTime, failCount)
	if err != nil {
		return err
	}

	if s.historyRepo != nil {
		isPermanent := banTime == 0
		event := &model.IPBanHistory{
			EventType:   model.BanEventTypeBan,
			IPAddress:   ip,
			ProxyHostID: nil,
			DomainName:  "",
			Reason:      reason,
			Source:      model.BanSourceFail2banGlobal,
			BanDuration: &banTime,
			ExpiresAt:   banned.ExpiresAt,
			IsPermanent: isPermanent,
			IsAuto:      true,
			FailCount:   &failCount,
		}
		if err := s.historyRepo.RecordBanEvent(ctx, event); err != nil {
			log.Printf("[Fail2ban/global] Warning: failed to record ban history: %v", err)
		}
	}
	if s.proxyHostService != nil {
		s.proxyHostService.RequestHostRefresh("")
	}
	return nil
}

// clearIPEvents resets the failure counter for an IP after the configured
// action has fired, so notify/log actions alert once per threshold window
// instead of on every subsequent failed request.
func (s *Fail2banService) clearIPEvents(ctx context.Context, ip string, hostID string) {
	if s.redisCache != nil && s.redisCache.IsReady() {
		key := fmt.Sprintf("%s:%s", hostID, ip)
		s.redisCache.ResetCounter(ctx, key)
	}
	s.mu.Lock()
	delete(s.ipEvents[hostID], ip)
	s.mu.Unlock()
}

// banIP adds an IP to the banned list (action=block only — notify/log are
// handled by the caller and never reach here)
func (s *Fail2banService) banIP(ctx context.Context, ip string, hostID string, reason string, failCount int, banTime int) error {
	if banTime < 0 {
		banTime = 0 // permanent, as for 0
	}
	// Through the repository, which also drops the cached ban list the host's
	// config is rendered from.
	banned, err := s.rateLimitRepo.BanAutoIP(ctx, &hostID, ip, reason, banTime, failCount)
	if err != nil {
		return fmt.Errorf("failed to insert banned IP: %w", err)
	}

	// Record ban history
	if s.historyRepo != nil {
		domainName := ""
		host, err := s.proxyHostRepo.GetByID(ctx, hostID)
		if err == nil && host != nil && len(host.DomainNames) > 0 {
			domainName = host.DomainNames[0]
		}

		historyEvent := &model.IPBanHistory{
			EventType:   model.BanEventTypeBan,
			IPAddress:   ip,
			ProxyHostID: &hostID,
			DomainName:  domainName,
			Reason:      reason,
			Source:      model.BanSourceFail2ban,
			BanDuration: &banTime,
			ExpiresAt:   banned.ExpiresAt,
			IsPermanent: banned.IsPermanent,
			IsAuto:      true,
			FailCount:   &failCount,
		}
		if err := s.historyRepo.RecordBanEvent(ctx, historyEvent); err != nil {
			log.Printf("[Fail2ban] Warning: Failed to record ban history: %v", err)
		}
	}

	if s.proxyHostService != nil {
		s.proxyHostService.RequestHostRefresh(hostID)
	}
	return nil
}

// cleanupOldEvents removes events outside the tracking window
func (s *Fail2banService) cleanupOldEvents() {
	s.configMu.RLock()
	configs := make(map[string]*model.Fail2banConfig)
	for k, v := range s.configCache {
		configs[k] = v
	}
	// The global jail counts under its own key, which configCache never holds.
	// Treating it as "no config" wiped its counts every minute, so without
	// Valkey a scanner had to reach max_retries within one tick.
	if g := s.globalConfig; g != nil && g.Enabled {
		configs[globalJailKey] = &model.Fail2banConfig{FindTime: g.FindTime}
	}
	s.configMu.RUnlock()

	s.mu.Lock()
	defer s.mu.Unlock()

	for hostID, ipMap := range s.ipEvents {
		config := configs[hostID]
		if config == nil {
			// No config, cleanup all events for this host
			delete(s.ipEvents, hostID)
			continue
		}

		findTime := time.Duration(config.FindTime) * time.Second
		windowStart := time.Now().Add(-findTime)

		for ip, events := range ipMap {
			var recent []time.Time
			for _, t := range events {
				if t.After(windowStart) {
					recent = append(recent, t)
				}
			}
			if len(recent) == 0 {
				delete(ipMap, ip)
			} else {
				ipMap[ip] = recent
			}
		}

		if len(ipMap) == 0 {
			delete(s.ipEvents, hostID)
		}
	}
}

// cleanupExpiredBans lifts every ban whose time is up, whoever set it: it
// deletes the rows, records the unban and renders the affected hosts again.
// This service does it for the manual and WAF bans too, because it always runs.
func (s *Fail2banService) cleanupExpiredBans(ctx context.Context) {
	expired, err := s.rateLimitRepo.DeleteExpiredBans(ctx)
	if err != nil {
		log.Printf("[Fail2ban] Failed to clean up expired bans: %v", err)
		// Go on with the rows that were read: they are deleted.
	}
	if len(expired) == 0 {
		return
	}
	log.Printf("[Fail2ban] Cleaned up %d expired bans", len(expired))

	for _, ban := range expired {
		if s.historyRepo != nil {
			event := &model.IPBanHistory{
				EventType:   model.BanEventTypeUnban,
				IPAddress:   ban.IPAddress,
				ProxyHostID: ban.ProxyHostID,
				Reason:      "Ban expired",
				Source:      model.BanSourceExpired,
				IsAuto:      true,
			}
			if err := s.historyRepo.RecordBanEvent(ctx, event); err != nil {
				log.Printf("[Fail2ban] Warning: Failed to record unban history for %s: %v", ban.IPAddress, err)
			}
		}
		if s.proxyHostService != nil {
			s.proxyHostService.RequestHostRefresh(derefString(ban.ProxyHostID))
		}
	}
}

// GetStats returns current fail2ban statistics
func (s *Fail2banService) GetStats() map[string]interface{} {
	s.configMu.RLock()
	enabledHosts := len(s.configCache)
	s.configMu.RUnlock()

	s.mu.RLock()
	trackedIPs := 0
	for _, ipMap := range s.ipEvents {
		trackedIPs += len(ipMap)
	}
	s.mu.RUnlock()

	return map[string]interface{}{
		"enabled_hosts": enabledHosts,
		"tracked_ips":   trackedIPs,
	}
}

// SetNotificationService wires notifications after construction. (#221)
func (s *Fail2banService) SetNotificationService(n *NotificationService) { s.notify = n }
