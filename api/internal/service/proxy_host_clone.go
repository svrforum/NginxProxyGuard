package service

import (
	"context"
	"errors"
	"fmt"
	"log"
	"sort"
	"strings"

	"nginx-proxy-guard/internal/model"
	"nginx-proxy-guard/internal/nginx"
)

// boolPtr returns a pointer to a bool value
func boolPtr(b bool) *bool {
	return &b
}

// resolveCloneContainerBinding decides the cloned host's container binding:
//   - explicit container in request    -> use it (request drives name+network)
//   - forward_host overridden, no name  -> clear (drop the source's stale binding)
//   - neither                           -> copy from source
//
// Mirrors the create/edit form semantics so a cloned host never carries a
// container binding that contradicts a manually typed forward_host. (Issue #153)
func resolveCloneContainerBinding(srcName, srcNetwork, reqName, reqNetwork *string, reqHost string) (*string, *string) {
	if reqName != nil {
		return reqName, reqNetwork
	}
	if reqHost != "" {
		return nil, nil
	}
	return srcName, srcNetwork
}

// validateCloneRequest checks the names and the backend a clone is asked to have.
func validateCloneRequest(req *model.CloneProxyHostRequest, names []string, stream bool) error {
	for _, name := range names {
		valid := model.ValidateDomainName(name)
		if stream {
			valid = model.ValidateStreamName(name)
		}
		if !valid {
			return fmt.Errorf("invalid proxy name format: %s", name)
		}
	}
	// The address of a container is looked up, whatever is sent with its name.
	container := req.ForwardContainerName != nil && *req.ForwardContainerName != ""
	if host := model.NormalizeForwardHost(req.ForwardHost); !container && host != "" && !model.ValidateHostnameOrIP(host) {
		return fmt.Errorf("invalid forward_host format")
	}
	return validateForwardScheme(req.ForwardScheme)
}

// ErrCloneNotApplied is Clone's answer when nginx refused the clone's config
// once its copied settings were in it. The clone is deleted again, so nothing
// is left behind that the running config does not carry (#362); the error
// says whether that delete failed.
var ErrCloneNotApplied = errors.New("the cloned proxy host's config was not applied")

// Clone creates a copy of an existing proxy host with new domain names
// It copies all related configurations including:
// - GeoRestriction, RateLimit, SecurityHeaders, BotFilter
// - Upstream (with servers), URIBlock (with rules)
// - WAF rule exclusions
//
// When the running nginx refuses the reload (nginx.ErrReloadRejected), the
// clone stays saved and is returned together with the error, as Create does.
func (s *ProxyHostService) Clone(ctx context.Context, sourceID string, req *model.CloneProxyHostRequest) (*model.ProxyHost, error) {
	// Get source host
	source, err := s.repo.GetByID(ctx, sourceID)
	if err != nil {
		return nil, fmt.Errorf("failed to get source proxy host: %w", err)
	}
	if source == nil {
		return nil, fmt.Errorf("source proxy host not found")
	}

	// Validate domain names
	var validDomains []string
	for _, d := range req.DomainNames {
		d = strings.TrimSpace(d)
		if d != "" {
			validDomains = append(validDomains, d)
		}
	}
	if len(validDomains) == 0 {
		return nil, fmt.Errorf("at least one valid domain name is required")
	}
	// What the request sets is checked as for a new host. What the source has
	// was, or is older than the check.
	if err := validateCloneRequest(req, validDomains, source.IsStream()); err != nil {
		return nil, err
	}

	// Check for duplicate domains
	if err := s.checkDomainsFree(ctx, validDomains, nil); err != nil {
		return nil, err
	}

	// Prepare certificate_id and SSL settings based on request
	var certificateID *string
	sslEnabled := false
	sslForceHTTPS := false
	createNewCert := req.CertProvider != "" // 'letsencrypt' or 'selfsigned'

	if req.CertificateID != nil && *req.CertificateID != "" {
		// User specified an existing certificate ID - enable SSL
		certificateID = req.CertificateID
		sslEnabled = true
		sslForceHTTPS = source.SSLForceHTTPS // Copy force HTTPS setting from source
		createNewCert = false                // Don't create new cert if existing one is specified
	}
	// If no certificate specified and not creating new cert, SSL remains disabled
	if source.IsStream() {
		certificateID = nil
		sslEnabled = false
		sslForceHTTPS = false
		createNewCert = false
	}

	// The clone keeps the source's ForwardAuth sign-in: a copy of a host
	// behind one must not open without it. Authelia and Authentik need SSL,
	// so a clone that gets a new certificate takes them once it has one,
	// and a clone with no certificate is refused.
	var authProviderID *string
	var authBypassPaths []string
	authLater := false
	if !source.IsStream() && source.AuthProviderID != nil && *source.AuthProviderID != "" {
		authProviderID = source.AuthProviderID
		authBypassPaths = []string(source.AuthBypassPaths)
		if kind := s.sslOnlyAuthProvider(ctx, *authProviderID); kind != "" && !sslEnabled {
			if !createNewCert {
				return nil, fmt.Errorf("conflict: the source host signs in through %s, which needs SSL; choose a certificate for the clone", kind)
			}
			authLater = true
		}
	}
	createAuthProviderID, createAuthBypassPaths := authProviderID, authBypassPaths
	if authLater {
		createAuthProviderID, createAuthBypassPaths = nil, nil
	}

	// Use provided forward settings or copy from source
	forwardScheme := source.ForwardScheme
	forwardHost := source.ForwardHost
	forwardPort := source.ForwardPort
	streamListenHost := source.StreamListenHost
	streamListenPort := source.StreamListenPort
	streamProtocol := source.StreamProtocol

	if req.ForwardScheme != "" {
		forwardScheme = req.ForwardScheme
	}
	if req.ForwardHost != "" {
		forwardHost = req.ForwardHost
	}
	if req.ForwardPort > 0 {
		forwardPort = req.ForwardPort
	}
	if source.IsStream() {
		if req.StreamListenHost != "" {
			streamListenHost = req.StreamListenHost
		}
		if req.StreamListenPort > 0 {
			streamListenPort = req.StreamListenPort
		}
		if req.StreamProtocol != "" {
			streamProtocol = req.StreamProtocol
			forwardScheme = req.StreamProtocol
		}
	}

	cloneContainerName, cloneContainerNetwork := resolveCloneContainerBinding(
		source.ForwardContainerName, source.ForwardContainerNetwork,
		req.ForwardContainerName, req.ForwardContainerNetwork, req.ForwardHost,
	)

	// Create the new proxy host with copied settings
	createReq := &model.CreateProxyHostRequest{
		ProxyType:                 source.ProxyType,
		DomainNames:               validDomains,
		Tags:                      []string(source.Tags),
		ForwardScheme:             forwardScheme,
		ForwardHost:               forwardHost,
		ForwardContainerName:      cloneContainerName,
		ForwardContainerNetwork:   cloneContainerNetwork,
		ForwardPort:               forwardPort,
		StreamListenHost:          streamListenHost,
		StreamListenPort:          streamListenPort,
		StreamProtocol:            streamProtocol,
		StreamSSLPreread:          source.StreamSSLPreread,
		StreamAcceptProxyProtocol: source.StreamAcceptProxyProtocol,
		StreamSendProxyProtocol:   source.StreamSendProxyProtocol,
		StreamProxyConnectTimeout: source.StreamProxyConnectTimeout,
		StreamProxyTimeout:        source.StreamProxyTimeout,
		SSLEnabled:                sslEnabled,
		SSLForceHTTPS:             sslForceHTTPS,
		SSLHTTP2:                  source.SSLHTTP2,
		SSLHTTP3:                  source.SSLHTTP3,
		CertificateID:             certificateID,
		AllowWebsocketUpgrade:     source.AllowWebsocketUpgrade,
		CacheEnabled:              source.CacheEnabled,
		CacheStaticOnly:           source.CacheStaticOnly,
		CacheTTL:                  source.CacheTTL,
		BlockExploits:             source.BlockExploits,
		BlockExploitsExceptions:   source.BlockExploitsExceptions,
		WAFEnabled:                source.WAFEnabled,
		WAFMode:                   source.WAFMode,
		WAFParanoiaLevel:          source.WAFParanoiaLevel,
		WAFAnomalyThreshold:       source.WAFAnomalyThreshold,
		WAFUseGlobal:              source.WAFUseGlobal, // dropped, a clone stopped following the global WAF (#426)
		AccessListID:              source.AccessListID,
		AuthProviderID:            createAuthProviderID,
		AuthBypassPaths:           createAuthBypassPaths,
		AdvancedConfig:            source.AdvancedConfig,
		ProxyConnectTimeout:       source.ProxyConnectTimeout,
		ProxySendTimeout:          source.ProxySendTimeout,
		ProxyReadTimeout:          source.ProxyReadTimeout,
		ProxyBuffering:            source.ProxyBuffering,
		ProxyRequestBuffering:     source.ProxyRequestBuffering,
		ClientMaxBodySize:         source.ClientMaxBodySize,
		ProxyMaxTempFileSize:      source.ProxyMaxTempFileSize,
		// Held off until the sign-in is attached, so the clone is never
		// served without it.
		Enabled: source.Enabled && !authLater,
	}

	// Create the new host
	newHost, err := s.Create(ctx, createReq)
	if err != nil && (newHost == nil || !errors.Is(err, nginx.ErrReloadRejected)) {
		return nil, fmt.Errorf("failed to create cloned proxy host: %w", err)
	}
	// A reload nginx refused leaves the new host saved (Create keeps it):
	// copy the rest of the source too, so that what is saved is the whole
	// clone, and report the refusal at the end.
	rejected := err

	// Request new certificate if requested
	// Request new certificate if provider is specified
	if createNewCert && s.certService != nil {
		// Determine provider type
		provider := model.CertProviderLetsEncrypt
		if req.CertProvider == "selfsigned" {
			provider = model.CertProviderSelfSigned
		}

		// The clone's certificate takes the key type of the source's Let's
		// Encrypt certificate (#364): a clone of an ECDSA host stays ECDSA.
		keyType := ""
		if provider == model.CertProviderLetsEncrypt && source.CertificateID != nil && s.certRepo != nil {
			if srcCert, err := s.certRepo.GetByID(ctx, *source.CertificateID); err == nil && srcCert != nil && srcCert.Provider == model.CertProviderLetsEncrypt {
				keyType = srcCert.KeyType
			}
		}

		certReq := &model.CreateCertificateRequest{
			DomainNames:   validDomains,
			Provider:      provider,
			AutoRenew:     provider == model.CertProviderLetsEncrypt,
			DNSProviderID: req.DNSProviderID,
			KeyType:       keyType,
		}
		cert, certErr := s.certService.Create(ctx, certReq)
		if certErr != nil {
			log.Printf("[Clone] Failed to create certificate request: %v", certErr)
			// Don't fail the clone, just log the error
			// The host will be created without SSL, user can request certificate later
		} else {
			log.Printf("[Clone] Certificate request created: %s (provider: %s) for domains %v", cert.ID, provider, validDomains)
			// Update the host with the new certificate ID
			// The certificate is pending/issued, SSL will be enabled when cert is ready
			updateReq := &model.UpdateProxyHostRequest{
				CertificateID: &cert.ID,
				SSLEnabled:    boolPtr(true),
				SSLForceHTTPS: &source.SSLForceHTTPS,
			}
			if _, updateErr := s.repo.Update(ctx, newHost.ID, updateReq); updateErr != nil {
				log.Printf("[Clone] Failed to update host with certificate: %v", updateErr)
			}
		}
	}

	// Authelia or Authentik, held back until the clone had SSL. It is
	// attached even when the certificate request failed: the clone then
	// cannot sign anyone in until it has SSL, rather than opening without
	// a sign-in.
	if authLater {
		authReq := &model.UpdateProxyHostRequest{AuthProviderID: authProviderID, AuthBypassPaths: authBypassPaths, Enabled: &source.Enabled}
		if _, err := s.repo.Update(ctx, newHost.ID, authReq); err != nil {
			log.Printf("[WARN] Failed to attach the sign-in to the clone, rolling back: %v", err)
			if delErr := s.Delete(ctx, newHost.ID); delErr != nil {
				log.Printf("[ERROR] Rollback failed: could not delete cloned host %s: %v", newHost.ID, delErr)
			}
			return nil, fmt.Errorf("failed to attach the source's sign-in to the clone: %w", err)
		}
	}

	// Clone related configurations. With a server list the host's own address is
	// not used, so a clone that was given another address gets that one, no list.
	sameBackend := newHost.ForwardHost == source.ForwardHost && newHost.ForwardPort == source.ForwardPort
	if err := s.cloneRelatedConfigs(ctx, sourceID, newHost.ID, sameBackend); err != nil {
		// Rollback: delete the newly created host
		log.Printf("[WARN] Failed to clone related configs, rolling back: %v", err)
		if delErr := s.Delete(ctx, newHost.ID); delErr != nil {
			log.Printf("[ERROR] Rollback failed: could not delete cloned host %s: %v", newHost.ID, delErr)
		}
		return nil, fmt.Errorf("failed to clone related configurations: %w", err)
	}
	// The copied lists' domain names (#320) get the new host's scopes before
	// its config is written.
	s.syncClonedDNSNames(ctx, newHost.ID)

	// Regenerate nginx config to include cloned settings
	if source.Enabled {
		if _, err := s.Update(ctx, newHost.ID, nil); err != nil {
			if !errors.Is(err, nginx.ErrReloadRejected) {
				// nginx -t refused the clone with its copied settings. Take
				// it back out instead of answering 201 for a host whose
				// config never applied (#362).
				log.Printf("[WARN] Failed to apply the cloned host's config, rolling back: %v", err)
				if delErr := s.Delete(ctx, newHost.ID); delErr != nil {
					log.Printf("[ERROR] Rollback failed: could not delete cloned host %s: %v", newHost.ID, delErr)
					return nil, fmt.Errorf("%w, and removing clone %s failed too (%v): %w", ErrCloneNotApplied, newHost.ID, delErr, err)
				}
				return nil, fmt.Errorf("%w, so the clone was removed: %w", ErrCloneNotApplied, err)
			}
			if rejected == nil {
				rejected = err
			}
		}
	}

	if rejected != nil {
		return newHost, fmt.Errorf("apply the cloned proxy host: %w", rejected)
	}

	// Return fresh host data
	return s.GetByID(ctx, newHost.ID)
}

// SetDNSEntries wires the DNS entry service (#320): a clone hands the
// domain names of the lists it copied to it, under the new host's scopes.
// Without it the names are copied, and the next DNS check writes their
// files.
func (s *ProxyHostService) SetDNSEntries(svc dnsScopeSyncer) {
	if dnsSyncerMissing(svc) {
		return
	}
	s.dns = svc
}

// HostDNSNames returns the domain names (#320) of a host's own exception
// lists, by scope: prio:<id> (priority allow), rl:<id> (rate limit
// exceptions) and uri:<id> (URI block exceptions), each only when it has
// names. A list the service has no repository for is skipped.
func (s *ProxyHostService) HostDNSNames(ctx context.Context, hostID string) (map[string][]string, error) {
	out := make(map[string][]string)
	if s.geoRepo != nil {
		geo, err := s.geoRepo.GetByProxyHostID(ctx, hostID)
		if err != nil {
			return nil, fmt.Errorf("read the geo restriction: %w", err)
		}
		if geo != nil && len(geo.AllowedHostnames) > 0 {
			out[hostDNSScope(model.DNSScopeKindPriority, geo.ProxyHostID)] = geo.AllowedHostnames
		}
	}
	if s.rateLimitRepo != nil {
		rl, err := s.rateLimitRepo.GetByProxyHostID(ctx, hostID)
		if err != nil {
			return nil, fmt.Errorf("read the rate limit: %w", err)
		}
		if rl != nil && len(rl.WhitelistHostnames) > 0 {
			out[rateLimitDNSScope(rl.ProxyHostID)] = rl.WhitelistHostnames
		}
	}
	if s.uriBlockRepo != nil {
		ub, err := s.uriBlockRepo.GetByProxyHostID(ctx, hostID)
		if err != nil {
			return nil, fmt.Errorf("read the URI block: %w", err)
		}
		if ub != nil && len(ub.ExceptionHostnames) > 0 {
			out[uriBlockDNSScope(ub.ProxyHostID)] = ub.ExceptionHostnames
		}
	}
	return out, nil
}

// syncClonedDNSNames hands the domain names of a clone's lists
// (HostDNSNames) to the DNS entry service, one scope at a time in scope
// order. A failure is logged: the next DNS check does the same from the
// database.
func (s *ProxyHostService) syncClonedDNSNames(ctx context.Context, hostID string) {
	if s.dns == nil {
		return
	}
	names, err := s.HostDNSNames(ctx, hostID)
	if err != nil {
		log.Printf("[DNSEntries] WARN: the clone %s is saved, but its domains were not handed over (%v); the next DNS check writes their files", hostID, err)
		return
	}
	scopes := make([]string, 0, len(names))
	for scope := range names {
		scopes = append(scopes, scope)
	}
	sort.Strings(scopes)
	for _, scope := range scopes {
		syncDNSScope(ctx, s.dns, scope, false, names[scope])
	}
}

// sslOnlyAuthProvider returns the type of a ForwardAuth provider that only
// works on an SSL host (validateAuthProviderConflict), or "".
func (s *ProxyHostService) sslOnlyAuthProvider(ctx context.Context, id string) string {
	if s.authProviderRepo == nil {
		return ""
	}
	ap, err := s.authProviderRepo.GetByID(ctx, id)
	if err != nil || ap == nil || (ap.Type != "authelia" && ap.Type != "authentik") {
		return ""
	}
	return ap.Type
}

// cloneRelatedConfigs copies all related configurations from source to target host
func (s *ProxyHostService) cloneRelatedConfigs(ctx context.Context, sourceID, targetID string, withUpstream bool) error {
	// Clone GeoRestriction
	if s.geoRepo != nil {
		geo, err := s.geoRepo.GetByProxyHostID(ctx, sourceID)
		if err != nil {
			log.Printf("[Clone] Failed to get geo restriction: %v", err)
		} else if geo != nil {
			geoReq := &model.CreateGeoRestrictionRequest{
				Mode:            geo.Mode,
				Countries:       geo.Countries,
				AllowedIPs:      geo.AllowedIPs,
				AllowPrivateIPs: &geo.AllowPrivateIPs,
				AllowSearchBots: &geo.AllowSearchBots,
				Enabled:         &geo.Enabled,
				ChallengeMode:   &geo.ChallengeMode,
				// As for the rate limit below: without it a host that turned
				// the global default off, or overrode it, came back following
				// it (#426).
				DisableGlobal: &geo.DisableGlobal,

				AllowedHostnames: &geo.AllowedHostnames,
			}
			if _, err := s.geoRepo.Upsert(ctx, targetID, geoReq); err != nil {
				log.Printf("[Clone] Failed to clone geo restriction: %v", err)
			}
		}
	}

	// Clone RateLimit
	if s.rateLimitRepo != nil {
		rl, err := s.rateLimitRepo.GetByProxyHostID(ctx, sourceID)
		if err != nil {
			log.Printf("[Clone] Failed to get rate limit: %v", err)
		} else if rl != nil {
			rlReq := &model.CreateRateLimitRequest{
				Enabled:           &rl.Enabled,
				RequestsPerSecond: rl.RequestsPerSecond,
				BurstSize:         rl.BurstSize,
				ZoneSize:          rl.ZoneSize,
				LimitBy:           rl.LimitBy,
				LimitResponse:     rl.LimitResponse,
				WhitelistIPs:      &rl.WhitelistIPs,
				// Without this the insert's COALESCE($9, FALSE) put every clone
				// of a Disable-mode host (enabled=false, disable_global=true)
				// into INHERIT: the copy silently picked the global rate limit
				// back up while looking identical in the UI list.
				DisableGlobal: &rl.DisableGlobal,

				WhitelistHostnames: &rl.WhitelistHostnames,
			}
			if _, err := s.rateLimitRepo.Upsert(ctx, targetID, rlReq); err != nil {
				log.Printf("[Clone] Failed to clone rate limit: %v", err)
			}
		}
	}

	// Clone Fail2ban. Without it a host with its own jail came back
	// following the global one, or with no jail at all (#426).
	if s.rateLimitRepo != nil {
		f2b, err := s.rateLimitRepo.GetFail2banByProxyHostID(ctx, sourceID)
		if err != nil {
			log.Printf("[Clone] Failed to get fail2ban: %v", err)
		} else if f2b != nil {
			f2bReq := &model.CreateFail2banRequest{
				Enabled:    &f2b.Enabled,
				MaxRetries: f2b.MaxRetries,
				FindTime:   f2b.FindTime,
				BanTime:    &f2b.BanTime,
				FailCodes:  f2b.FailCodes,
				Action:     f2b.Action,
				UseGlobal:  &f2b.UseGlobal,
			}
			if _, err := s.rateLimitRepo.UpsertFail2ban(ctx, targetID, f2bReq); err != nil {
				log.Printf("[Clone] Failed to clone fail2ban: %v", err)
			}
		}
	}

	// Clone SecurityHeaders
	if s.securityHeadersRepo != nil {
		sh, err := s.securityHeadersRepo.GetByProxyHostID(ctx, sourceID)
		if err != nil {
			log.Printf("[Clone] Failed to get security headers: %v", err)
		} else if sh != nil {
			shReq := &model.CreateSecurityHeadersRequest{
				Enabled:               &sh.Enabled,
				HSTSEnabled:           &sh.HSTSEnabled,
				HSTSMaxAge:            sh.HSTSMaxAge,
				HSTSIncludeSubdomains: &sh.HSTSIncludeSubdomains,
				HSTSPreload:           &sh.HSTSPreload,
				XFrameOptions:         sh.XFrameOptions,
				XContentTypeOptions:   &sh.XContentTypeOptions,
				XXSSProtection:        &sh.XXSSProtection,
				ReferrerPolicy:        sh.ReferrerPolicy,
				ContentSecurityPolicy: sh.ContentSecurityPolicy,
				PermissionsPolicy:     sh.PermissionsPolicy,
				CustomHeaders:         sh.CustomHeaders,
				DisableGlobal:         &sh.DisableGlobal,
			}
			if _, err := s.securityHeadersRepo.Upsert(ctx, targetID, shReq); err != nil {
				log.Printf("[Clone] Failed to clone security headers: %v", err)
			}
		}
	}

	// Clone BotFilter
	if s.botFilterRepo != nil {
		bf, err := s.botFilterRepo.GetByProxyHostID(ctx, sourceID)
		if err != nil {
			log.Printf("[Clone] Failed to get bot filter: %v", err)
		} else if bf != nil {
			bfReq := &model.CreateBotFilterRequest{
				Enabled:                &bf.Enabled,
				BlockBadBots:           &bf.BlockBadBots,
				BlockAIBots:            &bf.BlockAIBots,
				AllowSearchEngines:     &bf.AllowSearchEngines,
				BlockSuspiciousClients: &bf.BlockSuspiciousClients,
				CustomBlockedAgents:    bf.CustomBlockedAgents,
				CustomAllowedAgents:    bf.CustomAllowedAgents,
				ChallengeSuspicious:    &bf.ChallengeSuspicious,
				DisableGlobal:          &bf.DisableGlobal,
			}
			if _, err := s.botFilterRepo.Upsert(ctx, targetID, bfReq); err != nil {
				log.Printf("[Clone] Failed to clone bot filter: %v", err)
			}
		}
	}

	// Clone Upstream
	if s.upstreamRepo != nil && withUpstream {
		up, err := s.upstreamRepo.GetByProxyHostID(ctx, sourceID)
		if err != nil {
			log.Printf("[Clone] Failed to get upstream: %v", err)
		} else if up != nil && len(up.Servers) > 0 {
			servers := make([]model.CreateUpstreamServerRequest, len(up.Servers))
			for i, srv := range up.Servers {
				servers[i] = model.CreateUpstreamServerRequest{
					Address:     srv.Address,
					Port:        srv.Port,
					Weight:      srv.Weight,
					MaxFails:    srv.MaxFails,
					FailTimeout: srv.FailTimeout,
					IsBackup:    srv.IsBackup,
					IsDown:      srv.IsDown,
				}
			}
			// No name: Upsert derives one from the clone's id. The source's
			// name would declare its upstream block twice, and nginx then
			// refuses every config at once (#362).
			upReq := &model.CreateUpstreamRequest{
				Scheme:                    up.Scheme,
				Servers:                   servers,
				LoadBalance:               up.LoadBalance,
				HealthCheckEnabled:        &up.HealthCheckEnabled,
				HealthCheckInterval:       up.HealthCheckInterval,
				HealthCheckTimeout:        up.HealthCheckTimeout,
				HealthCheckPath:           up.HealthCheckPath,
				HealthCheckExpectedStatus: up.HealthCheckExpectedStatus,
				Keepalive:                 up.Keepalive,
			}
			if _, err := s.upstreamRepo.Upsert(ctx, targetID, upReq); err != nil {
				log.Printf("[Clone] Failed to clone upstream: %v", err)
			}
		}
	}

	// Clone URIBlock
	if s.uriBlockRepo != nil {
		ub, err := s.uriBlockRepo.GetByProxyHostID(ctx, sourceID)
		if err != nil {
			log.Printf("[Clone] Failed to get URI block: %v", err)
		} else if ub != nil && len(ub.Rules) > 0 {
			ubReq := &model.CreateURIBlockRequest{
				Enabled:         &ub.Enabled,
				Rules:           ub.Rules,
				ExceptionIPs:    ub.ExceptionIPs,
				AllowPrivateIPs: &ub.AllowPrivateIPs,

				ExceptionHostnames: &ub.ExceptionHostnames,
			}
			if _, err := s.uriBlockRepo.Upsert(ctx, targetID, ubReq); err != nil {
				log.Printf("[Clone] Failed to clone URI block: %v", err)
			}
		}
	}

	// Clone cloud provider blocking. It shares the geo row, but not its request.
	if s.cloudProviderRepo != nil {
		cloud, err := s.cloudProviderRepo.GetCloudProviderBlockingSettings(ctx, sourceID)
		if err != nil {
			log.Printf("[Clone] Failed to get cloud provider blocking: %v", err)
		} else if cloud != nil && (len(cloud.BlockedProviders) > 0 || cloud.CloudDisableGlobal) {
			if err := s.cloudProviderRepo.SetCloudProviderBlockingSettings(ctx, targetID, cloud); err != nil {
				log.Printf("[Clone] Failed to clone cloud provider blocking: %v", err)
			}
		}
	}

	// Exploit rule exceptions, block lists left out for the host, log
	// collection rules, its own CAPTCHA keys and the outage alert switch.
	if err := s.repo.CopyOwnRows(ctx, sourceID, targetID); err != nil {
		log.Printf("[Clone] Failed to clone the host's remaining settings: %v", err)
	}

	// Clone WAF Rule Exclusions
	if s.wafRepo != nil {
		exclusions, err := s.wafRepo.GetExclusionsByProxyHost(ctx, sourceID)
		if err != nil {
			log.Printf("[Clone] Failed to get WAF exclusions: %v", err)
		} else {
			for _, ex := range exclusions {
				// Carry the scope. Dropping it silently widened an exemption
				// that covered one path into one covering the whole host, so a
				// cloned host lost the CRS rule everywhere. (#286)
				exReq := &model.CreateWAFRuleExclusionRequest{
					RuleID:          ex.RuleID,
					RuleCategory:    ex.RuleCategory,
					RuleDescription: ex.RuleDescription,
					Reason:          ex.Reason + " (cloned)",
					ScopeType:       ex.ScopeType,
					ScopeValue:      ex.ScopeValue,
				}
				if _, err := s.wafRepo.CreateExclusion(ctx, targetID, exReq); err != nil {
					log.Printf("[Clone] Failed to clone WAF exclusion for rule %d: %v", ex.RuleID, err)
				}
			}
		}
	}

	return nil
}
