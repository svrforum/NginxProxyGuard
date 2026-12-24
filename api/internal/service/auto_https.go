package service

import (
	"context"
	"errors"
	"fmt"
	"log"
	"net"
	"net/netip"
	"os"
	"slices"
	"strings"
	"sync"
	"time"

	"golang.org/x/net/publicsuffix"

	"nginx-proxy-guard/internal/dnsentry"
	"nginx-proxy-guard/internal/model"
	"nginx-proxy-guard/internal/nginx"
	"nginx-proxy-guard/internal/repository"
	"nginx-proxy-guard/pkg/acme"
)

// AutoHTTPS gets web hosts their HTTPS: the operator says which domain, NPG
// finds or obtains the certificate. The host comes first. It answers over HTTP
// until the certificate is there, and a certificate that cannot be obtained
// costs the site nothing but HTTPS.
type AutoHTTPS struct {
	hosts    *ProxyHostService
	certs    *CertificateService
	certRepo *repository.CertificateRepository
	dns      *repository.DNSProviderRepository
	tunnel   *repository.CloudflareTunnelRepository
	settings *repository.SystemSettingsRepository
	audit    *AuditService // set with SetAudit

	published publishedFunc // nil: see CertificateService.published
	// seen keeps what was published for a name for a minute: the screen asks
	// before the host is created, and creating it asks again.
	seen sync.Map // name -> publishedName
	// waiting holds the certificates that wait for their names to appear in DNS.
	waiting sync.Map // certificate id -> struct{}
	// ordered holds the certificates a host is without so far. One that has been
	// issued stays on its way until nginx serves it (Served): the site is said
	// to open over HTTPS only once it does.
	ordered sync.Map // certificate id -> struct{}
}

type publishedName struct {
	addrs []netip.Addr
	known bool
	at    time.Time
}

func NewAutoHTTPS(hosts *ProxyHostService, certs *CertificateService, certRepo *repository.CertificateRepository, dns *repository.DNSProviderRepository, tunnel *repository.CloudflareTunnelRepository, settings *repository.SystemSettingsRepository) *AutoHTTPS {
	a := &AutoHTTPS{hosts: hosts, certs: certs, certRepo: certRepo, dns: dns, tunnel: tunnel, settings: settings}
	if os.Getenv(acme.DirectoryURLVariable) == "" {
		a.published = dnsentry.Published
	}
	return a
}

// SetAudit has every certificate that is ordered recorded, with the user the
// context names (ContextWithAudit).
func (a *AutoHTTPS) SetAudit(audit *AuditService) { a.audit = audit }

// Published returns a name's addresses in public DNS, asked of its zone's own
// servers (dnsentry.Published). known is false when that was not found out.
func (a *AutoHTTPS) Published(ctx context.Context, name string) (addrs []netip.Addr, known bool) {
	if a.published == nil {
		return nil, false
	}
	name = strings.ToLower(name)
	if v, ok := a.seen.Load(name); ok {
		if p := v.(publishedName); time.Since(p.at) < time.Minute {
			return p.addrs, p.known
		}
	}
	addrs, known = a.published(ctx, name)
	if known {
		a.seen.Store(name, publishedName{addrs, known, time.Now()})
	} else {
		a.seen.Delete(name)
	}
	return addrs, known
}

// Ways visitors reach a host, as far as they decide how its certificate is got.
const (
	reachedDirectly = ""
	reachedByTunnel = "tunnel" // NPG's Cloudflare tunnel
	reachedAtHome   = "home"   // the name leads into a private network
)

// reached finds out how visitors reach the names. The answer without DNS is the
// one that was always assumed.
func (a *AutoHTTPS) reached(ctx context.Context, names []string, tunnel bool) string {
	home := len(names) > 0
	for _, name := range names {
		if strings.HasPrefix(name, "*.") || !model.IsPublicName(name) {
			home = false
			continue
		}
		addrs, known := a.Published(ctx, name)
		if tunnel && (!known || len(addrs) == 0 || slices.ContainsFunc(addrs, model.IsCloudflare)) {
			return reachedByTunnel
		}
		home = home && len(addrs) > 0 && !slices.ContainsFunc(addrs, func(ip netip.Addr) bool { return !model.IsHomeAddress(ip) })
	}
	switch {
	case home:
		return reachedAtHome
	case tunnel && !slices.ContainsFunc(names, func(n string) bool { return !strings.HasPrefix(n, "*.") }):
		return reachedByTunnel // only wildcards: nothing to look at
	}
	return reachedDirectly
}

// Plan says how a host with these names would get HTTPS. mayOrder: the caller
// may order certificates; linking one that is there needs no such right.
func (a *AutoHTTPS) Plan(ctx context.Context, names []string, mayOrder bool) (*model.HTTPSPlan, error) {
	certs, err := a.certRepo.Usable(ctx)
	if err != nil {
		return nil, err
	}
	providers, _, err := a.dns.List(ctx, 1, 100)
	if err != nil {
		return nil, err
	}
	tunnel, err := a.tunnel.GetSingleton(ctx)
	if err != nil {
		return nil, err
	}
	reached := a.reached(ctx, names, tunnel.Enabled)
	if reached == reachedDirectly && slices.ContainsFunc(names, model.IsPublicName) {
		// Visitors come straight here. Through Cloudflare nobody but Cloudflare
		// sees the certificate, and at home the operator's own authority may be
		// known to every device.
		certs = slices.DeleteFunc(certs, func(c model.Certificate) bool {
			return c.Provider == model.CertProviderCustom && coversAll(c.DomainNames, names) && !publiclyTrusted(&c) && !a.throughCloudflare(ctx, names)
		})
	}
	plan := planHTTPS(names, certs, providers, reached)
	if !mayOrder && plan.Method != model.HTTPSExisting && plan.Method != model.HTTPSNone {
		plan = &model.HTTPSPlan{Method: model.HTTPSNone, Reason: "needs_permission", Tunnel: plan.Tunnel}
	}
	if settings, err := a.settings.Get(ctx); err == nil && (plan.Method == model.HTTPSWeb || plan.Method == model.HTTPSDNS) {
		plan.Staging = settings.ACMEStaging
	}
	return plan, nil
}

// throughCloudflare reports whether every public name leads to Cloudflare.
func (a *AutoHTTPS) throughCloudflare(ctx context.Context, names []string) bool {
	return !slices.ContainsFunc(names, func(name string) bool {
		addrs, _ := a.addresses(ctx, name)
		return model.IsPublicName(name) && !slices.ContainsFunc(addrs, model.IsCloudflare)
	})
}

// planHTTPS decides without looking anything up. certs are the usable ones,
// the longest valid first.
func planHTTPS(names []string, certs []model.Certificate, providers []model.DNSProvider, reached string) *model.HTTPSPlan {
	plan := &model.HTTPSPlan{Tunnel: reached == reachedByTunnel}
	for i := range certs {
		c := &certs[i]
		// Behind the tunnel nobody looks at the certificate; elsewhere browsers
		// refuse one nobody trusts.
		if (c.Provider != model.CertProviderSelfSigned && !c.Test || plan.Tunnel) && coversAll(c.DomainNames, names) {
			plan.Method = model.HTTPSExisting
			plan.Certificate = &model.HTTPSPlanCertificate{ID: c.ID, Name: strings.Join(c.DomainNames, ", "), ExpiresAt: c.ExpiresAt}
			return plan
		}
	}
	wildcard := false
	for _, name := range names {
		if !model.IsPublicName(name) {
			plan.Method, plan.Reason = model.HTTPSNone, "not_public"
			return plan
		}
		wildcard = wildcard || strings.HasPrefix(name, "*.")
	}
	provider, known := dnsProviderFor(names, certs, providers)
	switch {
	case provider != nil && (known || wildcard || reached != reachedDirectly):
		plan.Method = model.HTTPSDNS
		plan.DNSProvider = &model.HTTPSPlanProvider{ID: provider.ID, Name: provider.Name}
	case plan.Tunnel:
		// The tunnel talks HTTPS to nginx, where Let's Encrypt's check over
		// port 80 cannot arrive.
		plan.Method = model.HTTPSSelfSigned
	case wildcard:
		plan.Method, plan.Reason = model.HTTPSNone, "needs_dns_provider"
	case reached == reachedAtHome:
		plan.Method, plan.Reason = model.HTTPSNone, "private_address"
	default:
		plan.Method = model.HTTPSWeb
	}
	return plan
}

func coversAll(certNames, names []string) bool {
	for _, name := range names {
		if !model.CertificateCovers(certNames, name) {
			return false
		}
	}
	return true
}

// dnsProviderFor returns the DNS provider to check the names with. known: it
// has obtained a certificate for the domain of every name before, so it holds
// these zones. Otherwise it is the default one, or the only one.
func dnsProviderFor(names []string, certs []model.Certificate, providers []model.DNSProvider) (provider *model.DNSProvider, known bool) {
	usable := map[string]*model.DNSProvider{}
	for i := range providers {
		p := &providers[i]
		if p.ProviderType == model.DNSProviderInfomaniak || p.ProviderType == model.DNSProviderManual {
			continue // these cannot write the record
		}
		usable[p.ID] = p
		if p.IsDefault || provider == nil && len(providers) == 1 {
			provider = p
		}
	}
	held := map[string]map[string]bool{} // provider -> domains it obtained certificates for
	for i := range certs {
		id := certs[i].DNSProviderID
		if id == nil || usable[*id] == nil {
			continue
		}
		if held[*id] == nil {
			held[*id] = map[string]bool{}
		}
		for _, name := range certs[i].DomainNames {
			held[*id][registeredDomain(name)] = true
		}
	}
	for i := range certs { // in their order, so the answer is always the same
		if id := certs[i].DNSProviderID; id != nil && usable[*id] != nil && !slices.ContainsFunc(names, func(name string) bool {
			zone := registeredDomain(name)
			return zone == "" || !held[*id][zone]
		}) {
			return usable[*id], true
		}
	}
	return provider, false
}

// registeredDomain returns the part of a name one owner registered, "" when it
// has none: example.co.kr for app.example.co.kr.
func registeredDomain(name string) string {
	domain, err := publicsuffix.EffectiveTLDPlusOne(strings.ToLower(strings.TrimPrefix(name, "*.")))
	if err != nil {
		return ""
	}
	return domain
}

// ErrAutoHTTPSRequest is a request that asks for automatic HTTPS and picks a
// certificate as well.
var ErrAutoHTTPSRequest = errors.New("invalid request: auto_https cannot be combined with ssl_enabled or certificate_id")

// NoHTTPSError says why a host cannot get HTTPS by itself (HTTPSPlan.Reason).
type NoHTTPSError struct{ Reason string }

func (e *NoHTTPSError) Error() string { return "no certificate is possible: " + e.Reason }

// prepare returns the certificate of a plan: the existing one, or a new row that
// nothing was ordered for yet.
func (a *AutoHTTPS) prepare(ctx context.Context, plan *model.HTTPSPlan, names []string, keyType string) (id string, ordered *model.Certificate, err error) {
	if plan.Method == model.HTTPSExisting {
		return plan.Certificate.ID, nil, nil
	}
	req := &model.CreateCertificateRequest{DomainNames: names, Provider: model.CertProviderLetsEncrypt, AutoRenew: true, KeyType: keyType}
	if plan.Method == model.HTTPSSelfSigned {
		req.Provider, req.KeyType = model.CertProviderSelfSigned, ""
	}
	if plan.DNSProvider != nil {
		req.DNSProviderID = &plan.DNSProvider.ID
	}
	cert, err := a.certs.Prepare(ctx, req)
	if err != nil {
		return "", nil, err
	}
	return cert.ID, cert, nil
}

// discard removes a certificate row nothing was ordered for.
func (a *AutoHTTPS) discard(ctx context.Context, cert *model.Certificate) {
	if cert == nil {
		return
	}
	if err := a.certRepo.Delete(context.WithoutCancel(ctx), cert.ID); err != nil {
		log.Printf("[AutoHTTPS] Could not remove a certificate prepared for a refused host: %v", err)
	}
}

// CreateHost creates a web host with AutoHTTPS set. Without a way to HTTPS the
// host is created with HTTP. Like Create, it returns the saved host together
// with nginx.ErrReloadRejected.
func (a *AutoHTTPS) CreateHost(ctx context.Context, req *model.CreateProxyHostRequest, mayOrder bool) (*model.ProxyHost, error) {
	if req.SSLEnabled || req.CertificateID != nil && *req.CertificateID != "" {
		return nil, ErrAutoHTTPSRequest
	}
	names := nonEmpty(req.DomainNames)
	if len(names) == 0 || req.ProxyType == model.ProxyTypeStream {
		return a.hosts.Create(ctx, req) // refuses the first; the second has no HTTPS
	}
	plan, err := a.Plan(ctx, names, mayOrder)
	if err != nil {
		return nil, fmt.Errorf("failed to plan HTTPS: %w", err)
	}
	if plan.Method == model.HTTPSNone {
		return a.hosts.Create(ctx, req)
	}
	certID, cert, err := a.prepare(ctx, plan, names, "")
	if err != nil {
		return nil, err
	}
	// Until the certificate's files are there the renderer serves HTTP.
	req.CertificateID, req.SSLEnabled, req.SSLHTTP2, req.SSLForceHTTPS = &certID, true, true, false
	open := true
	if cert == nil {
		req.SSLForceHTTPS, open = a.redirect(ctx, certID, names, req.DDNSEnabled && req.DDNSProxied)
	}
	// With managed DNS records the certificate has to wait for them.
	host, err := a.hosts.create(ctx, req, cert == nil)
	if host == nil {
		a.discard(ctx, cert)
		return nil, err
	}
	a.obtain(ctx, host, cert, open)
	return host, err // nil, or nginx.ErrReloadRejected
}

// CloneHost clones a host and gets the clone its HTTPS the way CreateHost does.
// The redirect from HTTP is copied from a source that has HTTPS.
func (a *AutoHTTPS) CloneHost(ctx context.Context, sourceID string, req *model.CloneProxyHostRequest, mayOrder bool) (*model.ProxyHost, error) {
	if req.CertProvider != "" || req.CertificateID != nil && *req.CertificateID != "" {
		return nil, ErrAutoHTTPSRequest
	}
	source, err := a.hosts.GetByID(ctx, sourceID)
	if err != nil {
		return nil, err
	}
	names := nonEmpty(req.DomainNames)
	if source == nil || source.IsStream() || len(names) == 0 {
		return a.hosts.Clone(ctx, sourceID, req)
	}
	plan, err := a.Plan(ctx, names, mayOrder)
	if err != nil {
		return nil, fmt.Errorf("failed to plan HTTPS: %w", err)
	}
	if plan.Method == model.HTTPSNone {
		return a.hosts.Clone(ctx, sourceID, req)
	}
	// A clone of an ECDSA host stays ECDSA (#364).
	keyType := ""
	if source.CertificateID != nil {
		if c, err := a.certRepo.GetByID(ctx, *source.CertificateID); err == nil && c != nil && c.Provider == model.CertProviderLetsEncrypt {
			keyType = c.KeyType
		}
	}
	certID, cert, err := a.prepare(ctx, plan, names, keyType)
	if err != nil {
		return nil, err
	}
	req.CertificateID = &certID
	host, err := a.hosts.Clone(ctx, sourceID, req)
	if host == nil {
		a.discard(ctx, cert)
		return nil, err
	}
	a.obtain(ctx, host, cert, !source.SSLEnabled)
	return host, err
}

// Enable turns HTTPS on for a web host that has none, or tries again for one
// whose certificate could not be obtained. dnsProviderID, when given, has the
// names checked through that provider. When no certificate is possible it
// returns a NoHTTPSError.
func (a *AutoHTTPS) Enable(ctx context.Context, id, dnsProviderID string, mayOrder bool) (*model.ProxyHost, error) {
	host, err := a.hosts.GetByID(ctx, id)
	if err != nil {
		return nil, err
	}
	if host == nil {
		return nil, model.ErrNotFound
	}
	if host.IsStream() {
		return nil, fmt.Errorf("%w: TCP/UDP hosts have no automatic HTTPS", model.ErrInvalidInput)
	}
	names := []string(host.DomainNames)
	var current *model.Certificate
	if host.CertificateID != nil && *host.CertificateID != "" {
		if current, err = a.certRepo.GetByID(ctx, *host.CertificateID); err != nil {
			return nil, err
		}
	}
	if host.SSLEnabled && current != nil && current.CertificatePEM != "" {
		return host, nil // it has HTTPS
	}

	// An order with a name the host no longer has is not taken up again: that
	// name may be the one it fails for.
	if host.SSLEnabled && current != nil && current.Provider == model.CertProviderLetsEncrypt &&
		coversAll(current.DomainNames, names) && noneLeftOver(current.DomainNames, names) {
		if !mayOrder {
			return nil, &NoHTTPSError{Reason: "needs_permission"}
		}
		if current.Status == model.CertStatusPending || current.Status == model.CertStatusRenewing {
			return host, nil // on its way
		}
		if dnsProviderID != "" {
			if err := a.certRepo.SetDNSProvider(ctx, current.ID, dnsProviderID); err != nil {
				return nil, err
			}
		}
		if current.DNSProviderID == nil && dnsProviderID == "" {
			if err := checkable(ctx, a.published, current.DomainNames); err != nil {
				a.certs.NotOrdered(ctx, current.ID, err)
				return host, nil
			}
		}
		a.ordered.Store(current.ID, struct{}{})
		return host, a.certs.Renew(ctx, current.ID)
	}

	plan, err := a.Plan(ctx, names, mayOrder)
	if err != nil {
		return nil, err
	}
	if dnsProviderID != "" && mayOrder && plan.Method != model.HTTPSExisting {
		plan.Method, plan.DNSProvider = model.HTTPSDNS, &model.HTTPSPlanProvider{ID: dnsProviderID}
	}
	if plan.Method == model.HTTPSNone {
		return nil, &NoHTTPSError{Reason: plan.Reason}
	}
	certID, cert, err := a.prepare(ctx, plan, names, "")
	if err != nil {
		return nil, err
	}
	on := true
	update := &model.UpdateProxyHostRequest{SSLEnabled: &on, SSLHTTP2: &on, CertificateID: &certID}
	var open bool
	if cert == nil {
		var redirect bool
		redirect, open = a.redirect(ctx, certID, names, host.DDNSEnabled && host.DDNSProxied)
		update.SSLForceHTTPS = &redirect
	}
	updated, err := a.hosts.Update(ctx, id, update)
	if err != nil && !errors.Is(err, nginx.ErrReloadRejected) {
		a.discard(ctx, cert)
		return nil, err
	}
	if updated != nil {
		host = updated
	}
	if current != nil && current.ID != certID && current.CertificatePEM == "" {
		// Never issued, and this host was the one it was for. One another host
		// waits for stays.
		if err := a.certs.Delete(ctx, current.ID); err != nil && !errors.Is(err, model.ErrCertificateInUse) {
			log.Printf("[AutoHTTPS] Could not remove the certificate %v no longer waits for: %v", names, err)
		}
	}
	a.obtain(ctx, host, cert, cert != nil || open)
	return host, err
}

// noneLeftOver reports whether every name of a certificate is there for one of
// the names.
func noneLeftOver(certNames, names []string) bool {
	return !slices.ContainsFunc(certNames, func(c string) bool {
		return !slices.ContainsFunc(names, func(name string) bool { return model.CertificateCovers([]string{c}, name) })
	})
}

// obtain starts obtaining a host's certificate, once its DNS records are
// written and its names have appeared in DNS. A nil certificate is there
// already. decideRedirect leaves the redirect open, see Arrived and SettleOpen.
func (a *AutoHTTPS) obtain(ctx context.Context, host *model.ProxyHost, cert *model.Certificate, decideRedirect bool) {
	if decideRedirect {
		if err := a.hosts.repo.SetRedirectPending(ctx, host.ID); err != nil {
			log.Printf("[AutoHTTPS] The redirect to HTTPS of %v stays off: %v", []string(host.DomainNames), err)
		}
	}
	if cert == nil {
		return
	}
	if a.audit != nil {
		_ = a.audit.LogCertificateCreate(ctx, cert.DomainNames, cert.Provider)
	}
	id, managed := host.ID, host.DDNSEnabled
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), dnsWait)
		defer cancel()
		if managed {
			a.hosts.syncDDNSNow(ctx, id)
		}
		if cert.Provider == model.CertProviderLetsEncrypt && cert.DNSProviderID == nil {
			a.awaitDNS(ctx, cert)
			// Not ctx: it may be over, the wait took all of it.
			late, done := context.WithTimeout(context.Background(), dnsPause)
			defer done()
			if err := checkable(late, a.published, cert.DomainNames); err != nil {
				a.certs.NotOrdered(late, cert.ID, err)
				return
			}
		}
		a.ordered.Store(cert.ID, struct{}{})
		a.certs.Start(cert, 0)
	}()
}

// Ordered reports whether NPG ordered a certificate for hosts that have had none
// so far, and Served is called when nginx has it, or refused it.
func (a *AutoHTTPS) Ordered(certificateID string) bool {
	_, ok := a.ordered.Load(certificateID)
	return ok
}

func (a *AutoHTTPS) Served(certificateID string) { a.ordered.Delete(certificateID) }

const (
	dnsWait  = 10 * time.Minute
	dnsPause = 15 * time.Second
)

// awaitDNS waits until a certificate authority could check the names, at most
// until ctx ends: an operator adds the record right after the host.
func (a *AutoHTTPS) awaitDNS(ctx context.Context, cert *model.Certificate) {
	defer a.waiting.Delete(cert.ID)
	for checkable(ctx, a.published, cert.DomainNames) != nil {
		a.waiting.Store(cert.ID, struct{}{})
		select {
		case <-ctx.Done():
			return
		case <-time.After(dnsPause):
		}
	}
}

// Arrived decides, once, whether the hosts a certificate was obtained for send
// their visitors from HTTP to HTTPS. Not earlier: by now their names are in DNS,
// which says whether Cloudflare is in front.
func (a *AutoHTTPS) Arrived(ctx context.Context, certificateID string) {
	hosts, err := a.hosts.repo.RedirectPendingFor(ctx, certificateID)
	if err != nil {
		log.Printf("[AutoHTTPS] %v", err)
		return
	}
	for i := range hosts {
		a.settle(ctx, &hosts[i], certificateID)
	}
}

// settle ends the open question of a host's redirect if it can be told by now,
// and reports whether it switched the redirect on.
func (a *AutoHTTPS) settle(ctx context.Context, h *model.ProxyHost, certificateID string) bool {
	on, open := a.redirect(ctx, certificateID, h.DomainNames, h.DDNSEnabled && h.DDNSProxied)
	if open && time.Since(h.UpdatedAt) < redirectOpenFor {
		return false
	}
	if err := a.hosts.repo.SettleRedirect(ctx, h.ID, on); err != nil {
		log.Printf("[AutoHTTPS] Could not store the redirect to HTTPS of %v: %v", []string(h.DomainNames), err)
		return false
	}
	return on
}

// SettleOpen decides about the redirects that were left open because a name was
// not in DNS when the certificate was there: a site is often added first and
// its record afterwards. After a week without one the redirect stays off.
func (a *AutoHTTPS) SettleOpen(ctx context.Context) {
	hosts, err := a.hosts.repo.RedirectOpen(ctx)
	if err != nil {
		log.Printf("[AutoHTTPS] %v", err)
		return
	}
	for i := range hosts {
		h := &hosts[i]
		if !a.settle(ctx, h, *h.CertificateID) {
			continue
		}
		log.Printf("[AutoHTTPS] %v are in DNS: visitors are sent from HTTP to HTTPS", []string(h.DomainNames))
		if err := a.hosts.RegenerateConfigForHost(ctx, h.ID); err != nil {
			log.Printf("[AutoHTTPS] nginx did not take the redirect of %v: %v", []string(h.DomainNames), err)
		}
	}
}

// redirect decides whether visitors are sent from HTTP to HTTPS: when the
// certificate is one browsers trust, and nothing stands in front of NPG that
// could itself ask over HTTP, for which the redirect would never end. open: a
// name has no public address yet, so nobody can tell whether Cloudflare will be
// in front of it.
func (a *AutoHTTPS) redirect(ctx context.Context, certificateID string, names []string, cloudflareInFront bool) (on, open bool) {
	certs, err := a.certRepo.Briefs(ctx, []string{certificateID})
	cert := certs[certificateID]
	if err != nil || cert == nil || !publiclyTrusted(cert) || cloudflareInFront {
		return false, false
	}
	tunnel, err := a.tunnel.GetSingleton(ctx)
	if err != nil || tunnel.Enabled {
		return false, false
	}
	s, err := a.settings.Get(ctx)
	if err != nil || strings.TrimSpace(s.TrustedProxyCIDRs) != "" || s.TrustedProxyPreset != "" && s.TrustedProxyPreset != model.TrustedProxyPresetNone {
		return false, false
	}
	cloudflare, sure := a.inFront(ctx, names)
	return sure && !cloudflare, !sure && !cloudflare
}

// inFront reports whether Cloudflare is in front of one of the names, and
// whether that is sure: every name leads somewhere by now.
func (a *AutoHTTPS) inFront(ctx context.Context, names []string) (cloudflare, sure bool) {
	sure = true
	for _, name := range names {
		if !model.IsPublicName(name) {
			continue
		}
		addrs, known := a.addresses(ctx, name)
		cloudflare = cloudflare || slices.ContainsFunc(addrs, model.IsCloudflare)
		sure = sure && known
	}
	return cloudflare, sure
}

// redirectOpenFor is how long a redirect stays open after the last change of a
// host.
const redirectOpenFor = 7 * 24 * time.Hour

// addresses returns where a name leads: what is published for it, or else what
// the resolver says. sure: that is where visitors from the internet go. The
// resolver of a home network may know another address than they do. For a
// wildcard it asks for a name nobody has a record for.
func (a *AutoHTTPS) addresses(ctx context.Context, name string) (addrs []netip.Addr, sure bool) {
	if rest, ok := strings.CutPrefix(name, "*."); ok {
		name = "npg-check." + rest
	}
	addrs, known := a.Published(ctx, name)
	if known {
		return addrs, len(addrs) > 0
	}
	addrs, _ = net.DefaultResolver.LookupNetIP(ctx, "ip", strings.TrimSuffix(name, ".")+".")
	return addrs, slices.ContainsFunc(addrs, func(ip netip.Addr) bool { return !model.IsHomeAddress(ip) })
}

// publiclyTrusted reports whether browsers accept a certificate without being
// told to: not a self-signed one, not one of Let's Encrypt's test service, and
// of the uploaded ones not those of a private authority, such as Cloudflare's
// for the way between Cloudflare and a server.
func publiclyTrusted(cert *model.Certificate) bool {
	switch cert.Provider {
	case model.CertProviderSelfSigned:
		return false
	case model.CertProviderCustom:
		return acme.PubliclyTrusted(cert.CertificatePEM, cert.IssuerCertificatePEM)
	}
	return !cert.Test
}

// Describe fills in how the HTTPS of web hosts stands.
func (a *AutoHTTPS) Describe(ctx context.Context, hosts ...*model.ProxyHost) {
	if a == nil {
		return
	}
	var ids []string
	for _, h := range hosts {
		if h != nil && h.SSLEnabled && !h.IsStream() && h.CertificateID != nil {
			ids = append(ids, *h.CertificateID)
		}
	}
	certs, err := a.certRepo.Briefs(ctx, ids)
	if err != nil {
		log.Printf("[AutoHTTPS] Certificate states unavailable: %v", err)
		return
	}
	var unsettled []string
	for _, h := range hosts {
		if h == nil || !h.SSLEnabled || h.IsStream() {
			continue
		}
		var cert *model.Certificate
		if h.CertificateID != nil {
			cert = certs[*h.CertificateID]
		}
		h.HTTPS = model.NewHostHTTPS(cert)
		if h.HTTPS.State == model.HTTPSActive && a.Ordered(cert.ID) {
			h.HTTPS = &model.HostHTTPS{State: model.HTTPSWaiting}
		}
		if !h.SSLForceHTTPS {
			unsettled = append(unsettled, h.ID)
		}
		if cert != nil && h.HTTPS.State == model.HTTPSWaiting {
			if _, ok := a.waiting.Load(cert.ID); ok {
				h.HTTPS.Code = "dns_missing"
			}
		}
	}
	open, err := a.hosts.repo.RedirectPending(ctx, unsettled)
	if err != nil {
		log.Printf("[AutoHTTPS] %v", err)
		return
	}
	for _, h := range hosts {
		if h != nil && h.HTTPS != nil {
			h.HTTPS.RedirectPending = open[h.ID]
		}
	}
}

func nonEmpty(list []string) []string {
	var out []string
	for _, s := range list {
		if s = strings.TrimSpace(s); s != "" {
			out = append(out, s)
		}
	}
	return out
}
