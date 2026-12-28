package bootstrap

import (
	"context"
	"log"
	"time"

	"nginx-proxy-guard/internal/config"
	"nginx-proxy-guard/internal/database"
	"nginx-proxy-guard/internal/nginx"
	"nginx-proxy-guard/internal/service"
	"nginx-proxy-guard/pkg/cache"
)

// Services bundles every service constructed from repositories and infrastructure.
// Background services (log collector, WAF auto-ban, etc.) expose Stop semantics so
// the container can shut them down cleanly.
type Services struct {
	ProxyHost          *service.ProxyHostService
	AuthProvider       *service.AuthProviderService
	DNSProvider        *service.DNSProviderService
	Certificate        *service.CertificateService
	NginxReloader      *service.NginxReloader
	FilterSubscription *service.FilterSubscriptionService
	Audit              *service.AuditService
	Challenge          *service.ChallengeService
	Auth               *service.AuthService
	Authz              *service.AuthzService
	UserAdmin          *service.UserAdminService
	SSO                *service.SSOService
	Notification       *service.NotificationService
	NotifyDispatcher   *service.NotificationDispatcher
	NotifyDigest       *service.NotificationDigestService
	DockerStats        *service.DockerStatsService
	DockerLogCollector *service.DockerLogCollector
	Security           *service.SecurityService
	Settings           *service.SettingsService
	GeoIP              *service.GeoIPService
	BlockCheck         *service.BlockCheckService
	WAFObservation     *service.WAFObservationService
	HostMonitor        *service.HostMonitor // nil when switched off
	AutoHTTPS          *service.AutoHTTPS
	CloudProvider      *service.CloudProviderService
	GeoIPScheduler     *service.GeoIPScheduler
	LogCollector       *service.LogCollector
	PipelineCanary     *service.PipelineCanary
	WAFAutoBan         *service.WAFAutoBanService
	Fail2ban           *service.Fail2banService
	StatsCollector     *service.StatsCollector
	DDNS               *service.DDNSService
	CloudflareTunnel   *service.CloudflareTunnelService
	DiskGuard          *service.DiskGuard // nil when NPG_DISK_GUARD_DISABLED
	RawLogReclaim      *service.RawLogReclaimService
	RawLogArchiver     *service.RawLogArchiver
	DNSEntries         *service.DNSEntryService

	// Ends whatever DiskGuard started; cancelled by its scheduler's Stop.
	diskGuardCtx    context.Context
	diskGuardCancel context.CancelFunc
}

// InitServices creates the full service graph in the same order as the
// original main.go.  Cross-service callbacks are applied afterwards via
// wireServiceCallbacks so nothing here depends on construction order.
func InitServices(
	cfg *config.Config,
	db *database.DB,
	redisCache *cache.RedisClient,
	nginxManager *nginx.Manager,
	repos *Repositories,
) *Services {
	svcs := &Services{}

	svcs.ProxyHost = service.NewProxyHostService(
		repos.ProxyHost,
		repos.WAF,
		repos.AccessList,
		repos.AuthProvider,
		repos.Geo,
		repos.RateLimit,
		repos.SecurityHeaders,
		repos.BotFilter,
		repos.Upstream,
		repos.SystemSettings,
		repos.CloudProvider,
		repos.GlobalSettings,
		repos.URIBlock,
		repos.ExploitBlockRule,
		repos.Certificate,
		repos.SystemLog,
		repos.DDNS,
		repos.DNSProvider,
		nginxManager,
	)

	svcs.AuthProvider = service.NewAuthProviderService(repos.AuthProvider, svcs.ProxyHost)

	svcs.DNSProvider = service.NewDNSProviderService(repos.DNSProvider)

	svcs.Certificate = service.NewCertificateService(
		repos.Certificate,
		repos.DNSProvider,
		repos.SystemSettings,
		cfg.NginxCertsPath,
		cfg.ACMEEmail,
		redisCache,
	)

	svcs.NginxReloader = service.NewNginxReloader(nginxManager, repos.SystemLog, config.NginxReloaderDebounce)

	svcs.FilterSubscription = service.NewFilterSubscriptionService(
		repos.FilterSubscription,
		svcs.ProxyHost,
		nginxManager,
		svcs.NginxReloader,
	)

	svcs.Audit = service.NewAuditService(repos.AuditLog)

	svcs.Challenge = service.NewChallengeService(repos.Challenge)

	svcs.Auth = service.NewAuthServiceWithCache(repos.Auth, cfg.JWTSecret, redisCache)
	svcs.Authz = service.NewAuthzService(repos.Role)
	svcs.UserAdmin = service.NewUserAdminService(repos.User, repos.Role)
	svcs.SSO = service.NewSSOService(repos.SSO, repos.User, repos.Role, svcs.Auth, svcs.Audit)
	svcs.Notification = service.NewNotificationService(repos.Notification)
	svcs.HostMonitor = newHostMonitor(repos, svcs.Notification, cfg.NginxContainer)
	svcs.NotifyDispatcher = service.NewNotificationDispatcher(repos.Notification, svcs.Notification)

	svcs.DockerStats = service.NewDockerStatsService()

	svcs.DockerLogCollector = service.NewDockerLogCollector(repos.SystemLog, repos.SystemSettings)

	svcs.Security = service.NewSecurityService(
		repos.RateLimit,
		repos.BotFilter,
		repos.SecurityHeaders,
		repos.Upstream,
		repos.ProxyHost,
		svcs.ProxyHost,
		repos.IPBanHistory,
		repos.URIBlock,
		redisCache,
		svcs.NginxReloader,
	)
	svcs.Security.SetBackendDial(backendAccepts(cfg.NginxContainer))

	svcs.Settings = service.NewSettingsService(
		repos.GlobalSettings,
		repos.SystemSettings,
		repos.Dashboard,
		repos.Backup,
		repos.ProxyHost,
		repos.RedirectHost,
		repos.Certificate,
		repos.WAF,
		nginxManager,
		svcs.ProxyHost,
		svcs.DockerStats,
		redisCache,
		cfg.BackupPath,
	)

	svcs.GeoIP = service.NewGeoIPServiceWithCache(redisCache)
	svcs.BlockCheck = service.NewBlockCheckService(repos.BlockCheck, repos.ProxyHost, repos.FilterSubscription, repos.WAF, svcs.ProxyHost, svcs.GeoIP)
	svcs.WAFObservation = service.NewWAFObservationService(repos.BlockCheck, repos.ProxyHost, repos.WAF, repos.Log, repos.RateLimit, repos.SystemSettings, svcs.ProxyHost)

	svcs.CloudProvider = service.NewCloudProviderService(repos.CloudProvider)

	svcs.GeoIPScheduler = service.NewGeoIPScheduler(
		repos.SystemSettings,
		repos.GeoIPHistory,
		svcs.GeoIP,
	)
	// A completed GeoIP database update must reach nginx: until it reloads,
	// the disabled placeholder maps every address to "--", which the country
	// whitelist allows (#272).
	svcs.GeoIPScheduler.SetNginxReloader(nginxManager)
	svcs.GeoIPScheduler.SetHostSync(svcs.ProxyHost.SyncAllConfigs)

	if cfg.LogCollection {
		svcs.LogCollector = service.NewLogCollector(
			repos.Log,
			cfg.NginxContainer,
			resolveAccessLogPath(),
			svcs.GeoIP,
			redisCache,
		)
	}

	if cfg.LogCollection && svcs.LogCollector != nil {
		svcs.PipelineCanary = service.NewPipelineCanary(
			resolveNginxCanaryURL(),
			repos.Log,
			svcs.LogCollector,
		)
	}

	svcs.WAFAutoBan = service.NewWAFAutoBanService(
		db.DB,
		repos.SystemSettings,
		repos.RateLimit,
		repos.ProxyHost,
		svcs.ProxyHost,
		repos.IPBanHistory,
	)

	svcs.Fail2ban = service.NewFail2banService(
		db.DB,
		repos.RateLimit,
		repos.ProxyHost,
		svcs.ProxyHost,
		redisCache,
		repos.IPBanHistory,
		repos.SystemSettings,
	)

	svcs.StatsCollector = service.NewStatsCollector(
		db.DB,
		resolveNginxStatusURL(),
		resolveAccessLogPath(),
	)
	// The dashboard's hourly totals are rebuilt from the logs.
	svcs.StatsCollector.SetRollupRepo(repos.Dashboard)

	svcs.DDNS = service.NewDDNSService(repos.DDNS, repos.DNSProvider, service.NewPublicIPDetector())

	svcs.CloudflareTunnel = service.NewCloudflareTunnelService(repos.CloudflareTunnel, nginxManager)

	svcs.NotifyDigest = service.NewNotificationDigestService(repos.Dashboard, svcs.Certificate, repos.Notification)
	svcs.NotifyDispatcher.SetDigestService(svcs.NotifyDigest)

	// Raw log archive: settled rotated raw logs move to cfg.RawLogArchiveDir
	// once an operator has initialised it. Woken by the log rotation
	// scheduler every hour.
	svcs.RawLogArchiver = service.NewRawLogArchiver(cfg.RawLogArchiveDir, "/etc/nginx/logs", cfg.RawLogArchiveSettle, repos.SystemSettings.Get)

	// Disk guard (D1-D4): after Notification, StatsCollector and Settings,
	// which it is wired into, and after RawLogArchiver, whose cached archive
	// measurement it reads.
	initDiskGuard(cfg, db, repos, svcs)

	// Opt-in removal of the raw_log copies kept in old compressed logs.
	svcs.RawLogReclaim = service.NewRawLogReclaimService(repos.RawLogReclaim, rawLogReclaimOptions())

	// Domain entries in access lists (#320): after ProxyHost and Audit, which
	// it uses; its reload hooks go in before InitHandlers can reload.
	initDNSEntries(nginxManager, repos, svcs)

	return svcs
}

// wireServiceCallbacks hooks cross-service callbacks and setter injections.
// These are intentionally done after construction to avoid cycles.
func wireServiceCallbacks(svcs *Services, repos *Repositories) {
	// ProxyHost: enable clone and filter-subscription-aware config generation.
	svcs.ProxyHost.SetCertificateService(svcs.Certificate)
	svcs.ProxyHost.SetFilterSubscriptionRepo(repos.FilterSubscription)
	svcs.ProxyHost.SetGlobalGeoRepo(repos.GlobalGeo)
	svcs.ProxyHost.SetGlobalBotFilterRepo(repos.GlobalBotFilter)
	svcs.ProxyHost.SetGlobalSecHeadersRepo(repos.GlobalSecHeaders)
	svcs.ProxyHost.SetGlobalCloudRepo(repos.GlobalCloud)
	svcs.ProxyHost.SetGlobalRateLimitRepo(repos.GlobalRateLimit)
	svcs.ProxyHost.SetGlobalWAFRepo(repos.GlobalWAF)
	svcs.ProxyHost.SetMaintenanceRepo(repos.Maintenance)
	svcs.Security.SetGlobalBotFilterRepo(repos.GlobalBotFilter)
	svcs.Security.SetGlobalSecHeadersRepo(repos.GlobalSecHeaders)
	svcs.Security.SetGlobalRateLimitRepo(repos.GlobalRateLimit)
	svcs.Security.SetGlobalWAFRepo(repos.GlobalWAF)
	// Security: per-banned-IP statistics for the ban detail view (#242).
	svcs.Security.SetBannedIPStatsRepo(repos.BannedIPStats)
	// Security: the banned IP list shows each address's country (#369).
	svcs.Security.SetGeoIP(svcs.GeoIP)
	// The global jail refuses to be enabled while trusted proxies are
	// unconfigured; that check needs the settings row (#275).
	svcs.Security.SetSystemSettingsRepo(repos.SystemSettings)
	// ProxyHost: resolve docker container-name targets to their current IP (#150).
	svcs.ProxyHost.SetContainerResolver(svcs.DockerStats)
	svcs.AutoHTTPS = service.NewAutoHTTPS(svcs.ProxyHost, svcs.Certificate, repos.Certificate, repos.DNSProvider, repos.CloudflareTunnel, repos.SystemSettings)
	svcs.AutoHTTPS.SetAudit(svcs.Audit)
	// AuthProvider: same resolver for container-backed verify endpoints (#181).
	svcs.AuthProvider.SetContainerResolver(svcs.DockerStats)
	// ProxyHost: immediate first DDNS sync after a host opts in (#157 follow-up).
	svcs.ProxyHost.SetDDNSSyncer(svcs.DDNS)
	// ProxyHost: certificate fan-out must also reach redirect hosts (their
	// configs embed cert paths; a cert used only by redirect hosts would
	// otherwise never trigger an nginx reload after renewal).
	svcs.ProxyHost.SetRedirectHostRepo(repos.RedirectHost)

	// Notifications (#221). Setter injection like the callbacks above: the
	// notification service is constructed before these, but wiring it here keeps
	// construction order irrelevant.
	svcs.Certificate.SetNotificationService(svcs.Notification)
	svcs.DDNS.SetNotificationService(svcs.Notification)
	svcs.Fail2ban.SetNotificationService(svcs.Notification)
	svcs.WAFAutoBan.SetNotificationService(svcs.Notification)
	svcs.NginxReloader.SetNotificationService(svcs.Notification)
	svcs.Auth.SetNotificationService(svcs.Notification)
	svcs.SSO.SetNotificationService(svcs.Notification)
	svcs.DNSEntries.SetNotificationService(svcs.Notification)

	// Certificate: regenerate proxy-host configs after a cert is ready.
	//
	// Decouples cert issuance from nginx config regeneration: the callback
	// fires from CertificateService's background goroutine, which is
	// inappropriate for holding globalNginxMutex while RegenerateConfigsForCertificate
	// iterates affected hosts (large batches during RenewalScheduler would
	// otherwise starve user API mutex acquisitions). Each regen run runs in
	// its own goroutine with a bounded timeout; if it overruns, the next
	// host edit will pick up the new cert anyway.
	svcs.Certificate.SetCertificateReadyCallback(func(_ context.Context, certificateID string, first bool) error {
		go func(certID string) {
			// Long enough to wait for its turn: several certificates may arrive at once,
			// and nginx takes them one by one.
			runCtx, cancel := context.WithTimeout(context.Background(), 15*time.Minute)
			defer cancel()
			log.Printf("Certificate %s is ready, regenerating nginx configs for affected proxy/redirect hosts", certID)
			defer svcs.AutoHTTPS.Served(certID)
			svcs.AutoHTTPS.Arrived(runCtx, certID)
			if err := svcs.ProxyHost.RegenerateConfigsForCertificate(runCtx, certID, first); err != nil {
				log.Printf("Failed to regenerate configs for certificate %s: %v", certID, err)
			}
		}(certificateID)
		return nil
	})

	// Certificate: guard Delete against removing a certificate whose files are
	// still referenced by generated proxy/redirect host configs (the next
	// nginx -t would fail system-wide).
	svcs.Certificate.SetCertificateInUseChecker(func(ctx context.Context, certificateID string) (int, int, error) {
		hosts, err := repos.ProxyHost.GetByCertificateID(ctx, certificateID)
		if err != nil {
			return 0, 0, err
		}
		redirectCount, err := repos.RedirectHost.CountByCertificateID(ctx, certificateID)
		if err != nil {
			return 0, 0, err
		}
		return len(hosts), redirectCount, nil
	})

	// DNS provider: guard Delete while certificates still reference the
	// provider. certificates.dns_provider_id is FK ON DELETE SET NULL, so an
	// unguarded delete silently flips dependent certs to HTTP-01 renewal —
	// which can never succeed for wildcard domains. The certificate List page
	// query is lightweight (no PEM columns); paginate to cover all rows.
	svcs.DNSProvider.SetInUseChecker(func(ctx context.Context, providerID string) (int, error) {
		const perPage = 500
		count := 0
		for page := 1; ; page++ {
			certs, total, err := repos.Certificate.List(ctx, page, perPage, "", "", "", "", "")
			if err != nil {
				return 0, err
			}
			for i := range certs {
				if certs[i].DNSProviderID != nil && *certs[i].DNSProviderID == providerID {
					count++
				}
			}
			if len(certs) == 0 || page*perPage >= total {
				break
			}
		}
		return count, nil
	})

	// Challenge: resolve system-settings lazily.
	svcs.Challenge.SetSystemSettingsRepo(repos.SystemSettings)

	// Cloud provider: regenerate configs when IP ranges change.
	svcs.CloudProvider.SetIPRangesUpdatedCallback(func(ctx context.Context, updatedProviders []string) error {
		log.Printf("[CloudProvider] IP ranges updated for %v, regenerating affected nginx configs", updatedProviders)
		return svcs.ProxyHost.RegenerateConfigsForCloudProviders(ctx, updatedProviders)
	})

	// GeoIP scheduler: re-seed cloud provider ranges on GeoIP update.
	svcs.GeoIPScheduler.SetCloudProviderService(svcs.CloudProvider)

	// Log collector: wire downstream consumers when log collection is enabled.
	if svcs.LogCollector != nil {
		svcs.LogCollector.SetWAFAutoBanService(svcs.WAFAutoBan)
		svcs.LogCollector.SetFail2banService(svcs.Fail2ban)
		svcs.LogCollector.SetProxyHostRepo(repos.ProxyHost)
		// The global jail must be able to tell "matched no host" from "matched
		// a redirect host"; without this it would count redirect hosts' real
		// visitors and ban them on every host (#275).
		svcs.LogCollector.SetRedirectHostRepo(repos.RedirectHost)
		svcs.Fail2ban.SetConfiguredHostResolver(svcs.LogCollector.IsConfiguredHost)
		svcs.LogCollector.SetSystemSettingsRepo(repos.SystemSettings)
		// The hosts' log rules (#347): lines they skip are not stored.
		svcs.LogCollector.SetLogRulesRepo(repos.LogRules, repos.GlobalSettings)
		// A host whose access list holds domain entries does not count the
		// list's own 403s for clients outside it (#320). The nil check keeps a
		// nil service from becoming a non-nil interface.
		if svcs.DNSEntries != nil {
			svcs.LogCollector.SetFail2banExemption(svcs.DNSEntries)
		}
	}

	// Raw log reclaim: DiskGuard measures the database's disk before each day
	// and says when it is critical. The nil check keeps a disabled guard from
	// becoming a non-nil interface holding a nil pointer; without a probe the
	// reclaim refuses to start (free space unknown).
	if svcs.DiskGuard != nil {
		svcs.RawLogReclaim.SetDiskProbe(svcs.DiskGuard)
	}
}

// StopBackgroundServices gracefully stops services with explicit Stop semantics.
// Context-driven services (WAFAutoBan, Fail2ban) stop via the root context
// cancellation that drives their Start goroutines.
func (s *Services) StopBackgroundServices() {
	if s == nil {
		return
	}
	if s.LogCollector != nil {
		s.LogCollector.Stop()
	}
	if s.PipelineCanary != nil {
		s.PipelineCanary.Stop()
	}
	if s.StatsCollector != nil {
		s.StatsCollector.Stop()
	}
	if s.DockerLogCollector != nil {
		s.DockerLogCollector.Stop()
	}
	if s.CloudProvider != nil {
		s.CloudProvider.Stop()
	}
	if s.GeoIPScheduler != nil {
		s.GeoIPScheduler.Stop()
	}
	if s.GeoIP != nil {
		s.GeoIP.Close()
	}
	if s.RawLogReclaim != nil {
		// Cancels a running reclaim without recording a stop: it resumes
		// after the next start.
		s.RawLogReclaim.Shutdown()
	}
	if s.RawLogArchiver != nil {
		s.RawLogArchiver.Stop()
	}
}
