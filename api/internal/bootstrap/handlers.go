package bootstrap

import (
	"nginx-proxy-guard/internal/database"
	"nginx-proxy-guard/internal/handler"
	"nginx-proxy-guard/internal/nginx"
	"nginx-proxy-guard/internal/service"
	"nginx-proxy-guard/pkg/cache"
)

// Handlers bundles every HTTP handler.
type Handlers struct {
	ProxyHost          *handler.ProxyHostHandler
	DNSProvider        *handler.DNSProviderHandler
	Certificate        *handler.CertificateHandler
	Log                *handler.LogHandler
	WAFTest            *handler.WAFTestHandler
	WAF                *handler.WAFHandler
	ExploitBlockRule   *handler.ExploitBlockRuleHandler
	AccessList         *handler.AccessListHandler
	AuthProvider       *handler.AuthProviderHandler
	RedirectHost       *handler.RedirectHostHandler
	Geo                *handler.GeoHandler
	Security           *handler.SecurityHandler
	Settings           *handler.SettingsHandler
	Traffic            *handler.TrafficHandler
	SystemLog          *handler.SystemLogHandler
	LogFilterPreset    *handler.LogFilterPresetHandler
	LogRules           *handler.LogRulesHandler
	Auth               *handler.AuthHandler
	UserAdmin          *handler.UserAdminHandler
	SSO                *handler.SSOHandler
	Notification       *handler.NotificationHandler
	SystemSettings     *handler.SystemSettingsHandler
	ErrorPages         *handler.ErrorPageHandler
	Maintenance        *handler.MaintenanceHandler
	Instance           *handler.InstanceHandler
	APIToken           *handler.APITokenHandler
	AuditLog           *handler.AuditLogHandler
	Challenge          *handler.ChallengeHandler
	CloudProvider      *handler.CloudProviderHandler
	FilterSubscription *handler.FilterSubscriptionHandler
	BlockCheck         *handler.BlockCheckHandler
	WAFObservation     *handler.WAFObservationHandler
	Exceptions         *handler.ExceptionHandler
	HostMonitor        *handler.HostMonitorHandler
	Swagger            *handler.SwaggerHandler
	Metrics            *handler.MetricsHandler
	HealthDetailed     *handler.HealthDetailedHandler
	DDNS               *handler.DDNSHandler
	CloudflareTunnel   *handler.CloudflareTunnelHandler
	RawLogReclaim      *handler.RawLogReclaimHandler
	DNSEntries         *handler.DNSEntryHandler
	ExceptionDNS       *handler.ExceptionDNSHandler
}

// InitHandlers constructs every HTTP handler with the previously built
// services and repositories.
func InitHandlers(
	repos *Repositories,
	svcs *Services,
	nginxManager *nginx.Manager,
	redisCache *cache.RedisClient,
	db *database.DB,
) *Handlers {
	h := &Handlers{}

	h.ProxyHost = handler.NewProxyHostHandler(svcs.ProxyHost, svcs.Audit, svcs.DNSProvider, repos.DDNS)
	h.ProxyHost.SetAccessLists(repos.AccessList)
	h.DNSProvider = handler.NewDNSProviderHandler(svcs.DNSProvider)
	h.Certificate = handler.NewCertificateHandler(svcs.Certificate, svcs.Audit)
	h.Log = handler.NewLogHandler(repos.Log, redisCache, repos.RateLimit, repos.SystemSettings)
	h.WAFTest = handler.NewWAFTestHandler()
	h.WAF = handler.NewWAFHandler(repos.WAF, repos.ProxyHost, repos.GlobalWAF, svcs.ProxyHost, repos.Log, svcs.Audit)
	h.ExploitBlockRule = handler.NewExploitBlockRuleHandler(repos.ExploitBlockRule, repos.ProxyHost, svcs.ProxyHost, svcs.Audit)
	h.AccessList = handler.NewAccessListHandler(repos.AccessList, svcs.ProxyHost, svcs.Audit)
	h.AccessList.SetDNSEntries(svcs.DNSEntries)
	h.AuthProvider = handler.NewAuthProviderHandler(svcs.AuthProvider)
	h.RedirectHost = handler.NewRedirectHostHandler(repos.RedirectHost, nginxManager, svcs.Audit)
	h.Geo = handler.NewGeoHandler(
		repos.Geo,
		repos.GlobalGeo,
		repos.ProxyHost,
		svcs.ProxyHost,
		svcs.Audit,
	)
	h.Geo.SetDNSEntries(svcs.DNSEntries)
	h.Security = handler.NewSecurityHandler(svcs.Security, svcs.Audit)
	h.Security.SetDNSEntries(svcs.DNSEntries)
	h.BlockCheck = handler.NewBlockCheckHandler(svcs.BlockCheck)
	h.WAFObservation = handler.NewWAFObservationHandler(svcs.WAFObservation)
	h.Exceptions = handler.NewExceptionHandler(service.NewExceptionService(repos.Exceptions, repos.SystemSettings, svcs.ProxyHost))
	h.HostMonitor = handler.NewHostMonitorHandler(repos.HostMonitor, svcs.HostMonitor, svcs.ProxyHost, svcs.Audit)
	h.Settings = handler.NewSettingsHandler(svcs.Settings, svcs.Audit, svcs.CloudflareTunnel)
	h.Traffic = handler.NewTrafficHandler(repos.Dashboard)
	h.Settings.SetDNSEntries(svcs.DNSEntries)
	h.Settings.SetMaintenanceRepo(repos.Maintenance)
	h.SystemLog = handler.NewSystemLogHandler(repos.SystemLog)
	h.LogFilterPreset = handler.NewLogFilterPresetHandler(repos.LogFilterPreset)
	// Without log collection there is no collector to apply the rules to;
	// the nil check keeps a nil one from becoming a non-nil interface.
	var logRulesReloader handler.LogRulesReloader
	if svcs.LogCollector != nil {
		logRulesReloader = svcs.LogCollector
	}
	h.LogRules = handler.NewLogRulesHandler(repos.LogRules, svcs.Audit, logRulesReloader)
	h.Auth = handler.NewAuthHandler(svcs.Auth, svcs.Audit)
	h.UserAdmin = handler.NewUserAdminHandler(svcs.UserAdmin, svcs.Audit, svcs.Authz)
	h.SSO = handler.NewSSOHandler(svcs.SSO, svcs.Audit)
	h.Notification = handler.NewNotificationHandler(repos.Notification, svcs.NotifyDispatcher, svcs.Audit)
	h.Auth.SetAuthzService(svcs.Authz)
	h.Instance = handler.NewInstanceHandler(repos.SystemSettings, nginxManager)
	h.ErrorPages = handler.NewErrorPageHandler(repos.CustomErrorPage, repos.GlobalSettings, nginxManager, svcs.Audit)
	h.Maintenance = handler.NewMaintenanceHandler(repos.Maintenance, svcs.ProxyHost, nginxManager, svcs.Audit)
	h.SystemSettings = handler.NewSystemSettingsHandler(
		repos.SystemSettings,
		repos.GlobalSettings,
		repos.GeoIPHistory,
		nginxManager,
		svcs.Audit,
		svcs.DockerLogCollector,
		svcs.GeoIPScheduler,
		svcs.CloudProvider,
		svcs.ProxyHost,
	)
	h.SystemSettings.SetRawLogArchiver(svcs.RawLogArchiver)
	h.SystemSettings.SetDNSEntries(svcs.DNSEntries)
	h.APIToken = handler.NewAPITokenHandler(repos.APIToken, repos.AuditLog)
	h.AuditLog = handler.NewAuditLogHandler(repos.AuditLog, repos.APIToken)
	h.Challenge = handler.NewChallengeHandler(svcs.Challenge, svcs.Audit)
	h.CloudProvider = handler.NewCloudProviderHandler(repos.CloudProvider, repos.GlobalCloud, svcs.ProxyHost, svcs.Audit)
	h.FilterSubscription = handler.NewFilterSubscriptionHandler(svcs.FilterSubscription, svcs.Audit)
	h.Swagger = handler.NewSwaggerHandler()
	h.Metrics = handler.NewMetricsHandler()
	h.HealthDetailed = handler.NewHealthDetailedHandler(repos.HealthDetailed, svcs.LogCollector, redisCache, repos.ProxyHost, repos.GlobalSettings, svcs.PipelineCanary, svcs.StatsCollector, db)
	h.HealthDetailed.SetDiskGuard(svcs.DiskGuard)
	h.DDNS = handler.NewDDNSHandler(svcs.DDNS, svcs.ProxyHost)
	h.CloudflareTunnel = handler.NewCloudflareTunnelHandler(svcs.CloudflareTunnel, svcs.Audit)
	h.RawLogReclaim = handler.NewRawLogReclaimHandler(svcs.RawLogReclaim, svcs.Audit)
	h.DNSEntries = handler.NewDNSEntryHandler(svcs.DNSEntries, svcs.Audit)
	h.ExceptionDNS = handler.NewExceptionDNSHandler(repos.ProxyHost, svcs.DNSEntries, svcs.Audit)

	return h
}
