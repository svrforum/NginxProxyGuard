package bootstrap

import (
	"context"
	"os"
	"time"

	"nginx-proxy-guard/internal/config"
	"nginx-proxy-guard/internal/database"
	"nginx-proxy-guard/internal/metrics"
	"nginx-proxy-guard/internal/nginx"
	"nginx-proxy-guard/internal/repository"
	"nginx-proxy-guard/internal/scheduler"
	"nginx-proxy-guard/internal/service"
)

// Schedulers bundles the background scheduler goroutines.
type Schedulers struct {
	Renewal            *scheduler.RenewalScheduler
	HostMonitor        *scheduler.HostMonitorScheduler // nil when switched off
	Partition          *scheduler.PartitionScheduler
	LogRotate          *scheduler.LogRotateScheduler
	Backup             *scheduler.BackupScheduler
	FilterRefresh      *scheduler.FilterRefreshScheduler
	SessionCleanup     *scheduler.SessionCleanupScheduler
	ContainerReconcile *scheduler.ContainerReconcileScheduler
	DDNS               *scheduler.DDNSScheduler
	NotifyDispatch     *scheduler.NotificationDispatchScheduler
	NotifyDigest       *scheduler.NotificationDigestScheduler
	DiskGuard          *scheduler.DiskGuardScheduler // nil when disabled
	DNSEntries         *scheduler.DNSEntryScheduler
}

// ddnsIntervalFn returns a function the DDNS scheduler consults each cycle so a
// changed interval applies on the next tick without a restart (#157). Resolution
// order, evaluated lazily on every call:
//  1. NPG_DDNS_INTERVAL env (a Go duration string, e.g. "5m") — operator override.
//  2. system_settings.ddns_check_interval_minutes (minutes, UI-configurable).
//  3. config.DDNSCheckInterval (compile-time default).
//
// The result is floored at 1 minute by the scheduler; we additionally never
// return a non-positive value here.
func ddnsIntervalFn(repo *repository.SystemSettingsRepository) func() time.Duration {
	return func() time.Duration {
		// 1. Env override (highest priority).
		if v := os.Getenv("NPG_DDNS_INTERVAL"); v != "" {
			if d, err := time.ParseDuration(v); err == nil && d > 0 {
				return d
			}
		}
		// 2. system_settings (UI-configurable, minutes).
		if repo != nil {
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			settings, err := repo.Get(ctx)
			cancel()
			if err == nil && settings != nil && settings.DDNSCheckIntervalMinutes >= 1 {
				return time.Duration(settings.DDNSCheckIntervalMinutes) * time.Minute
			}
		}
		// 3. Compile-time default.
		return config.DDNSCheckInterval
	}
}

// containerReconcileInterval reads NPG_CONTAINER_RECONCILE_INTERVAL (a Go
// duration string, e.g. "30s", "2m"); it falls back to 30s when unset or
// invalid. (#150)
func containerReconcileInterval() time.Duration {
	const def = 30 * time.Second
	v := os.Getenv("NPG_CONTAINER_RECONCILE_INTERVAL")
	if v == "" {
		return def
	}
	d, err := time.ParseDuration(v)
	if err != nil || d <= 0 {
		return def
	}
	return d
}

// NewSchedulers constructs (but does not start) each scheduler.
func NewSchedulers(cfg *config.Config, db *database.DB, nginxManager *nginx.Manager, repos *Repositories, svcs *Services) *Schedulers {
	// Raw log rotation metrics (npg_raw_log_rotate_runs_total), registered
	// where the rotation scheduler is wired.
	metrics.RegisterRawLogMetrics()

	s := &Schedulers{
		Renewal: scheduler.NewRenewalScheduler(
			repos.Certificate,
			svcs.Certificate,
			repos.SystemSettings,
			6*time.Hour,
			30,
		),
		Partition: scheduler.NewPartitionScheduler(
			db.DB,
			repos.SystemSettings,
			repos.SystemLog,
			repos.Dashboard,
		),
		LogRotate:      scheduler.NewLogRotateScheduler(nginxManager, svcs.RawLogArchiver.Wake),
		Backup:         scheduler.NewBackupScheduler(repos.Backup, repos.SystemSettings, cfg.BackupPath),
		FilterRefresh:  scheduler.NewFilterRefreshScheduler(svcs.FilterSubscription),
		SessionCleanup: scheduler.NewSessionCleanupScheduler(svcs.Auth, svcs.SSO),
		NotifyDispatch: scheduler.NewNotificationDispatchScheduler(svcs.NotifyDispatcher),
		NotifyDigest:   scheduler.NewNotificationDigestScheduler(svcs.NotifyDigest),
		ContainerReconcile: scheduler.NewContainerReconcileScheduler(
			svcs.ProxyHost,
			svcs.AuthProvider,
			svcs.DockerStats,
			containerReconcileInterval(),
		),
		DDNS: scheduler.NewDDNSScheduler(svcs.DDNS, ddnsIntervalFn(repos.SystemSettings)),
	}
	// Surface container-reconcile events (auth provider IP change / container down) to
	// the Logs view, not just container stdout. (#181 follow-up)
	s.ContainerReconcile.SetSystemLogRepo(repos.SystemLog)
	// Notifications (#221): setter injection, like the service graph does.
	s.Backup.SetNotificationService(svcs.Notification)
	// Expired challenge (CAPTCHA) tokens are pruned with the sessions.
	s.SessionCleanup.SetChallengeService(svcs.Challenge)
	// Disk guard (D1-D4).
	if svcs.DiskGuard != nil {
		s.DiskGuard = scheduler.NewDiskGuardScheduler(svcs.diskGuardCtx, svcs.diskGuardCancel, svcs.DiskGuard, diskGuardInterval())
	}
	// Domain entries (#320). Built and started even under
	// NPG_DNS_ENTRIES_DISABLED: the service's checks keep the files empty.
	if svcs.DNSEntries != nil {
		s.DNSEntries = scheduler.NewDNSEntryScheduler(svcs.DNSEntries)
	}

	if svcs.AutoHTTPS != nil {
		s.Renewal.AlsoOnRetry(svcs.AutoHTTPS.SettleOpen)
	}

	if svcs.HostMonitor != nil {
		s.HostMonitor = scheduler.NewHostMonitorScheduler(svcs.HostMonitor, service.HostMonitorInterval)
	}

	return s
}

// Start launches every scheduler.
func (s *Schedulers) Start() {
	s.Renewal.Start()
	s.Partition.Start()
	s.LogRotate.Start()
	s.Backup.Start()
	s.FilterRefresh.Start()
	s.SessionCleanup.Start()
	s.NotifyDispatch.Start()
	s.NotifyDigest.Start()
	s.ContainerReconcile.Start()
	s.DDNS.Start()
	s.HostMonitor.Start()
	if s.DiskGuard != nil {
		s.DiskGuard.Start()
	}
	if s.DNSEntries != nil {
		s.DNSEntries.Start()
	}
}

// Stop signals every scheduler to stop.
func (s *Schedulers) Stop() {
	if s == nil {
		return
	}
	s.Renewal.Stop()
	s.Partition.Stop()
	s.FilterRefresh.Stop()
	s.SessionCleanup.Stop()
	s.NotifyDispatch.Stop()
	s.NotifyDigest.Stop()
	s.ContainerReconcile.Stop()
	s.DDNS.Stop()
	s.HostMonitor.Stop()
	if s.DiskGuard != nil {
		s.DiskGuard.Stop()
	}
	if s.DNSEntries != nil {
		s.DNSEntries.Stop()
	}
	// LogRotateScheduler and BackupScheduler also expose Stop, but the
	// original main.go did not call them on shutdown. Keep the original
	// semantics for minimal behavior change.
}
