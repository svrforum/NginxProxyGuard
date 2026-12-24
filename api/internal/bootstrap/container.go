package bootstrap

import (
	"context"
	"fmt"
	"os"
	"time"

	"nginx-proxy-guard/internal/config"
	"nginx-proxy-guard/internal/database"
	"nginx-proxy-guard/internal/metrics"
	"nginx-proxy-guard/internal/nginx"
	"nginx-proxy-guard/pkg/cache"
)

// startupTimeout bounds the whole boot reconciliation in Startup: nginx.conf
// regen (own nginx -t), filter-subscription configs, SyncAllConfigs over every
// host (N×repo queries + nginx -t + reload + auto-recovery), redirect hosts and
// the default server. A single nginx -t alone is budgeted config.NginxTestTimeout
// (60s), so the generic 30s config.ContextTimeout silently truncated the resync
// on large installs — every step past the deadline failed with context-deadline
// and was logged only as a warning. The budget must comfortably exceed the
// slowest single operation it contains; SIGTERM still cancels early because the
// context derives from main's root ctx.
const startupTimeout = 5 * time.Minute

// Container is the composition root.  It owns every long-lived dependency
// (database, cache, nginx manager, repositories, services, handlers,
// schedulers) and provides a single entry point for startup and shutdown.
type Container struct {
	Config       *config.Config
	DB           *database.DB
	Cache        *cache.RedisClient
	Nginx        *nginx.Manager
	Repositories *Repositories
	Services     *Services
	Handlers     *Handlers
	Schedulers   *Schedulers
}

// NewContainer wires the full dependency graph in the exact order used by
// the original main.go:
//
//	DB → Cache → Nginx → Repositories → Services → cross-service callbacks
//	   → Handlers → Schedulers.
func NewContainer(cfg *config.Config) (*Container, error) {
	// Register Prometheus metrics with the default registry exactly once.
	// Register is sync.Once-guarded so additional calls are no-ops.
	metrics.Register()

	db, err := InitDB(cfg)
	if err != nil {
		return nil, err
	}

	redisCache := InitCache(cfg)

	nginxManager := nginx.NewManager(cfg.NginxConfigPath, cfg.NginxCertsPath)

	// Post-reload health probe (opt-out via NPG_HEALTH_PROBE=false)
	probeDisabled := os.Getenv("NPG_HEALTH_PROBE") == "false"
	nginxContainer := os.Getenv("NGINX_CONTAINER")
	if nginxContainer == "" {
		nginxContainer = "npg-proxy"
	}
	nginxHTTPPort := os.Getenv("NGINX_HTTP_PORT")
	if nginxHTTPPort == "" {
		nginxHTTPPort = "80"
	}
	nginxManager.SetHealthProber(nginx.NewHealthProber(nginxContainer, nginxHTTPPort, probeDisabled))

	repos := InitRepositories(db, redisCache)
	// nginx.conf defines a global limit zone's old name while a host's
	// Advanced Config still uses it (nginx.LegacyZoneRefs).
	nginxManager.SetLegacyZoneRefSource(repos.ProxyHost.ListLegacyZoneRefTexts)
	svcs := InitServices(cfg, db, redisCache, nginxManager, repos)
	wireServiceCallbacks(svcs, repos)
	handlers := InitHandlers(repos, svcs, nginxManager, redisCache, db)
	handlers.ProxyHost.SetAutoHTTPS(svcs.AutoHTTPS, backendProbe(cfg.NginxContainer))
	wirePipelineCanaryHealer(svcs, handlers)
	schedulers := NewSchedulers(cfg, db, nginxManager, repos, svcs)

	return &Container{
		Config:       cfg,
		DB:           db,
		Cache:        redisCache,
		Nginx:        nginxManager,
		Repositories: repos,
		Services:     svcs,
		Handlers:     handlers,
		Schedulers:   schedulers,
	}, nil
}

// wirePipelineCanaryHealer connects the Phase-2 auto-heal seam. Done after
// InitHandlers because the healer needs the SystemSettings handler (raw-log
// re-apply) and the LogCollector (tail restart). Stage->action map mirrors the
// design spec §4.B; non-healable stages return an error so the canary escalates.
func wirePipelineCanaryHealer(svcs *Services, handlers *Handlers) {
	if svcs.PipelineCanary == nil {
		return
	}
	sys := handlers.SystemSettings
	lc := svcs.LogCollector
	svcs.PipelineCanary.SetHealer(func(ctx context.Context, stage string) error {
		switch stage {
		case "nginx_write":
			return sys.ForceEnableRawLog(ctx)
		case "path_mismatch", "tail_stalled":
			if lc != nil {
				lc.RestartTail()
			}
			return nil
		default:
			return fmt.Errorf("stage %q is not auto-healable", stage)
		}
	})
}

// Startup performs one-time startup side effects and launches background
// services.  Errors from individual startup steps are logged but not
// returned — the auto-recovery code path already treats sync errors as
// best-effort.
func (c *Container) Startup(ctx context.Context) error {
	startupCtx, cancel := context.WithTimeout(ctx, startupTimeout)
	defer cancel()
	deferred, err := runStartup(startupCtx, c)
	if err != nil {
		return err
	}

	startBackgroundServices(ctx, c)
	applyWhenNginxUp(ctx, c, deferred)
	return nil
}

// StartSchedulers launches the scheduler goroutines.  Split from
// Startup so the router can be wired up before schedulers begin firing.
func (c *Container) StartSchedulers(_ context.Context) {
	c.Schedulers.Start()
}

// StopAll signals every background service and scheduler to stop.
func (c *Container) StopAll() {
	c.Services.StopBackgroundServices()
	c.Schedulers.Stop()
}

// Close releases low-level resources (DB, cache).  Call from defer in
// main so resources are freed even if startup fails.
func (c *Container) Close() {
	if c.Cache != nil {
		_ = c.Cache.Close()
	}
	if c.DB != nil {
		_ = c.DB.Close()
	}
}
