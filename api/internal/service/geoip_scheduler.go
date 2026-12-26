package service

import (
	"context"
	"fmt"
	"log"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"nginx-proxy-guard/internal/model"
	"nginx-proxy-guard/internal/repository"
)

// ValidMaxMindAccountID reports whether s is a usable MaxMind account ID. geoipupdate
// 7.x requires a positive numeric AccountID alongside the LicenseKey — a blank/0/non-numeric
// value silently fails auth, which users mistake for a bad license key. (#184)
func ValidMaxMindAccountID(s string) bool {
	n, err := strconv.Atoi(strings.TrimSpace(s))
	return err == nil && n > 0
}

// ExtractGeoIPUpdateError pulls the meaningful failure reason out of geoipupdate's
// verbose output. `geoipupdate -v` prints a "geoipupdate version X.Y.Z (...)" banner on
// the first line, so the raw output is useless in the UI's truncated detail column —
// surface the actual error line(s) instead. (#184)
func ExtractGeoIPUpdateError(output string, exitErr error) string {
	var errLines []string
	var lastNonEmpty string
	for _, raw := range strings.Split(output, "\n") {
		ln := strings.TrimSpace(raw)
		if ln == "" || strings.HasPrefix(ln, "geoipupdate version") {
			continue
		}
		lastNonEmpty = ln
		low := strings.ToLower(ln)
		for _, kw := range []string{"error", "unauthorized", "invalid", "forbidden", "denied", "unexpected", "failed"} {
			if strings.Contains(low, kw) {
				errLines = append(errLines, ln)
				break
			}
		}
	}
	msg := strings.Join(errLines, "; ")
	if msg == "" {
		msg = lastNonEmpty
	}
	if msg == "" && exitErr != nil {
		msg = exitErr.Error()
	}
	if msg == "" {
		msg = "geoipupdate produced no output"
	}
	if len(msg) > 500 {
		msg = msg[:500] + "…"
	}
	return msg
}

// GeoIPScheduler handles automatic GeoIP database updates
// GeoIPNginxReloader is the slice of nginx.Manager this scheduler needs
// (narrow interface dep, matching the other services).
type GeoIPNginxReloader interface {
	TestAndReload(ctx context.Context) error
}

type GeoIPScheduler struct {
	settingsRepo         *repository.SystemSettingsRepository
	historyRepo          *repository.GeoIPHistoryRepository
	geoipService         *GeoIPService
	cloudProviderService *CloudProviderService
	nginx                GeoIPNginxReloader
	syncHosts            func(ctx context.Context) error
	databaseMu           sync.Mutex
	databaseLoaded       bool // when the hosts were last written
	stopCh               chan struct{}
	wg                   sync.WaitGroup
	mu                   sync.Mutex
	running              bool
	checkInterval        time.Duration
}

// SetHostSync wires what writes the configs of all hosts. Country rules are
// written differently while there is no database (model.GeoRestriction).
func (s *GeoIPScheduler) SetHostSync(sync func(ctx context.Context) error) { s.syncHosts = sync }

// followDatabase writes the hosts again when the country database has come or
// gone since they were written, and reports whether it did.
func (s *GeoIPScheduler) followDatabase(ctx context.Context) bool {
	s.databaseMu.Lock()
	defer s.databaseMu.Unlock()
	loaded := CountryDatabaseLoaded()
	if s.syncHosts == nil || loaded == s.databaseLoaded {
		return false
	}
	s.databaseLoaded = loaded // once for a change: a host that fails would fail every minute
	log.Printf("[GeoIP Scheduler] nginx country database: %s; writing the country rules of all hosts again", map[bool]string{true: "loaded", false: "gone"}[loaded])
	if err := s.syncHosts(ctx); err != nil {
		log.Printf("[GeoIP Scheduler] Warning: not every host was written: %v", err)
		return false
	}
	return true
}

// SetNginxReloader wires the nginx manager so a completed database update can
// take effect immediately instead of at the next unrelated reload.
func (s *GeoIPScheduler) SetNginxReloader(n GeoIPNginxReloader) { s.nginx = n }

// NewGeoIPScheduler creates a new GeoIP scheduler
func NewGeoIPScheduler(
	settingsRepo *repository.SystemSettingsRepository,
	historyRepo *repository.GeoIPHistoryRepository,
	geoipService *GeoIPService,
) *GeoIPScheduler {
	return &GeoIPScheduler{
		settingsRepo:  settingsRepo,
		historyRepo:   historyRepo,
		geoipService:  geoipService,
		checkInterval: 1 * time.Hour, // Check every hour if update is needed

		databaseLoaded: CountryDatabaseLoaded(), // the startup writes the hosts after this
	}
}

// Start starts the scheduler
func (s *GeoIPScheduler) Start() {
	s.mu.Lock()
	if s.running {
		s.mu.Unlock()
		return
	}
	s.running = true
	s.stopCh = make(chan struct{})
	s.mu.Unlock()

	s.wg.Add(1)
	go s.run()
	log.Println("[GeoIP Scheduler] Started")
}

// Stop stops the scheduler
func (s *GeoIPScheduler) Stop() {
	s.mu.Lock()
	if !s.running {
		s.mu.Unlock()
		return
	}
	s.running = false
	close(s.stopCh)
	s.mu.Unlock()

	s.wg.Wait()
	log.Println("[GeoIP Scheduler] Stopped")
}

// SetCloudProviderService sets the cloud provider service for seeding
func (s *GeoIPScheduler) SetCloudProviderService(svc *CloudProviderService) {
	s.cloudProviderService = svc
}

func (s *GeoIPScheduler) run() {
	defer s.wg.Done()

	// Initial check after a short delay
	select {
	case <-time.After(30 * time.Second):
		s.checkAndUpdate()
	case <-s.stopCh:
		return
	}

	ticker := time.NewTicker(s.checkInterval)
	defer ticker.Stop()
	// The nginx container also looks for the databases on its own when it starts.
	watch := time.NewTicker(time.Minute)
	defer watch.Stop()

	for {
		select {
		case <-watch.C:
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Minute)
			s.followDatabase(ctx)
			cancel()
		case <-ticker.C:
			s.checkAndUpdate()
		case <-s.stopCh:
			return
		}
	}
}

func (s *GeoIPScheduler) checkAndUpdate() {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Minute)
	defer cancel()

	// Get settings
	settings, err := s.settingsRepo.Get(ctx)
	if err != nil {
		log.Printf("[GeoIP Scheduler] Failed to get settings: %v", err)
		return
	}

	// Check if auto-update is enabled
	if !settings.GeoIPAutoUpdate {
		return
	}

	// Check if license key is configured
	if settings.MaxmindLicenseKey == "" {
		return
	}

	// Check if update is needed based on interval
	if settings.GeoIPLastUpdated != nil {
		interval := parseUpdateInterval(settings.GeoIPUpdateInterval)
		nextUpdate := settings.GeoIPLastUpdated.Add(interval)
		if time.Now().Before(nextUpdate) {
			return // Not time yet
		}
	}

	log.Println("[GeoIP Scheduler] Starting automatic update...")
	s.RunUpdate(ctx, model.GeoIPTriggerAuto, settings.MaxmindLicenseKey, settings.MaxmindAccountID)
}

// RunUpdate runs a GeoIP database update
func (s *GeoIPScheduler) RunUpdate(ctx context.Context, triggerType model.GeoIPTriggerType, licenseKey, accountID string) error {
	// Create history record
	history, err := s.historyRepo.Create(ctx, triggerType)
	if err != nil {
		log.Printf("[GeoIP Scheduler] Failed to create history record: %v", err)
		// Continue anyway
	}

	// Run the update
	err = s.runGeoIPUpdate(ctx, licenseKey, accountID)

	if err != nil {
		log.Printf("[GeoIP Scheduler] Update failed: %v", err)
		if history != nil {
			s.historyRepo.UpdateFailed(ctx, history.ID, err.Error())
		}
		return err
	}

	// Get file sizes
	geoipPath := "/etc/nginx/geoip"
	var countrySize, asnSize int64
	if fi, err := os.Stat(filepath.Join(geoipPath, "GeoLite2-Country.mmdb")); err == nil {
		countrySize = fi.Size()
	}
	if fi, err := os.Stat(filepath.Join(geoipPath, "GeoLite2-ASN.mmdb")); err == nil {
		asnSize = fi.Size()
	}

	// Update history
	if history != nil {
		s.historyRepo.UpdateSuccess(ctx, history.ID, "GeoLite2", countrySize, asnSize)
	}

	// Update settings
	s.settingsRepo.UpdateGeoIPStatus(ctx, time.Now(), "GeoLite2")

	// Reload GeoIP databases in memory
	if s.geoipService != nil {
		s.geoipService.LoadDatabases()
	}

	// Reload nginx too. The update above swaps geoip-active.conf from the
	// disabled placeholder to the real geoip2 blocks, but nginx keeps the OLD
	// maps until it reloads — and the placeholder resolves EVERY address to
	// "--", which the country whitelist deliberately allows. So between a
	// successful database install and the next unrelated reload, a
	// country-whitelist host silently accepts the whole internet (#272).
	if s.nginx != nil && !s.followDatabase(ctx) {
		if err := s.nginx.TestAndReload(ctx); err != nil {
			log.Printf("[GeoIP Scheduler] Warning: nginx reload after GeoIP update failed, geo rules stay on the previous database until the next reload: %v", err)
		} else {
			log.Println("[GeoIP Scheduler] nginx reloaded — geo rules now use the updated database")
		}
	}

	// Seed cloud providers when GeoIP is successfully updated
	if s.cloudProviderService != nil {
		if err := s.cloudProviderService.SeedDefaultProviders(ctx); err != nil {
			log.Printf("[GeoIP Scheduler] Failed to seed cloud providers: %v", err)
		}
	}

	log.Println("[GeoIP Scheduler] Update completed successfully")
	return nil
}

func (s *GeoIPScheduler) runGeoIPUpdate(ctx context.Context, licenseKey, accountID string) error {
	geoipPath := "/etc/nginx/geoip"
	confPath := filepath.Join(geoipPath, "GeoIP.conf")

	// geoipupdate 7.x needs BOTH a numeric AccountID and a LicenseKey; a missing/0/
	// non-numeric account ID is the most common cause of "update failed" and is not
	// fixed by re-issuing the license key. Fail with a clear, actionable message. (#184)
	if !ValidMaxMindAccountID(accountID) {
		return fmt.Errorf("MaxMind Account ID is missing or invalid (must be the numeric account ID, not just a license key); set it in System Settings → GeoIP")
	}

	// Create directory if not exists
	if err := os.MkdirAll(geoipPath, 0755); err != nil {
		return fmt.Errorf("failed to create geoip directory: %w", err)
	}

	// Create GeoIP.conf
	conf := fmt.Sprintf(`# GeoIP.conf for Nginx Proxy Guard
# Auto-generated by GeoIP Scheduler

AccountID %s
LicenseKey %s
EditionIDs GeoLite2-Country GeoLite2-ASN
DatabaseDirectory %s
`, accountID, licenseKey, geoipPath)

	if err := os.WriteFile(confPath, []byte(conf), 0600); err != nil {
		return fmt.Errorf("failed to write GeoIP.conf: %w", err)
	}

	// Run geoipupdate
	cmd := exec.CommandContext(ctx, "geoipupdate", "-f", confPath, "-v")
	output, err := cmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf("geoipupdate failed: %s", ExtractGeoIPUpdateError(string(output), err))
	}

	log.Printf("[GeoIP Scheduler] geoipupdate output: %s", string(output))

	// Update the symlink to use the enabled config
	enabledConf := filepath.Join(geoipPath, "geoip-enabled.conf")
	activeConf := filepath.Join(geoipPath, "geoip-active.conf")

	// Remove .no-geoip flag if exists
	os.Remove(filepath.Join(geoipPath, ".no-geoip"))

	// Update symlink
	os.Remove(activeConf)
	if err := os.Symlink(enabledConf, activeConf); err != nil {
		log.Printf("[GeoIP Scheduler] Warning: failed to update symlink: %v", err)
	}

	return nil
}

// parseUpdateInterval parses interval string like "1d", "7d", "30d" to duration
func parseUpdateInterval(interval string) time.Duration {
	if interval == "" {
		return 7 * 24 * time.Hour // Default 7 days
	}

	var days int
	if _, err := fmt.Sscanf(interval, "%dd", &days); err == nil && days > 0 {
		return time.Duration(days) * 24 * time.Hour
	}

	return 7 * 24 * time.Hour // Default 7 days
}
