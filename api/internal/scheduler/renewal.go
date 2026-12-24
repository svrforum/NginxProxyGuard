package scheduler

import (
	"context"
	"log"
	"time"

	"nginx-proxy-guard/internal/model"
	"nginx-proxy-guard/internal/repository"
	"nginx-proxy-guard/internal/service"
)

// The window the settings page offers. The floor leaves a week of retries: the
// setting had no effect before v2.76.0, so a stored 1 was never tried out.
const (
	minRenewDaysBefore = 7
	maxRenewDaysBefore = 60
)

// RenewalSettings is where the operator's "renew N days before expiry" is read.
type RenewalSettings interface {
	Get(ctx context.Context) (*model.SystemSettings, error)
}

// RenewalScheduler handles automatic certificate renewals
type RenewalScheduler struct {
	certRepo    *repository.CertificateRepository
	certService *service.CertificateService
	settings    RenewalSettings
	interval    time.Duration
	daysBuffer  int // Used when the settings cannot be read
	stopChan    chan struct{}
	running     bool
	alsoOnRetry func(context.Context)
}

// NewRenewalScheduler creates a new renewal scheduler
func NewRenewalScheduler(
	certRepo *repository.CertificateRepository,
	certService *service.CertificateService,
	settings RenewalSettings,
	interval time.Duration,
	daysBuffer int,
) *RenewalScheduler {
	if interval == 0 {
		interval = 24 * time.Hour // Default to once per day
	}
	if daysBuffer == 0 {
		daysBuffer = 30 // Default to 30 days before expiry
	}

	return &RenewalScheduler{
		certRepo:    certRepo,
		certService: certService,
		settings:    settings,
		interval:    interval,
		daysBuffer:  daysBuffer,
		stopChan:    make(chan struct{}),
	}
}

// AlsoOnRetry has f called every five minutes, after the certificates that
// could not be issued yet. Call it before Start.
func (s *RenewalScheduler) AlsoOnRetry(f func(context.Context)) { s.alsoOnRetry = f }

// Start begins the renewal scheduler
func (s *RenewalScheduler) Start() {
	if s.running {
		return
	}
	s.running = true

	go s.run()
	log.Printf("[Scheduler] Certificate renewal scheduler started (interval: %v)", s.interval)
}

// Stop stops the renewal scheduler
func (s *RenewalScheduler) Stop() {
	if !s.running {
		return
	}
	close(s.stopChan)
	s.running = false
	log.Println("[Scheduler] Certificate renewal scheduler stopped")
}

func (s *RenewalScheduler) run() {
	// Run immediately on start
	s.checkAndRenew()

	ticker := time.NewTicker(s.interval)
	defer ticker.Stop()
	// Certificates that could not be issued yet have their own, shorter pauses
	// (model.Certificate.NextRetry).
	retry := time.NewTicker(5 * time.Minute)
	defer retry.Stop()

	for {
		select {
		case <-ticker.C:
			s.checkAndRenew()
		case <-retry.C:
			s.certService.RetryFailed(context.Background())
			if s.alsoOnRetry != nil {
				s.alsoOnRetry(context.Background())
			}
		case <-s.stopChan:
			return
		}
	}
}

func (s *RenewalScheduler) checkAndRenew() {
	ctx := context.Background()

	log.Println("[Scheduler] Checking for certificates needing renewal...")

	// Get certificates expiring soon with auto_renew enabled
	certs, err := s.certRepo.GetExpiringSoon(ctx, s.renewDaysBefore(ctx))
	if err != nil {
		log.Printf("[Scheduler] Error getting expiring certificates: %v", err)
		return
	}

	if len(certs) == 0 {
		log.Println("[Scheduler] No certificates need renewal")
		return
	}

	log.Printf("[Scheduler] Found %d certificate(s) needing renewal", len(certs))

	for _, cert := range certs {
		// Skip if already renewing
		if cert.Status == model.CertStatusRenewing {
			log.Printf("[Scheduler] Certificate %s is already renewing, skipping", cert.ID)
			continue
		}

		// Skip custom uploaded certificates (they can't be auto-renewed)
		if cert.Provider == model.CertProviderCustom {
			log.Printf("[Scheduler] Certificate %s is a custom upload, cannot auto-renew", cert.ID)
			continue
		}

		if renewedTooRecently(cert, time.Now()) {
			continue
		}

		// Back off failing renewals: when the last attempt errored within the
		// past 24h, skip this cycle unless expiry is within 7 days. Without
		// this, a permanently-failing cert (e.g. domain no longer resolving)
		// hammers the ACME endpoint every cycle and burns Let's Encrypt rate
		// limits. In the final week before expiry every cycle retries.
		if cert.ErrorMessage != nil && *cert.ErrorMessage != "" &&
			cert.RenewalAttemptedAt != nil && time.Since(*cert.RenewalAttemptedAt) < 24*time.Hour &&
			cert.ExpiresAt != nil && time.Until(*cert.ExpiresAt) > 7*24*time.Hour {
			log.Printf("[Scheduler] Certificate %s last renewal failed %.0fh ago, backing off (expires %s)",
				cert.ID, time.Since(*cert.RenewalAttemptedAt).Hours(), cert.ExpiresAt.Format("2006-01-02"))
			continue
		}

		// Attempt renewal
		log.Printf("[Scheduler] Renewing certificate %s for domains: %v", cert.ID, cert.DomainNames)

		if err := s.certService.Renew(ctx, cert.ID); err != nil {
			log.Printf("[Scheduler] Failed to renew certificate %s: %v", cert.ID, err)
			continue
		}

		log.Printf("[Scheduler] Successfully initiated renewal for certificate %s", cert.ID)
	}
}

// renewDaysBefore is read at every check, so a change on the settings page
// applies without a restart.
func (s *RenewalScheduler) renewDaysBefore(ctx context.Context) int {
	settings, err := s.settings.Get(ctx)
	if err != nil || settings == nil {
		log.Printf("[Scheduler] Could not read the renewal window, using %d days: %v", s.daysBuffer, err)
		return s.daysBuffer
	}
	days := settings.ACMERenewDaysBefore
	if days < 1 {
		return s.daysBuffer
	}
	return min(max(days, minRenewDaysBefore), maxRenewDaysBefore)
}

// renewedTooRecently holds back a certificate that still has more than two
// thirds of its life left. One shorter-lived than the window is inside it from
// the day it is issued, and would be renewed again at every check.
func renewedTooRecently(cert model.Certificate, now time.Time) bool {
	if cert.IssuedAt == nil || cert.ExpiresAt == nil {
		return false
	}
	life := cert.ExpiresAt.Sub(*cert.IssuedAt)
	return life > 0 && cert.ExpiresAt.Sub(now) > life*2/3
}

// CheckNow triggers an immediate renewal check
func (s *RenewalScheduler) CheckNow() {
	go s.checkAndRenew()
}
