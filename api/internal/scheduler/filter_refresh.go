package scheduler

import (
	"context"
	"fmt"
	"log"
	"sync"
	"time"

	"nginx-proxy-guard/internal/config"
	"nginx-proxy-guard/internal/model"
	"nginx-proxy-guard/internal/service"
)

// FilterRefreshScheduler handles periodic filter subscription refreshes
type FilterRefreshScheduler struct {
	service  *service.FilterSubscriptionService
	interval time.Duration
	stopChan chan struct{}
	stopOnce sync.Once
	running  bool
	mu       sync.Mutex
}

// NewFilterRefreshScheduler creates a new filter refresh scheduler
func NewFilterRefreshScheduler(svc *service.FilterSubscriptionService) *FilterRefreshScheduler {
	return &FilterRefreshScheduler{
		service:  svc,
		interval: config.FilterRefreshCheckInterval,
		stopChan: make(chan struct{}),
	}
}

// Start begins the filter refresh scheduler
func (s *FilterRefreshScheduler) Start() {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.running {
		return
	}
	s.running = true

	go s.run()
	log.Printf("[Scheduler] Filter refresh scheduler started (check interval: %v)", s.interval)
}

// Stop stops the filter refresh scheduler
func (s *FilterRefreshScheduler) Stop() {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.running {
		return
	}
	s.stopOnce.Do(func() {
		close(s.stopChan)
	})
	s.running = false
	log.Println("[Scheduler] Filter refresh scheduler stopped")
}

func (s *FilterRefreshScheduler) run() {
	// Initial delay before first check
	select {
	case <-time.After(30 * time.Second):
	case <-s.stopChan:
		return
	}

	// Run immediately after initial delay
	s.checkAndRefresh()

	ticker := time.NewTicker(s.interval)
	defer ticker.Stop()

	for {
		select {
		case <-ticker.C:
			s.checkAndRefresh()
		case <-s.stopChan:
			return
		}
	}
}

func (s *FilterRefreshScheduler) checkAndRefresh() {
	defer func() {
		if r := recover(); r != nil {
			log.Printf("[Scheduler] Panic in filter refresh: %v", r)
		}
	}()

	ctx := context.Background()

	subs, err := s.service.GetEnabledSubscriptions(ctx)
	if err != nil {
		log.Printf("[Scheduler] Error getting enabled subscriptions: %v", err)
		return
	}

	if len(subs) == 0 {
		return
	}

	now := time.Now()
	refreshed := 0

	for _, sub := range subs {
		if s.isRefreshDue(sub, now) {
			log.Printf("[Scheduler] Refreshing filter subscription: %s (%s)", sub.Name, sub.ID)
			if _, err := s.service.Refresh(ctx, sub.ID); err != nil {
				log.Printf("[Scheduler] Failed to refresh subscription %s: %v", sub.ID, err)
			} else {
				refreshed++
			}
		}
	}

	if refreshed > 0 {
		log.Printf("[Scheduler] Refreshed %d filter subscription(s)", refreshed)
	}
}

// retryFailedAfter is how long a list that could not be fetched is left alone.
const retryFailedAfter = time.Hour

// isRefreshDue checks if a subscription needs to be refreshed
func (s *FilterRefreshScheduler) isRefreshDue(sub model.FilterSubscription, now time.Time) bool {
	// A failed fetch counts as the last one. Try again soon rather than at the
	// next time of the schedule, which can be a month away.
	if sub.LastError != nil && *sub.LastError != "" && sub.LastFetchedAt != nil &&
		now.After(sub.LastFetchedAt.Add(retryFailedAfter)) {
		return true
	}
	switch sub.RefreshType {
	case "interval":
		return s.isIntervalDue(sub, now)
	case "daily":
		return s.isDailyDue(sub, now)
	case "cron":
		return s.isCronDue(sub, now)
	default:
		return s.isIntervalDue(sub, now)
	}
}

// isIntervalDue checks if interval-based refresh is due
func (s *FilterRefreshScheduler) isIntervalDue(sub model.FilterSubscription, now time.Time) bool {
	if sub.LastFetchedAt == nil {
		return true
	}

	duration, err := time.ParseDuration(sub.RefreshValue)
	if err != nil {
		// Default to 24h if parse fails
		duration = 24 * time.Hour
	}

	return now.After(sub.LastFetchedAt.Add(duration))
}

// isDailyDue checks a refresh at a time of day (HH:MM).
func (s *FilterRefreshScheduler) isDailyDue(sub model.FilterSubscription, now time.Time) bool {
	at, err := time.Parse("15:04", sub.RefreshValue)
	if err != nil {
		return false
	}
	return scheduleDue(fmt.Sprintf("%d %d * * *", at.Minute(), at.Hour()), sub.LastFetchedAt, now)
}

// isCronDue checks a refresh on a cron schedule.
func (s *FilterRefreshScheduler) isCronDue(sub model.FilterSubscription, now time.Time) bool {
	return scheduleDue(sub.RefreshValue, sub.LastFetchedAt, now)
}

// scheduleDue reports whether a time of the schedule has passed since the last
// fetch. The check runs every few minutes, so waiting for the exact minute of
// the schedule, or for the check to land after it on the same day, would miss
// some of them.
func scheduleDue(spec string, last *time.Time, now time.Time) bool {
	if last == nil {
		return true
	}
	sched, err := model.ParseBackupSchedule(spec)
	if err != nil {
		// Saved before the value was checked: refresh once a day.
		return now.After(last.Add(24 * time.Hour))
	}
	return !now.Before(sched.Next(last.In(now.Location())))
}
