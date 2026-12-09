package handler

import (
	"context"
	"encoding/json"
	"net/http"

	"nginx-proxy-guard/internal/model"
)

// logRetentionReader reads the maintenance retention periods.
type logRetentionReader interface {
	Get(ctx context.Context) (*model.SystemSettings, error)
}

// logPruner drops the access, WAF and error logs older than a number of days.
type logPruner interface {
	PruneByRetention(ctx context.Context, retentionDays int) (int64, error)
}

// logSettingsView is GET /logs/settings: the stored row and the period the
// clean-up deletes by. log_settings.retention_days is still stored and
// returned, but nothing deletes by it any more: it once let the clean-up
// button remove everything older than 30 days while the maintenance settings
// promised three years.
type logSettingsView struct {
	*model.LogSettings
	// CleanupRetentionDays is the maintenance access log retention. The
	// access, WAF and error logs share one table and this one period, in the
	// daily retention job and in POST /logs/cleanup alike. Below 1: kept.
	CleanupRetentionDays int `json:"cleanup_retention_days"`
}

func (h *LogHandler) GetSettings(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()

	settings, err := h.logRepo.GetSettings(ctx)
	if err != nil {
		httpJSONErrorWithDetails(w, "Failed to get settings", http.StatusInternalServerError, SafeErrorDetail(err))
		return
	}
	system, err := h.retention.Get(ctx)
	if err != nil {
		httpJSONErrorWithDetails(w, "Failed to get settings", http.StatusInternalServerError, SafeErrorDetail(err))
		return
	}

	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(logSettingsView{LogSettings: settings, CleanupRetentionDays: system.AccessLogRetentionDays})
}

// Cleanup deletes now what the daily retention job would delete on its next
// run: the access, WAF and error logs older than the maintenance access log
// retention, through the same function.
func (h *LogHandler) Cleanup(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()

	system, err := h.retention.Get(ctx)
	if err != nil {
		httpJSONErrorWithDetails(w, "Failed to get settings", http.StatusInternalServerError, SafeErrorDetail(err))
		return
	}
	days := system.AccessLogRetentionDays

	deleted, err := h.pruner.PruneByRetention(ctx, days)
	if err != nil {
		httpJSONErrorWithDetails(w, "Failed to cleanup logs", http.StatusInternalServerError, SafeErrorDetail(err))
		return
	}

	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]interface{}{
		"deleted":        deleted,
		"retention_days": days,
		"message":        "Old logs cleaned up successfully",
	})
}
