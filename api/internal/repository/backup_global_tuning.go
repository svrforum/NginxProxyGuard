package repository

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"strings"

	"github.com/lib/pq"

	"nginx-proxy-guard/internal/model"
)

// globalTuningColumn pairs a global_settings column with its backup field.
type globalTuningColumn struct {
	name  string
	field any // pointer to the field, itself a pointer: nil means absent
}

// globalTuningColumns lists every column of model.GlobalTuningExport once, for
// the export and the import alike.
func globalTuningColumns(t *model.GlobalTuningExport) []globalTuningColumn {
	return []globalTuningColumn{
		{"brotli_enabled", &t.BrotliEnabled},
		{"brotli_static", &t.BrotliStatic},
		{"brotli_comp_level", &t.BrotliCompLevel},
		{"brotli_min_length", &t.BrotliMinLength},
		{"brotli_types", &t.BrotliTypes},
		{"proxy_buffer_size", &t.ProxyBufferSize},
		{"proxy_buffers", &t.ProxyBuffers},
		{"proxy_busy_buffers_size", &t.ProxyBusyBuffersSize},
		{"proxy_max_temp_file_size", &t.ProxyMaxTempFileSize},
		{"proxy_temp_file_write_size", &t.ProxyTempFileWriteSize},
		{"proxy_buffering", &t.ProxyBuffering},
		{"proxy_request_buffering", &t.ProxyRequestBuffering},
		{"open_file_cache_enabled", &t.OpenFileCacheEnabled},
		{"open_file_cache_max", &t.OpenFileCacheMax},
		{"open_file_cache_inactive", &t.OpenFileCacheInactive},
		{"open_file_cache_valid", &t.OpenFileCacheValid},
		{"open_file_cache_min_uses", &t.OpenFileCacheMinUses},
		{"open_file_cache_errors", &t.OpenFileCacheErrors},
		{"limit_conn_enabled", &t.LimitConnEnabled},
		{"limit_conn_zone_size", &t.LimitConnZoneSize},
		{"limit_conn_per_ip", &t.LimitConnPerIP},
		{"limit_req_enabled", &t.LimitReqEnabled},
		{"limit_req_zone_size", &t.LimitReqZoneSize},
		{"limit_req_rate", &t.LimitReqRate},
		{"limit_req_burst", &t.LimitReqBurst},
		{"reset_timedout_connection", &t.ResetTimedoutConnection},
		{"limit_rate", &t.LimitRate},
		{"limit_rate_after", &t.LimitRateAfter},
	}
}

func (r *BackupRepository) exportGlobalTuning(ctx context.Context) (model.GlobalTuningExport, error) {
	var t model.GlobalTuningExport
	var names []string
	var fields []any
	for _, c := range globalTuningColumns(&t) {
		names = append(names, c.name)
		fields = append(fields, c.field)
	}
	err := r.db.QueryRowContext(ctx, "SELECT "+strings.Join(names, ", ")+" FROM global_settings LIMIT 1").Scan(fields...)
	if err == sql.ErrNoRows {
		return t, nil
	}
	return t, err
}

// importGlobalTuning writes the fields the backup has and leaves the others.
func (r *BackupRepository) importGlobalTuning(ctx context.Context, tx *sql.Tx, t *model.GlobalTuningExport) error {
	var sets []string
	var args []any
	for i, c := range globalTuningColumns(t) {
		sets = append(sets, fmt.Sprintf("%s = COALESCE($%d, %s)", c.name, i+1, c.name))
		switch f := c.field.(type) {
		case **bool:
			args = append(args, *f)
		case **int:
			args = append(args, *f)
		case **string:
			args = append(args, *f)
		default:
			return fmt.Errorf("global setting %s has an unexpected type", c.name)
		}
	}
	_, err := tx.ExecContext(ctx, "UPDATE global_settings SET "+strings.Join(sets, ", "), args...)
	return err
}

func (r *BackupRepository) exportNotificationChannels(ctx context.Context) ([]model.NotificationChannelExport, error) {
	rows, err := r.db.QueryContext(ctx, `SELECT `+channelColumns+` FROM notification_channels ORDER BY name`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	channels, err := scanChannels(rows)
	if err != nil {
		return nil, err
	}
	out := make([]model.NotificationChannelExport, 0, len(channels)) // not nil: "none" replaces, absent does not
	for _, c := range channels {
		out = append(out, model.NotificationChannelExport{
			Name: c.Name, Type: c.Type, Enabled: c.Enabled, Config: c.Config,
			Events: c.Events, DigestEvents: c.DigestEvents, RichFormat: c.RichFormat, Language: c.Language,
			DashboardURL: c.DashboardURL, DigestEnabled: c.DigestEnabled, DigestHour: c.DigestHour,
			AllowPrivateTarget: c.AllowPrivateTarget, Template: c.Template,
		})
	}
	return out, nil
}

// importNotificationChannels replaces the channels with the backup's. nil, from
// a backup without the section, keeps them.
func (r *BackupRepository) importNotificationChannels(ctx context.Context, tx *sql.Tx, channels []model.NotificationChannelExport) error {
	if channels == nil {
		return nil
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM notification_channels`); err != nil {
		return err
	}
	for _, c := range channels {
		config, err := json.Marshal(c.Config)
		if err != nil {
			return fmt.Errorf("channel %s: %w", c.Name, err)
		}
		if c.Config == nil {
			config = []byte("{}")
		}
		if _, err := tx.ExecContext(ctx, `
			INSERT INTO notification_channels (name, type, enabled, config, events, digest_events,
				rich_format, language, dashboard_url, digest_enabled, digest_hour, allow_private_target, template)
			VALUES ($1,$2,$3,$4,COALESCE($5,'{}'::text[]),COALESCE($6,'{}'::text[]),$7,COALESCE(NULLIF($8,''),'en'),NULLIF($9,''),$10,$11,$12,NULLIF($13,''))`,
			c.Name, c.Type, c.Enabled, config, pq.Array(c.Events), pq.Array(c.DigestEvents),
			c.RichFormat, c.Language, c.DashboardURL, c.DigestEnabled, c.DigestHour, c.AllowPrivateTarget, c.Template); err != nil {
			return fmt.Errorf("channel %s: %w", c.Name, err)
		}
	}
	return nil
}
