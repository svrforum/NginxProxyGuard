package repository

import (
	"context"
	"testing"

	"nginx-proxy-guard/internal/model"
)

// The settings added in v2.75.4 survive a round trip, and a backup made before
// it leaves the installation's values and channels as they are.
func TestGlobalTuningAndChannelsRoundTripAgainstTheDatabase(t *testing.T) {
	db, _ := openSchemaTestDB(t)
	ctx := context.Background()
	mustExec(t, db,
		`CREATE TABLE global_settings (LIKE public.global_settings INCLUDING DEFAULTS)`,
		`CREATE TABLE notification_channels (LIKE public.notification_channels INCLUDING DEFAULTS)`,
		`INSERT INTO global_settings (limit_rate, limit_req_enabled, brotli_types, proxy_buffering) VALUES (4096, true, 'text/css', 'off')`,
		`INSERT INTO notification_channels (name, type, config, events, language, digest_hour) VALUES ('ops', 'webhook', '{"url":"https://hooks.example.com/x"}', '{ip.banned}', 'ko', 7)`,
	)
	repo := NewBackupRepository(db)
	tuning, err := repo.exportGlobalTuning(ctx)
	if err != nil {
		t.Fatal(err)
	}
	channels, err := repo.exportNotificationChannels(ctx)
	if err != nil {
		t.Fatal(err)
	}

	restore := func(tuning model.GlobalTuningExport, channels []model.NotificationChannelExport) {
		t.Helper()
		tx, err := db.Begin()
		if err != nil {
			t.Fatal(err)
		}
		defer tx.Rollback()
		if err := repo.importGlobalTuning(ctx, tx, &tuning); err != nil {
			t.Fatal(err)
		}
		if err := repo.importNotificationChannels(ctx, tx, channels); err != nil {
			t.Fatal(err)
		}
		if err := tx.Commit(); err != nil {
			t.Fatal(err)
		}
	}
	check := func(when string) {
		t.Helper()
		var ok bool
		if err := db.QueryRow(`SELECT limit_rate = 4096 AND limit_req_enabled AND brotli_types = 'text/css' AND proxy_buffering = 'off' FROM global_settings`).Scan(&ok); err != nil || !ok {
			t.Errorf("%s: the settings are not as saved (err %v)", when, err)
		}
		ok = false
		if err := db.QueryRow(`SELECT config->>'url' = 'https://hooks.example.com/x' AND events = '{ip.banned}' AND language = 'ko' AND digest_hour = 7 AND enabled FROM notification_channels WHERE name = 'ops'`).Scan(&ok); err != nil || !ok {
			t.Errorf("%s: the channel is not as saved (err %v)", when, err)
		}
	}

	restore(model.GlobalTuningExport{}, nil) // an older backup
	check("after an older backup")
	mustExec(t, db,
		`UPDATE global_settings SET limit_rate = 0, limit_req_enabled = false, brotli_types = '', proxy_buffering = ''`,
		`UPDATE notification_channels SET name = 'other'`,
	)
	restore(tuning, channels)
	check("after this version's backup")
	var n int
	if err := db.QueryRow(`SELECT count(*) FROM notification_channels`).Scan(&n); err != nil || n != 1 {
		t.Errorf("%d channels (err %v), want only the backup's", n, err)
	}
}
