package handler

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/labstack/echo/v4"

	"nginx-proxy-guard/internal/database"
	"nginx-proxy-guard/internal/model"
	"nginx-proxy-guard/internal/repository"
)

// Only the newest 50 deliveries were reachable. The history now pages like
// the other lists (data, total, page, per_page, total_pages) with the usual
// ceiling, a caller sending no paging parameters still gets the newest 50
// under "data", and a malformed id or page answers 400 instead of 500.
func TestDeliveriesPage(t *testing.T) {
	db := openInitTablesDB(t, "notification_channels", "notification_state", "notification_outbox")
	const channel = "00000000-0000-4000-8000-00000000d001"
	const other = "00000000-0000-4000-8000-00000000d002"
	if _, err := db.Exec(`
		INSERT INTO notification_outbox (channel_id, event_key, payload, status)
		SELECT $1, 'cert.expiring', '{}'::jsonb, 'sent' FROM generate_series(1, 123)`, channel); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`INSERT INTO notification_outbox (channel_id, event_key, payload) VALUES ($1, 'ddns.failed', '{}'::jsonb)`, other); err != nil {
		t.Fatal(err)
	}
	h := NewNotificationHandler(repository.NewNotificationRepository(&database.DB{DB: db}), nil, nil)

	get := func(id, query string) (int, model.NotificationDeliveryList) {
		t.Helper()
		rec := httptest.NewRecorder()
		c := echo.New().NewContext(httptest.NewRequest(http.MethodGet, "/?"+query, nil), rec)
		c.SetParamNames("id")
		c.SetParamValues(id)
		if err := h.Deliveries(c); err != nil {
			t.Fatal(err)
		}
		var out model.NotificationDeliveryList
		if rec.Code == http.StatusOK {
			if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
				t.Fatal(err)
			}
		}
		return rec.Code, out
	}

	tests := []struct {
		name                        string
		query                       string
		wantRows, wantPage, wantPer int
		wantPages                   int
		firstID                     int64 // newest first: ids run 1..123
	}{
		{"no paging parameters: the newest 50, as before", "", 50, 1, 50, 3, 123},
		{"second page", "page=2", 50, 2, 50, 3, 73},
		{"last page holds the rest", "page=3", 23, 3, 50, 3, 23},
		{"past the end is empty, not an error", "page=9", 0, 9, 50, 3, 0},
		{"a smaller page", "per_page=10&page=2", 10, 2, 10, 13, 113},
		{"above the ceiling clamps to 100", "per_page=1000", 100, 1, 100, 2, 123},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			code, got := get(channel, tt.query)
			if code != http.StatusOK {
				t.Fatalf("status %d", code)
			}
			if len(got.Data) != tt.wantRows || got.Page != tt.wantPage || got.PerPage != tt.wantPer ||
				got.Total != 123 || got.TotalPages != tt.wantPages {
				t.Fatalf("rows=%d page=%d per_page=%d total=%d pages=%d", len(got.Data), got.Page, got.PerPage, got.Total, got.TotalPages)
			}
			if tt.wantRows > 0 && got.Data[0].ID != tt.firstID {
				t.Errorf("first row id %d, want %d", got.Data[0].ID, tt.firstID)
			}
			for _, d := range got.Data {
				if d.ChannelID != channel {
					t.Fatalf("a row of another channel: %s", d.ChannelID)
				}
			}
		})
	}

	for name, req := range map[string][2]string{
		"an id that is not a uuid": {"not-a-uuid", ""},
		"a page beyond any outbox": {channel, "page=9999999999"},
	} {
		t.Run(name, func(t *testing.T) {
			if code, _ := get(req[0], req[1]); code != http.StatusBadRequest {
				t.Errorf("status %d, want 400", code)
			}
		})
	}

	t.Run("without the notification tables: an empty page", func(t *testing.T) {
		if _, err := db.Exec(`DROP TABLE notification_state`); err != nil {
			t.Fatal(err)
		}
		code, got := get(channel, "")
		if code != http.StatusOK || got.Data == nil || len(got.Data) != 0 || got.Total != 0 || got.Page != 1 {
			t.Errorf("status %d, %+v", code, got)
		}
	})
}
