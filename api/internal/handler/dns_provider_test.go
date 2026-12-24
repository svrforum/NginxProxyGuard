package handler

import (
	"net/http"
	"testing"
	"time"

	"github.com/DATA-DOG/go-sqlmock"

	"nginx-proxy-guard/internal/database"
	"nginx-proxy-guard/internal/repository"
	"nginx-proxy-guard/internal/service"
)

// The form never gets stored credentials back, so it asks for a test of them
// by the provider's id. DuckDNS credentials are checked for their format only.
func TestDNSProviderTestOfStoredCredentials(t *testing.T) {
	const id = "00000000-0000-4000-8000-0000000000d1"
	for _, tc := range []struct {
		name, body, stored string
		status             int
	}{
		{"complete", `{"id":"` + id + `"}`, `{"token":"t0ken"}`, http.StatusOK},
		{"incomplete", `{"id":"` + id + `"}`, `{}`, http.StatusBadRequest},
		{"typed ones are tested instead", `{"id":"` + id + `","provider_type":"duckdns","credentials":{"token":""}}`, "", http.StatusBadRequest},
		{"typed, for a new provider", `{"provider_type":"duckdns","credentials":{"token":"t0ken"}}`, "", http.StatusOK},
		{"neither", `{"provider_type":"duckdns"}`, "", http.StatusBadRequest},
	} {
		t.Run(tc.name, func(t *testing.T) {
			db, mock := newMockDB(t)
			if tc.stored != "" {
				mock.ExpectQuery(`FROM dns_providers\s+WHERE id = \$1`).WithArgs(id).WillReturnRows(
					sqlmock.NewRows([]string{"id", "name", "provider_type", "credentials", "is_default", "created_at", "updated_at"}).
						AddRow(id, "home", "duckdns", []byte(tc.stored), false, time.Now(), time.Now()))
			}
			h := NewDNSProviderHandler(service.NewDNSProviderService(repository.NewDNSProviderRepository(&database.DB{DB: db})))
			if rec := callJSON(t, h.Test, http.MethodPost, tc.body); rec.Code != tc.status {
				t.Errorf("status %d, want %d; body %s", rec.Code, tc.status, rec.Body)
			}
		})
	}
}
