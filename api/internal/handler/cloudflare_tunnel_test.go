package handler

import (
	"context"
	"encoding/base64"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/DATA-DOG/go-sqlmock"

	"nginx-proxy-guard/internal/repository"
	"nginx-proxy-guard/internal/service"
)

type idleTunnelNginx struct{}

func (idleTunnelNginx) WriteCloudflaredToken(string) error            { return nil }
func (idleTunnelNginx) RemoveCloudflaredToken() error                 { return nil }
func (idleTunnelNginx) CloudflaredReady(context.Context) (int, error) { return 0, nil }
func (idleTunnelNginx) GetHTTPSPort() string                          { return "443" }
func (idleTunnelNginx) GetHTTPPort() string                           { return "80" }

// A save that NPG cannot carry out on a tunnel set up in a file is refused
// with a code, for the panel's own sentence.
func TestTunnelSaveOnALocallyManagedTunnelIsCoded(t *testing.T) {
	cf := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		fmt.Fprint(w, `{"success":true,"result":{"config_src":"local"}}`)
	}))
	defer cf.Close()
	t.Setenv("NPG_CF_API_BASE", cf.URL)
	db, mock := newMockDB(t)
	token := base64.StdEncoding.EncodeToString([]byte(
		`{"a":"0123456789abcdef0123456789abcdef","t":"11111111-2222-3333-4444-555555555555","s":"c2VjcmV0"}`))
	stored := func(catchall bool) {
		mock.ExpectQuery(`FROM cloudflare_tunnel`).WillReturnRows(sqlmock.NewRows(
			[]string{"id", "enabled", "token", "mode", "api_token", "catchall_enabled", "catchall_applied_service", "created_at", "updated_at"}).
			AddRow("1", true, token, "managed", strings.Repeat("A", 40), catchall, "", time.Now(), time.Now()))
	}
	stored(false)
	stored(false)
	mock.ExpectExec(`UPDATE cloudflare_tunnel`).WillReturnResult(sqlmock.NewResult(0, 1))
	stored(true)

	h := NewCloudflareTunnelHandler(service.NewCloudflareTunnelService(repository.NewCloudflareTunnelRepository(db), idleTunnelNginx{}), nil)
	rec := callJSON(t, h.Update, http.MethodPut, `{"catchall_enabled":true}`)
	want := `{"error":"invalid tunnel configuration: this tunnel is locally managed (config_src=local); the catch-all can only be managed on a remotely-managed tunnel","code":"locally_managed"}`
	if rec.Code != http.StatusBadRequest || strings.TrimSpace(rec.Body.String()) != want {
		t.Errorf("status %d, body %s, want %s", rec.Code, rec.Body, want)
	}
}
