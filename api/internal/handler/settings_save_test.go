package handler

import (
	"bytes"
	"context"
	"database/sql/driver"
	"encoding/json"
	"errors"
	"fmt"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/DATA-DOG/go-sqlmock"
	"github.com/labstack/echo/v4"
	"github.com/lib/pq"

	"nginx-proxy-guard/internal/repository"
	"nginx-proxy-guard/internal/service"
)

// A save of the nginx settings that is stored but did not reach nginx says so
// with a code, next to the sentence API clients know.
func TestGlobalSettingsSaveNamesWhyNginxKeepsItsOldConfig(t *testing.T) {
	h, mock := newGlobalSettingsHandler(t, acceptingNginx{}, "invalid")
	mock.ExpectExec(`INSERT INTO global_settings`).WillReturnResult(sqlmock.NewResult(0, 1))
	mock.ExpectExec(`UPDATE global_settings SET`).WillReturnResult(sqlmock.NewResult(0, 1))
	mock.ExpectQuery(`FROM global_settings`).WillReturnRows(sqlmock.NewRows([]string{"id"}))

	rec := callJSON(t, h.UpdateGlobalSettings, http.MethodPut, `{"custom_http_config":"bogus on;"}`)
	var body ErrorResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatalf("body %q: %v", rec.Body, err)
	}
	if rec.Code != http.StatusInternalServerError || body.Code != "nginx_config_rejected" ||
		!strings.HasPrefix(body.Error, "settings saved but nginx rejected the new config: ") ||
		!strings.Contains(body.Details, `unknown directive "bogus"`) {
		t.Errorf("status %d, body %+v", rec.Code, body)
	}
}

func TestSettingsSaveErrorBodies(t *testing.T) {
	busy := fmt.Errorf("nginx operation cancelled while waiting for lock: %w", context.DeadlineExceeded)
	for name, tc := range map[string]struct {
		err  error
		want ErrorResponse
	}{
		"nginx was busy": {
			&service.SettingsNotAppliedError{Code: service.SettingsNginxBusy, Cause: busy},
			ErrorResponse{
				Error:   "settings saved but not applied yet — nginx was busy; they take effect on the next reload: " + busy.Error(),
				Details: busy.Error(),
				Code:    "nginx_busy",
			},
		},
		"the database failed on the way": {
			&service.SettingsNotAppliedError{Code: service.SettingsNginxRejected, Cause: &pq.Error{Message: "relation is gone"}},
			ErrorResponse{Error: ErrMsgDatabaseError, Code: "nginx_config_rejected"},
		},
		"nothing was stored": {
			errors.New("failed to update global settings: disk full"),
			ErrorResponse{Error: "failed to update global settings: disk full"},
		},
	} {
		rec := httptest.NewRecorder()
		if err := settingsSaveError(echo.New().NewContext(httptest.NewRequest(http.MethodPut, "/", nil), rec), tc.err); err != nil {
			t.Fatal(err)
		}
		want, _ := json.Marshal(tc.want)
		if rec.Code != http.StatusInternalServerError || strings.TrimSpace(rec.Body.String()) != string(want) {
			t.Errorf("%s: status %d, body %s, want %s", name, rec.Code, rec.Body, want)
		}
	}
}

// The defaults cover direct IP access and IPv6: a reset writes the default
// server again, and the hosts it renders listen on IPv6 again.
func TestGlobalSettingsResetRebuildsTheDefaultServer(t *testing.T) {
	h, mock := newGlobalSettingsHandler(t, acceptingNginx{}, "accept")
	mock.ExpectExec(`DELETE FROM global_settings`).WillReturnResult(sqlmock.NewResult(0, 1))
	mock.ExpectExec(`INSERT INTO global_settings`).WillReturnResult(sqlmock.NewResult(0, 1))
	mock.ExpectQuery(`FROM global_settings`).WillReturnRows(sqlmock.NewRows([]string{"id"})) // no row: the defaults
	mock.ExpectQuery(`FROM proxy_hosts\s+WHERE enabled = true`).WillReturnRows(sqlmock.NewRows([]string{"id"}))
	expectAudit(mock, "settings_updated")

	file := filepath.Join(os.Getenv("NPG_FAKE_NGINX_STATE"), "nginx", "conf.d", "zzz_default.conf")
	defaultServer := func(action string) string {
		t.Helper()
		if err := h.nginxManager.GenerateDefaultServerConfig(context.Background(), action); err != nil {
			t.Fatal(err)
		}
		out, err := os.ReadFile(file)
		if err != nil {
			t.Fatal(err)
		}
		return string(out)
	}
	h.nginxManager.SetEnableIPv6(false)
	before := defaultServer("block_444")

	if rec := callJSON(t, h.ResetGlobalSettings, http.MethodPost, ``); rec.Code != http.StatusOK {
		t.Fatalf("status %d, want 200; body %s", rec.Code, rec.Body)
	}
	got, err := os.ReadFile(file)
	if err != nil {
		t.Fatal(err)
	}
	if !h.nginxManager.GetEnableIPv6() {
		t.Error("the hosts are still rendered without IPv6 after a reset")
	}
	if want := defaultServer("allow"); string(got) != want || string(got) == before {
		t.Errorf("default server after a reset:\n%s\nwant:\n%s", got, want)
	}
}

// Whether the server chooses the cipher is no part of a preset that does not
// name it: "false" there is the zero value, and applying it switched the
// setting off.
func TestSettingsPresetKeepsTheCipherOrder(t *testing.T) {
	const updateColumns, workerConnections, gzipEnabled, preferServerCiphers = 77, 2, 23, 37
	for preset, want := range map[string]driver.Value{"performance": nil, "balanced": nil, "security": true} {
		h, mock := newGlobalSettingsHandler(t, acceptingNginx{}, "accept")
		args := make([]driver.Value, updateColumns)
		for i := range args {
			args[i] = sqlmock.AnyArg()
		}
		args[preferServerCiphers-1] = want
		if preset == "security" { // nor does it say anything about performance
			args[workerConnections-1], args[gzipEnabled-1] = nil, nil
		}
		mock.ExpectExec(`INSERT INTO global_settings`).WillReturnResult(sqlmock.NewResult(0, 1))
		mock.ExpectExec(`UPDATE global_settings SET.*ssl_prefer_server_ciphers = CASE WHEN \$37::BOOLEAN`).WithArgs(args...).
			WillReturnResult(sqlmock.NewResult(0, 1))
		mock.ExpectQuery(`FROM global_settings`).WillReturnRows(sqlmock.NewRows([]string{"id"}))
		mock.ExpectQuery(`FROM proxy_hosts\s+WHERE enabled = true`).WillReturnRows(sqlmock.NewRows([]string{"id"}))
		expectAudit(mock, "settings_updated")

		if rec := callJSON(t, h.ApplySettingsPreset, http.MethodPost, ``, "preset", preset); rec.Code != http.StatusOK {
			t.Errorf("%s: status %d, want 200; body %s", preset, rec.Code, rec.Body)
		}
	}
}

// A refused list of proxies in front of NPG names the entry on its own, for
// the panel's own sentence.
func TestTrustedProxyRefusalCarriesItsCode(t *testing.T) {
	rec := callJSON(t, (&SystemSettingsHandler{}).UpdateSystemSettings, http.MethodPut, `{"trusted_proxy_cidrs":"192.0.2.300"}`)
	want := `{"error":"invalid trusted proxy entry \"192.0.2.300\": expected an IP address or CIDR range","code":"proxy_entry_invalid","params":{"entry":"192.0.2.300"}}`
	if rec.Code != http.StatusBadRequest || strings.TrimSpace(rec.Body.String()) != want {
		t.Errorf("status %d, body %s, want %s", rec.Code, rec.Body, want)
	}
}

// "Update now" on the GeoIP page without usable MaxMind credentials says which
// one is missing, for the panel's own sentence.
func TestGeoIPUpdateNamesTheMissingCredential(t *testing.T) {
	for _, tc := range []struct{ key, account, code, sentence string }{
		{"", "", "license_key_missing", "MaxMind license key not configured."},
		{"key", "me@example.com", "account_id_invalid", "MaxMind Account ID is missing or invalid."},
	} {
		db, mock := newMockDB(t)
		row := settingsValues("")
		row[2], row[3] = tc.key, tc.account
		mock.ExpectQuery(`FROM system_settings`).WillReturnRows(rowOf(row...))

		rec := callJSON(t, (&SystemSettingsHandler{repo: repository.NewSystemSettingsRepository(db)}).UpdateGeoIPDatabases, http.MethodPost, `{}`)
		var body ErrorResponse
		if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
			t.Fatalf("body %q: %v", rec.Body, err)
		}
		if rec.Code != http.StatusBadRequest || body.Code != tc.code || !strings.HasPrefix(body.Error, tc.sentence) {
			t.Errorf("status %d, body %+v, want code %s", rec.Code, body, tc.code)
		}
	}
}

// The row of an uploaded backup names its type; it needs no description on top.
func TestUploadedBackupIsStoredWithoutADescription(t *testing.T) {
	db, mock := newMockDB(t)
	dir := t.TempDir()
	mock.ExpectQuery(`INSERT INTO backups`).
		WithArgs("site.tar.gz", int64(3), filepath.Join(dir, "site.tar.gz"), true, true, true, "uploaded", "", "completed").
		WillReturnRows(sqlmock.NewRows([]string{"id", "created_at"}).AddRow("1", exTime))

	var form bytes.Buffer
	w := multipart.NewWriter(&form)
	part, err := w.CreateFormFile("backup", "site.tar.gz")
	if err != nil {
		t.Fatal(err)
	}
	fmt.Fprint(part, "tar")
	w.Close()
	req := httptest.NewRequest(http.MethodPost, "/", &form)
	req.Header.Set(echo.HeaderContentType, w.FormDataContentType())
	rec := httptest.NewRecorder()
	h := &SettingsHandler{backupRepo: repository.NewBackupRepository(db), backupPath: dir}
	if err := h.UploadAndRestoreBackup(echo.New().NewContext(req, rec)); err != nil {
		t.Fatal(err)
	}
	// Three bytes are no archive, so the restore itself fails.
	if rec.Code != http.StatusInternalServerError || !strings.Contains(rec.Body.String(), "restore failed") {
		t.Errorf("status %d, body %s", rec.Code, rec.Body)
	}
}
