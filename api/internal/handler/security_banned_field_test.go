package handler

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/labstack/echo/v4"
)

// A refused ban names the field, so the ban form marks the address field
// instead of printing the server's English message under the form.
func TestBanIPRefusalNamesTheField(t *testing.T) {
	for body, want := range map[string]string{
		`{"ip_address":""}`:                          "ip_address",
		`{"ip_address":"300.1.1.1"}`:                 "ip_address",
		`{"ip_address":"192.0.2.0/33"}`:              "ip_address",
		`{"ip_address":"192.0.2.1","reason":"a\nb"}`: "reason",
	} {
		t.Run(body, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodPost, "/api/v1/banned-ips", strings.NewReader(body))
			req.Header.Set(echo.HeaderContentType, echo.MIMEApplicationJSON)
			rec := httptest.NewRecorder()
			h := &SecurityHandler{}
			if err := h.BanIP(echo.New().NewContext(req, rec)); err != nil {
				t.Fatal(err)
			}
			var got struct {
				Error string `json:"error"`
				Field string `json:"field"`
			}
			if rec.Code != http.StatusBadRequest || json.Unmarshal(rec.Body.Bytes(), &got) != nil || got.Field != want || got.Error == "" {
				t.Errorf("status %d body %s, want 400 with field %q", rec.Code, rec.Body, want)
			}
		})
	}
}
