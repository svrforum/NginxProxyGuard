package handler

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/labstack/echo/v4"
)

// A ?search= no address can contain answers 400 before the list is read, with
// a message naming the parameter; it never reaches SQL as a 500.
func TestListBannedIPsRefusesAnUnusableSearch(t *testing.T) {
	h := &SecurityHandler{} // no service: a refused request must not reach it
	for _, search := range []string{
		strings.Repeat("1", 46),
		"host.example.com",
		"192.0.2.%",
		"1' OR '1'='1",
	} {
		t.Run(search, func(t *testing.T) {
			rec := httptest.NewRecorder()
			req := httptest.NewRequest(http.MethodGet, "/?search="+url.QueryEscape(search), nil)
			if err := h.ListBannedIPs(echo.New().NewContext(req, rec)); err != nil {
				t.Fatal(err)
			}
			if rec.Code != http.StatusBadRequest {
				t.Fatalf("status %d, want 400: %s", rec.Code, rec.Body)
			}
			if !strings.Contains(rec.Body.String(), "search") {
				t.Errorf("message does not name the parameter: %s", rec.Body)
			}
		})
	}
}
