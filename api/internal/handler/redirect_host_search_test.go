package handler

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/labstack/echo/v4"
)

// A ?search= the database could not take answers 400 naming the parameter
// before the list is read; it never reaches SQL as a 500.
func TestListRedirectHostsRefusesAnUnusableSearch(t *testing.T) {
	h := &RedirectHostHandler{} // no repository: a refused request must not reach it
	for name, search := range map[string]string{
		"too long":      strings.Repeat("a", 256),
		"a NUL byte":    "a\x00b",
		"invalid UTF-8": "a\xffb",
	} {
		t.Run(name, func(t *testing.T) {
			rec := httptest.NewRecorder()
			req := httptest.NewRequest(http.MethodGet, "/?search="+url.QueryEscape(search), nil)
			if err := h.List(echo.New().NewContext(req, rec)); err != nil {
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
