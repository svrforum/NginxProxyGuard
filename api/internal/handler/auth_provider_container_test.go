package handler

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/labstack/echo/v4"

	"nginx-proxy-guard/internal/service"
)

type failingContainerResolver struct{ err error }

func (f failingContainerResolver) ResolveContainerIP(context.Context, string, string) (string, error) {
	return "", f.err
}

// A provider bound to a container that does not resolve (stopped, renamed,
// not on the chosen network) is a mistake in the request: 400 with the
// resolver's words, which the form shows, rather than 500 "internal error".
// The proxy host form already answered the same failure with 400.
func TestAuthProviderUnresolvableContainerIs400(t *testing.T) {
	svc := service.NewAuthProviderService(nil, nil)
	svc.SetContainerResolver(failingContainerResolver{errors.New(`container "authelia" not found or not running`)})
	h := NewAuthProviderHandler(svc)

	for _, tc := range []struct {
		name, method string
		call         func(echo.Context) error
	}{
		{"create", http.MethodPost, h.Create},
		{"update", http.MethodPut, h.Update},
	} {
		t.Run(tc.name, func(t *testing.T) {
			body := `{"name":"sso","type":"authelia","provider_url":"http://192.0.2.10:9091","container_name":"authelia","container_port":9091}`
			req := httptest.NewRequest(tc.method, "/", strings.NewReader(body))
			req.Header.Set(echo.HeaderContentType, echo.MIMEApplicationJSON)
			rec := httptest.NewRecorder()
			c := echo.New().NewContext(req, rec)
			c.SetParamNames("id")
			c.SetParamValues("00000000-0000-4000-8000-000000000001")
			if err := tc.call(c); err != nil {
				t.Fatal(err)
			}
			if rec.Code != http.StatusBadRequest {
				t.Fatalf("status %d, want 400: %s", rec.Code, rec.Body)
			}
			var out map[string]string
			if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
				t.Fatal(err)
			}
			if !strings.Contains(out["error"], `container "authelia" not found or not running`) {
				t.Errorf("message does not say what is wrong: %q", out["error"])
			}
		})
	}
}
