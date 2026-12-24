package middleware

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/labstack/echo/v4"
)

func TestKeepWrites(t *testing.T) {
	for method, ends := range map[string]bool{http.MethodGet: true, http.MethodPost: false, http.MethodPut: false, http.MethodDelete: false} {
		t.Run(method, func(t *testing.T) {
			started, ended := make(chan struct{}), make(chan bool, 1)
			e := echo.New()
			e.Use(KeepWrites)
			e.Any("/", func(c echo.Context) error {
				close(started)
				select {
				case <-c.Request().Context().Done():
					ended <- true
				case <-time.After(300 * time.Millisecond):
					ended <- false
				}
				return nil
			})
			server := httptest.NewServer(e)
			defer server.Close()
			ctx, leave := context.WithCancel(context.Background())
			req, _ := http.NewRequestWithContext(ctx, method, server.URL, nil)
			go func() { <-started; leave() }()
			if resp, err := http.DefaultClient.Do(req); err == nil {
				resp.Body.Close()
			}
			if got := <-ended; got != ends {
				t.Errorf("the client left: the request ended %v, want %v", got, ends)
			}
		})
	}
}
