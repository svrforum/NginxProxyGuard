package middleware

import (
	"context"
	"net/http"
	"time"

	"github.com/labstack/echo/v4"
)

// keepWritesFor bounds a write whose client has gone.
const keepWritesFor = 30 * time.Minute

// KeepWrites lets a request that changes something finish when its client goes
// away: a phone that loses its connection or a tab that is closed in the middle
// of a save. The request context ended with the connection, which stopped
// nginx -t and the rollback after it, and left a host saved but not applied.
func KeepWrites(next echo.HandlerFunc) echo.HandlerFunc {
	return func(c echo.Context) error {
		r := c.Request()
		switch r.Method {
		case http.MethodGet, http.MethodHead, http.MethodOptions:
			return next(c)
		}
		ctx, cancel := context.WithTimeout(context.WithoutCancel(r.Context()), keepWritesFor)
		defer cancel()
		c.SetRequest(r.WithContext(ctx))
		return next(c)
	}
}
