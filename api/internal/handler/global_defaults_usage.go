package handler

import (
	"net/http"

	"github.com/labstack/echo/v4"
)

// GetGlobalDefaultsUsage answers how many proxy hosts each global security
// default reaches: following it, with their own settings, or turned off for
// themselves. The caption under each global default page reads it.
func (h *SecurityHandler) GetGlobalDefaultsUsage(c echo.Context) error {
	u, err := h.securityService.GlobalDefaultsUsage(c.Request().Context())
	if err != nil {
		return databaseError(c, "count global default usage", err)
	}
	return c.JSON(http.StatusOK, u)
}
