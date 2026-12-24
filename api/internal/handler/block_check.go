package handler

import (
	"net/http"
	"strings"

	"github.com/labstack/echo/v4"

	authMiddleware "nginx-proxy-guard/internal/middleware"
	"nginx-proxy-guard/internal/model"
	"nginx-proxy-guard/internal/service"
)

// BlockCheckHandler answers why an address is blocked at a host.
type BlockCheckHandler struct {
	service *service.BlockCheckService
}

func NewBlockCheckHandler(svc *service.BlockCheckService) *BlockCheckHandler {
	return &BlockCheckHandler{service: svc}
}

// Get handles GET /api/v1/block-check?host=&ip=. The route asks for waf:read;
// visitors' requests and access lists need the permission of their own pages.
func (h *BlockCheckHandler) Get(c echo.Context) error {
	result, err := h.service.Check(c.Request().Context(), c.QueryParam("host"), c.QueryParam("ip"), service.BlockCheckAccess{
		Logs:        authMiddleware.HasPermissionFromContext(c, model.PermissionLogsRead),
		AccessLists: authMiddleware.HasPermissionFromContext(c, permAccessRead),
	})
	if err != nil {
		if msg := err.Error(); strings.HasPrefix(msg, "invalid ip") || strings.HasPrefix(msg, "host is required") {
			return badRequestError(c, msg)
		}
		return databaseError(c, "check why an address is blocked", err)
	}
	return c.JSON(http.StatusOK, result)
}
