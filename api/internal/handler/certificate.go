package handler

import (
	"archive/zip"
	"bytes"
	"errors"
	"fmt"
	"log"
	"net/http"
	"strings"

	"github.com/labstack/echo/v4"

	authMiddleware "nginx-proxy-guard/internal/middleware"
	"nginx-proxy-guard/internal/model"
	"nginx-proxy-guard/internal/service"
	"nginx-proxy-guard/internal/util"
	"nginx-proxy-guard/pkg/acme"
)

type CertificateHandler struct {
	service *service.CertificateService
	audit   *service.AuditService
}

func NewCertificateHandler(svc *service.CertificateService, audit *service.AuditService) *CertificateHandler {
	return &CertificateHandler{service: svc, audit: audit}
}

// List handles GET /api/v1/certificates
func (h *CertificateHandler) List(c echo.Context) error {
	page, perPage := ParsePaginationParams(c)
	search := c.QueryParam("search")
	sortBy := c.QueryParam("sort_by")
	sortOrder := c.QueryParam("sort_order")
	status := c.QueryParam("status")
	provider := c.QueryParam("provider")

	response, err := h.service.List(c.Request().Context(), page, perPage, search, sortBy, sortOrder, status, provider)
	if err != nil {
		return databaseError(c, "list certificates", err)
	}

	return c.JSON(http.StatusOK, response)
}

// BulkDeleteErrors handles DELETE /api/v1/certificates/errors
func (h *CertificateHandler) BulkDeleteErrors(c echo.Context) error {
	count, err := h.service.DeleteErrorCertificates(c.Request().Context())
	if err != nil {
		return internalError(c, "bulk delete error certificates", err)
	}

	// Audit log
	auditCtx := service.ContextWithAudit(c.Request().Context(), c)
	h.audit.LogCertificateDelete(auditCtx, []string{fmt.Sprintf("bulk_delete_errors(%d)", count)})

	return c.JSON(http.StatusOK, map[string]int64{
		"deleted": count,
	})
}

// Get handles GET /api/v1/certificates/:id
func (h *CertificateHandler) Get(c echo.Context) error {
	id := c.Param("id")

	cert, err := h.service.GetWithDetails(c.Request().Context(), id)
	if err != nil {
		return databaseError(c, "get certificate", err)
	}

	if cert == nil {
		return notFoundError(c, "Certificate")
	}

	return c.JSON(http.StatusOK, cert)
}

// Create handles POST /api/v1/certificates
func (h *CertificateHandler) Create(c echo.Context) error {
	var req model.CreateCertificateRequest
	if err := c.Bind(&req); err != nil {
		return c.JSON(http.StatusBadRequest, map[string]string{
			"error": "invalid request body",
		})
	}

	if len(req.DomainNames) == 0 {
		return c.JSON(http.StatusBadRequest, map[string]string{
			"error": "domain_names is required",
		})
	}

	cert, err := h.service.Create(c.Request().Context(), &req)
	if err != nil {
		if errors.Is(err, model.ErrInvalidInput) {
			return badRequestError(c, err.Error())
		}
		return internalError(c, "create certificate", err)
	}

	// Audit log
	auditCtx := service.ContextWithAudit(c.Request().Context(), c)
	h.audit.LogCertificateCreate(auditCtx, req.DomainNames, "letsencrypt")

	return c.JSON(http.StatusCreated, cert)
}

// Upload handles POST /api/v1/certificates/upload
func (h *CertificateHandler) Upload(c echo.Context) error {
	var req model.UploadCertificateRequest
	if err := c.Bind(&req); err != nil {
		return c.JSON(http.StatusBadRequest, map[string]string{
			"error": "invalid request body",
		})
	}

	if req.CertificatePEM == "" || req.PrivateKeyPEM == "" {
		return c.JSON(http.StatusBadRequest, map[string]string{
			"error": "certificate_pem and private_key_pem are required",
		})
	}

	cert, err := h.service.UploadCustom(c.Request().Context(), &req)
	if err != nil {
		return badRequestError(c, "Invalid certificate or key format")
	}

	// Audit log
	auditCtx := service.ContextWithAudit(c.Request().Context(), c)
	h.audit.LogCertificateCreate(auditCtx, cert.DomainNames, "custom")

	return c.JSON(http.StatusCreated, cert)
}

// UpdateUpload handles PUT /api/v1/certificates/:id/upload
func (h *CertificateHandler) UpdateUpload(c echo.Context) error {
	id := c.Param("id")

	var req model.UploadCertificateRequest
	if err := c.Bind(&req); err != nil {
		return c.JSON(http.StatusBadRequest, map[string]string{
			"error": "invalid request body",
		})
	}

	if req.CertificatePEM == "" || req.PrivateKeyPEM == "" {
		return c.JSON(http.StatusBadRequest, map[string]string{
			"error": "certificate_pem and private_key_pem are required",
		})
	}

	cert, err := h.service.UpdateCustom(c.Request().Context(), id, &req)
	if err != nil {
		if errors.Is(err, model.ErrCustomCertOnly) {
			return badRequestError(c, err.Error())
		}
		if strings.Contains(err.Error(), "invalid certificate") {
			return badRequestError(c, err.Error())
		}
		return internalError(c, "update certificate", err)
	}

	// Audit log
	auditCtx := service.ContextWithAudit(c.Request().Context(), c)
	h.audit.LogCertificateUpdate(auditCtx, cert.DomainNames, "custom")

	return c.JSON(http.StatusOK, cert)
}

// Delete handles DELETE /api/v1/certificates/:id
// ClearError handles DELETE /api/v1/certificates/:id/error
func (h *CertificateHandler) ClearError(c echo.Context) error {
	id := c.Param("id")
	if err := h.service.ClearError(c.Request().Context(), id); err != nil {
		return internalError(c, "clear certificate error", err)
	}
	return c.NoContent(http.StatusNoContent)
}

func (h *CertificateHandler) Delete(c echo.Context) error {
	id := c.Param("id")

	// Get certificate info before deletion for audit
	cert, _ := h.service.GetByID(c.Request().Context(), id)

	err := h.service.Delete(c.Request().Context(), id)
	if err != nil {
		if err == model.ErrNotFound {
			return notFoundError(c, "Certificate")
		}
		if errors.Is(err, model.ErrCertificateInUse) {
			return conflictError(c, err.Error())
		}
		return internalError(c, "delete certificate", err)
	}

	// Audit log
	if cert != nil {
		auditCtx := service.ContextWithAudit(c.Request().Context(), c)
		h.audit.LogCertificateDelete(auditCtx, cert.DomainNames)
	}

	return c.NoContent(http.StatusNoContent)
}

// Renew handles POST /api/v1/certificates/:id/renew
func (h *CertificateHandler) Renew(c echo.Context) error {
	id := c.Param("id")

	// Get certificate info for audit
	cert, _ := h.service.GetByID(c.Request().Context(), id)

	err := h.service.Renew(c.Request().Context(), id)
	if err != nil {
		if err == model.ErrNotFound {
			return notFoundError(c, "Certificate")
		}
		if errors.Is(err, model.ErrInvalidInput) {
			return badRequestError(c, err.Error())
		}
		return internalError(c, "renew certificate", err)
	}

	// Audit log
	if cert != nil {
		auditCtx := service.ContextWithAudit(c.Request().Context(), c)
		h.audit.LogCertificateRenewed(auditCtx, cert.DomainNames)
	}

	return c.JSON(http.StatusOK, map[string]string{
		"message": "certificate renewal initiated",
	})
}

// GetExpiring handles GET /api/v1/certificates/expiring
func (h *CertificateHandler) GetExpiring(c echo.Context) error {
	days := util.ParseIntParam(c, "days", 30, 1, 365)

	certs, err := h.service.GetExpiringSoon(c.Request().Context(), days)
	if err != nil {
		return databaseError(c, "get expiring certificates", err)
	}

	// Convert to details
	result := make([]model.CertificateWithDetails, len(certs))
	for i, cert := range certs {
		result[i] = cert.ToWithDetails()
	}

	return c.JSON(http.StatusOK, map[string]interface{}{
		"data":  result,
		"total": len(result),
	})
}

// GetLogs handles GET /api/v1/certificates/:id/logs
// Returns the real-time logs for a certificate issuance process
func (h *CertificateHandler) GetLogs(c echo.Context) error {
	id := c.Param("id")

	logs, err := h.service.GetCertLogs(c.Request().Context(), id)
	if err != nil {
		if err == model.ErrNotFound {
			return notFoundError(c, "Certificate")
		}
		return internalError(c, "get certificate logs", err)
	}

	return c.JSON(http.StatusOK, logs)
}

// ListHistory handles GET /api/v1/certificates/history
// Returns paginated certificate history (issuance, renewal, errors)
func (h *CertificateHandler) ListHistory(c echo.Context) error {
	page, perPage := ParsePaginationParams(c)
	certificateID := c.QueryParam("certificate_id")

	response, err := h.service.ListHistory(c.Request().Context(), page, perPage, certificateID)
	if err != nil {
		return databaseError(c, "list certificate history", err)
	}

	return c.JSON(http.StatusOK, response)
}

// Download handles GET /api/v1/certificates/:id/download
// Query params:
//   - type: cert, key, chain, fullchain, all (default: all)
func (h *CertificateHandler) Download(c echo.Context) error {
	id := c.Param("id")
	downloadType := c.QueryParam("type")
	if downloadType == "" {
		downloadType = "all"
	}

	// Whoever has the private key can pose as the site, so it takes more than the
	// right to look at certificates.
	if (downloadType == "key" || downloadType == "all") && !authMiddleware.HasPermissionFromContext(c, model.PermissionCertWrite) {
		return c.JSON(http.StatusForbidden, map[string]string{
			"error": "Downloading the private key needs the certificate:write permission. Without it, use type=fullchain, cert or chain.",
		})
	}

	cert, err := h.service.GetByID(c.Request().Context(), id)
	if err != nil {
		return databaseError(c, "get certificate", err)
	}

	if cert == nil {
		return notFoundError(c, "Certificate")
	}

	// Check if certificate is issued
	if cert.Status != model.CertStatusIssued {
		return c.JSON(http.StatusBadRequest, map[string]string{
			"error": fmt.Sprintf("This certificate is %s, not issued — wait for issuance to finish, or check its log for the failure.", cert.Status),
		})
	}

	// Rows damaged by the pre-v2.45.0 write path are marked issued but have no
	// key material in the database. nginx is still serving them from disk, so
	// read the files back and repair the row before giving up. (#253)
	if cert.CertificatePEM == "" || cert.PrivateKeyPEM == "" {
		if _, err := h.service.RecoverMaterialFromDisk(c.Request().Context(), cert); err != nil {
			// A row we cannot repair is not a server fault: fall through to the
			// message that tells the operator what to do. Only a genuine failure
			// (e.g. the repair write itself) is a 500.
			if !errors.Is(err, service.ErrCertMaterialUnrecoverable) {
				return internalError(c, "recover certificate material", err)
			}
			log.Printf("[Certificate] self-heal skipped for %s: %v", cert.ID, err)
		}
	}

	// Still empty: the files are gone too, so nothing on this server can
	// reconstruct the key. Name what is missing and the action that actually
	// works — the previous wording sent Let's Encrypt users to Renew (the very
	// action that was destroying the row) and custom-certificate users to the
	// New Certificate form, which creates a separate entry instead of fixing
	// this one. (#253)
	if cert.CertificatePEM == "" || cert.PrivateKeyPEM == "" {
		missing := "the certificate and its private key are"
		switch {
		case cert.CertificatePEM == "" && cert.PrivateKeyPEM == "":
			// both are gone: keep the default wording
		case cert.CertificatePEM == "":
			missing = "the certificate is"
		default:
			missing = "the private key is"
		}
		action := "Renew it to issue a fresh certificate."
		if cert.Provider == model.CertProviderCustom {
			action = "Open this certificate and use Update to upload the certificate and key again — adding a new certificate would create a separate entry instead of restoring this one."
		}
		return c.JSON(http.StatusBadRequest, map[string]string{
			"error": fmt.Sprintf("This certificate is marked issued but %s not stored, and the files on disk could not restore it, so there is nothing to download. %s", missing, action),
		})
	}

	// Generate filename base from first domain
	filenameBase := "certificate"
	if len(cert.DomainNames) > 0 {
		// Replace dots and wildcards for safe filename
		filenameBase = strings.ReplaceAll(cert.DomainNames[0], ".", "_")
		filenameBase = strings.ReplaceAll(filenameBase, "*", "wildcard")
	}

	// Audit log
	auditCtx := service.ContextWithAudit(c.Request().Context(), c)
	h.audit.LogCertificateDownload(auditCtx, cert.DomainNames, downloadType)

	switch downloadType {
	case "cert":
		c.Response().Header().Set("Content-Disposition", fmt.Sprintf("attachment; filename=\"%s.crt\"", filenameBase))
		return c.Blob(http.StatusOK, "application/x-pem-file", []byte(cert.CertificatePEM))

	case "key":
		c.Response().Header().Set("Content-Disposition", fmt.Sprintf("attachment; filename=\"%s.key\"", filenameBase))
		return c.Blob(http.StatusOK, "application/x-pem-file", []byte(cert.PrivateKeyPEM))

	case "chain":
		if cert.IssuerCertificatePEM == "" {
			return c.JSON(http.StatusBadRequest, map[string]string{
				"error": "Chain certificate not available",
			})
		}
		c.Response().Header().Set("Content-Disposition", fmt.Sprintf("attachment; filename=\"%s_chain.crt\"", filenameBase))
		return c.Blob(http.StatusOK, "application/x-pem-file", []byte(cert.IssuerCertificatePEM))

	case "fullchain":
		fullchain := acme.BuildFullchain(cert.CertificatePEM, cert.IssuerCertificatePEM)
		c.Response().Header().Set("Content-Disposition", fmt.Sprintf("attachment; filename=\"%s_fullchain.crt\"", filenameBase))
		return c.Blob(http.StatusOK, "application/x-pem-file", []byte(fullchain))

	case "all":
		// Create ZIP archive
		buf := new(bytes.Buffer)
		zipWriter := zip.NewWriter(buf)

		// Add certificate
		certFile, err := zipWriter.Create(filenameBase + ".crt")
		if err != nil {
			return internalError(c, "create zip", err)
		}
		certFile.Write([]byte(cert.CertificatePEM))

		// Add private key
		keyFile, err := zipWriter.Create(filenameBase + ".key")
		if err != nil {
			return internalError(c, "create zip", err)
		}
		keyFile.Write([]byte(cert.PrivateKeyPEM))

		// Add chain if available
		if cert.IssuerCertificatePEM != "" {
			chainFile, err := zipWriter.Create(filenameBase + "_chain.crt")
			if err != nil {
				return internalError(c, "create zip", err)
			}
			chainFile.Write([]byte(cert.IssuerCertificatePEM))

			// Add fullchain
			fullchainFile, err := zipWriter.Create(filenameBase + "_fullchain.crt")
			if err != nil {
				return internalError(c, "create zip", err)
			}
			fullchainFile.Write([]byte(acme.BuildFullchain(cert.CertificatePEM, cert.IssuerCertificatePEM)))
		}

		zipWriter.Close()

		c.Response().Header().Set("Content-Disposition", fmt.Sprintf("attachment; filename=\"%s.zip\"", filenameBase))
		return c.Blob(http.StatusOK, "application/zip", buf.Bytes())

	default:
		return c.JSON(http.StatusBadRequest, map[string]string{
			"error": "Invalid download type. Use: cert, key, chain, fullchain, or all",
		})
	}
}
