package privacy

import (
	"errors"
	"log/slog"
	"net/http"
	"net/netip"
	"time"

	"github.com/Yhanko/vigia/internal/api"
	"github.com/Yhanko/vigia/internal/modules/organizations"
	"github.com/Yhanko/vigia/internal/platform/database"
	"github.com/Yhanko/vigia/internal/platform/httpserver"
)

// downloadTimeout replaces the server's 15 s write timeout for this one route.
const downloadTimeout = 15 * time.Minute

// Handler serves the data export and erasure endpoints.
type Handler struct {
	svc            *Service
	trustedProxies []netip.Prefix
	logger         *slog.Logger
}

// NewHandler builds a Handler.
func NewHandler(svc *Service, trustedProxies []netip.Prefix, logger *slog.Logger) (*Handler, error) {
	if svc == nil {
		return nil, errors.New("privacy: service is required")
	}
	if logger == nil {
		logger = slog.Default()
	}
	return &Handler{svc: svc, trustedProxies: trustedProxies, logger: logger}, nil
}

// CreateDataExport implements POST /organizations/{orgId}/data-exports.
func (h *Handler) CreateDataExport(w http.ResponseWriter, r *http.Request, orgId api.OrgIDPath, _ api.CreateDataExportParams) {
	actor, tenant, ok := h.identify(w, r, orgId)
	if !ok {
		return
	}
	req, err := h.svc.RequestExport(r.Context(), tenant, actor)
	if err != nil {
		h.writeError(w, r, err)
		return
	}
	httpserver.WriteJSON(w, http.StatusAccepted, toResponse(req))
}

// CreateDataErasure implements POST /organizations/{orgId}/projects/{projectId}/data-erasures.
func (h *Handler) CreateDataErasure(w http.ResponseWriter, r *http.Request, orgId api.OrgIDPath, projectId api.ProjectIDPath, _ api.CreateDataErasureParams) {
	actor, tenant, ok := h.identify(w, r, orgId)
	if !ok {
		return
	}
	var body api.CreateDataErasureRequest
	if !httpserver.DecodeJSON(w, r, &body) {
		return
	}
	req, err := h.svc.RequestErasure(r.Context(), tenant, actor, projectId, SubjectField(body.Field), body.Value)
	if err != nil {
		h.writeError(w, r, err)
		return
	}
	httpserver.WriteJSON(w, http.StatusAccepted, toResponse(req))
}

// ListDataRequests implements GET /organizations/{orgId}/data-requests.
func (h *Handler) ListDataRequests(w http.ResponseWriter, r *http.Request, orgId api.OrgIDPath) {
	actor, tenant, ok := h.identify(w, r, orgId)
	if !ok {
		return
	}
	reqs, err := h.svc.List(r.Context(), tenant, actor)
	if err != nil {
		h.writeError(w, r, err)
		return
	}
	items := make([]api.DataRequestResponse, 0, len(reqs))
	for _, req := range reqs {
		items = append(items, toResponse(req))
	}
	httpserver.WriteJSON(w, http.StatusOK, api.DataRequestListResponse{Items: items})
}

// DownloadDataExport implements GET /organizations/{orgId}/data-exports/{requestId}/download.
func (h *Handler) DownloadDataExport(w http.ResponseWriter, r *http.Request, orgId api.OrgIDPath, requestId api.DataRequestIDPath) {
	actor, tenant, ok := h.identify(w, r, orgId)
	if !ok {
		return
	}
	dl, err := h.svc.OpenExport(r.Context(), tenant, actor, requestId)
	if err != nil {
		h.writeError(w, r, err)
		return
	}
	if err := http.NewResponseController(w).SetWriteDeadline(time.Now().Add(downloadTimeout)); err != nil {
		h.logger.WarnContext(r.Context(), "export download keeps the default write timeout", "error", err)
	}
	w.Header().Set("Content-Type", "application/gzip")
	w.Header().Set("Content-Disposition", `attachment; filename="vigia-export-`+dl.id.String()+`.ndjson.gz"`)
	w.Header().Set("Cache-Control", "no-store")
	if err := dl.WriteTo(r.Context(), w); err != nil {
		// The status is already sent: abort so the client sees a broken
		// transfer instead of a truncated file that looks complete.
		h.logger.ErrorContext(r.Context(), "export download interrupted", "request_id", requestId, "error", err)
		panic(http.ErrAbortHandler)
	}
}

func (h *Handler) identify(w http.ResponseWriter, r *http.Request, orgID string) (organizations.Actor, database.TenantID, bool) {
	actor, ok := organizations.ActorFromRequest(r, h.trustedProxies)
	if !ok {
		httpserver.WriteError(w, r, http.StatusUnauthorized, "UNAUTHENTICATED", "Authentication is required.")
		return organizations.Actor{}, database.TenantID{}, false
	}
	tenant, err := database.ParseTenantID(orgID)
	if err != nil {
		httpserver.WriteError(w, r, http.StatusBadRequest, "VALIDATION_FAILED", "Invalid organization ID.")
		return organizations.Actor{}, database.TenantID{}, false
	}
	return actor, tenant, true
}

func (h *Handler) writeError(w http.ResponseWriter, r *http.Request, err error) {
	switch {
	case errors.Is(err, ErrNotFound), errors.Is(err, organizations.ErrNotFound):
		httpserver.WriteError(w, r, http.StatusNotFound, "RESOURCE_NOT_FOUND", "The requested resource was not found.")
	case errors.Is(err, organizations.ErrMFASetupRequired):
		httpserver.WriteError(w, r, http.StatusForbidden, "MFA_SETUP_REQUIRED", "Multi-factor authentication setup is required for privileged roles.")
	case errors.Is(err, organizations.ErrForbidden):
		httpserver.WriteError(w, r, http.StatusForbidden, "FORBIDDEN", "You do not have permission to manage this organization's data.")
	case errors.Is(err, ErrReauthRequired):
		httpserver.WriteError(w, r, http.StatusUnauthorized, "REAUTH_REQUIRED", "Recent authentication is required for this operation.")
	case errors.Is(err, ErrExportActive):
		httpserver.WriteError(w, r, http.StatusConflict, "CONFLICT", "An export is already being prepared.")
	case errors.Is(err, ErrInvalidInput):
		httpserver.WriteError(w, r, http.StatusBadRequest, "VALIDATION_FAILED", "Invalid data request.")
	default:
		h.logger.ErrorContext(r.Context(), "privacy request failed", "error", err)
		httpserver.WriteError(w, r, http.StatusInternalServerError, "INTERNAL_ERROR", "An internal error occurred.")
	}
}

func toResponse(r Request) api.DataRequestResponse {
	out := api.DataRequestResponse{
		Id: r.ID, Kind: api.DataRequestResponseKind(r.Kind), Status: api.DataRequestResponseStatus(r.Status),
		AffectedEvents: r.AffectedEvents, SizeBytes: r.SizeBytes, CreatedAt: r.CreatedAt,
		CompletedAt: r.CompletedAt, ExpiresAt: r.ExpiresAt,
	}
	if r.ProjectID != "" {
		out.ProjectId = &r.ProjectID
	}
	if r.SubjectField != "" {
		out.SubjectField = &r.SubjectField
	}
	return out
}
