package issues

import (
	"encoding/base64"
	"encoding/json"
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

// Handler implements /api/v1/organizations/{orgId}/projects/{projectId}/issues
// and /api/v1/organizations/{orgId}/issues/{issueId}/* HTTP endpoints.
type Handler struct {
	svc            *Service
	trustedProxies []netip.Prefix
	logger         *slog.Logger
}

// NewHandler constructs an issues HTTP Handler.
func NewHandler(svc *Service, trustedProxies []netip.Prefix, logger *slog.Logger) (*Handler, error) {
	if svc == nil {
		return nil, errors.New("issues: service is required")
	}
	return &Handler{svc: svc, trustedProxies: trustedProxies, logger: logger}, nil
}

func (h *Handler) ListProjectIssues(w http.ResponseWriter, r *http.Request, orgId api.OrgIDPath, projectId api.ProjectIDPath, params api.ListProjectIssuesParams) {
	actor, tid, ok := h.actorAndTenant(w, r, orgId)
	if !ok {
		return
	}
	f := ListIssuesFilter{ProjectID: projectId, Limit: defaultPageLimit}
	if params.Status != nil {
		f.Status = string(*params.Status)
	}
	if params.Environment != nil {
		f.Environment = *params.Environment
	}
	if params.Release != nil {
		f.Release = *params.Release
	}
	if params.Level != nil {
		f.Level = string(*params.Level)
	}
	if params.Search != nil {
		f.Search = *params.Search
	}
	if params.Limit != nil {
		f.Limit = *params.Limit
	}
	if params.Cursor != nil && *params.Cursor != "" {
		cur, err := httpserver.DecodeCursor(*params.Cursor)
		if err != nil {
			httpserver.WriteError(w, r, http.StatusBadRequest, "INVALID_CURSOR", "Invalid pagination cursor.")
			return
		}
		ts := cur.CreatedAt.UTC()
		f.CursorLastSeen = &ts
		f.CursorID = cur.ID
	}

	list, err := h.svc.ListIssues(r.Context(), tid, actor, f)
	if err != nil {
		h.writeError(w, r, err)
		return
	}
	items := make([]api.IssueResponse, 0, len(list))
	for _, iss := range list {
		items = append(items, toIssueResponse(iss))
	}
	var nextCursor *string
	if len(list) == f.Limit && len(list) > 0 {
		last := list[len(list)-1]
		c := httpserver.EncodeCursor(httpserver.Cursor{CreatedAt: last.LastSeen, ID: last.ID})
		nextCursor = &c
	}
	httpserver.WriteJSON(w, http.StatusOK, api.IssueListResponse{Items: items, NextCursor: nextCursor})
}

func (h *Handler) GetOrganizationIssue(w http.ResponseWriter, r *http.Request, orgId api.OrgIDPath, issueId api.IssueIDPath) {
	actor, tid, ok := h.actorAndTenant(w, r, orgId)
	if !ok {
		return
	}
	iss, err := h.svc.GetIssue(r.Context(), tid, actor, issueId)
	if err != nil {
		h.writeError(w, r, err)
		return
	}
	httpserver.WriteJSON(w, http.StatusOK, toIssueResponse(iss))
}

func (h *Handler) DeleteOrganizationIssue(w http.ResponseWriter, r *http.Request, orgId api.OrgIDPath, issueId api.IssueIDPath, _ api.DeleteOrganizationIssueParams) {
	actor, tid, ok := h.actorAndTenant(w, r, orgId)
	if !ok {
		return
	}
	if err := h.svc.DeleteIssue(r.Context(), tid, actor, issueId); err != nil {
		h.writeError(w, r, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (h *Handler) ListIssueEvents(w http.ResponseWriter, r *http.Request, orgId api.OrgIDPath, issueId api.IssueIDPath, params api.ListIssueEventsParams) {
	actor, tid, ok := h.actorAndTenant(w, r, orgId)
	if !ok {
		return
	}
	limit := defaultPageLimit
	if params.Limit != nil {
		limit = *params.Limit
	}
	var cursorTime *time.Time
	var cursorID string
	if params.Cursor != nil && *params.Cursor != "" {
		cur, err := httpserver.DecodeCursor(*params.Cursor)
		if err != nil {
			httpserver.WriteError(w, r, http.StatusBadRequest, "INVALID_CURSOR", "Invalid pagination cursor.")
			return
		}
		ts := cur.CreatedAt.UTC()
		cursorTime = &ts
		cursorID = cur.ID
	}

	events, err := h.svc.ListIssueEvents(r.Context(), tid, actor, issueId, cursorTime, cursorID, limit)
	if err != nil {
		h.writeError(w, r, err)
		return
	}
	items := make([]api.IssueEventResponse, 0, len(events))
	for _, ev := range events {
		var payloadMap map[string]any
		_ = json.Unmarshal(ev.Payload, &payloadMap)
		if payloadMap == nil {
			payloadMap = map[string]any{}
		}
		tags := ev.Tags
		if tags == nil {
			tags = map[string]string{}
		}
		items = append(items, api.IssueEventResponse{
			Id:             ev.ID,
			OrganizationId: ev.OrganizationID,
			ProjectId:      ev.ProjectID,
			IssueId:        ev.IssueID,
			EventId:        ev.EventID,
			Environment:    ev.Environment,
			Release:        ev.Release,
			Level:          ev.Level,
			Platform:       ev.Platform,
			PayloadSize:    int(ev.PayloadSize),
			ReceivedAt:     ev.ReceivedAt,
			OccurredAt:     ev.OccurredAt,
			Tags:           tags,
			Payload:        payloadMap,
			TraceId:        optionalString(ev.TraceID),
		})
	}
	var nextCursor *string
	if len(events) == limit && len(events) > 0 {
		last := events[len(events)-1]
		c := httpserver.EncodeCursor(httpserver.Cursor{CreatedAt: last.ReceivedAt, ID: last.ID})
		nextCursor = &c
	}
	httpserver.WriteJSON(w, http.StatusOK, api.IssueEventListResponse{Items: items, NextCursor: nextCursor})
}

func (h *Handler) ResolveOrganizationIssue(w http.ResponseWriter, r *http.Request, orgId api.OrgIDPath, issueId api.IssueIDPath, _ api.ResolveOrganizationIssueParams) {
	// The body is optional: without one this is a plain resolve.
	if r.ContentLength == 0 {
		h.handleStatusChange(w, r, orgId, issueId, "resolved")
		return
	}
	var req api.ResolveIssueRequest
	if !httpserver.DecodeJSON(w, r, &req) {
		return
	}
	if req.InRelease == nil {
		h.handleStatusChange(w, r, orgId, issueId, "resolved")
		return
	}
	actor, tid, ok := h.actorAndTenant(w, r, orgId)
	if !ok {
		return
	}
	iss, err := h.svc.ResolveInRelease(r.Context(), tid, actor, issueId, *req.InRelease)
	if err != nil {
		h.writeError(w, r, err)
		return
	}
	httpserver.WriteJSON(w, http.StatusOK, toIssueResponse(iss))
}

// GetIssueOccurrences returns the issue's events per bucket for the chart (CTO #74).
func (h *Handler) GetIssueOccurrences(w http.ResponseWriter, r *http.Request, orgId api.OrgIDPath, issueId api.IssueIDPath, params api.GetIssueOccurrencesParams) {
	actor, tid, ok := h.actorAndTenant(w, r, orgId)
	if !ok {
		return
	}
	rng := "24h"
	if params.Range != nil {
		rng = string(*params.Range)
	}
	list, err := h.svc.GetOccurrences(r.Context(), tid, actor, issueId, rng)
	if err != nil {
		h.writeError(w, r, err)
		return
	}
	buckets := make([]api.IssueOccurrenceBucket, 0, len(list))
	for _, b := range list {
		buckets = append(buckets, api.IssueOccurrenceBucket{Start: b.Start, Count: b.Count})
	}
	httpserver.WriteJSON(w, http.StatusOK, api.IssueOccurrencesResponse{
		Range:   api.IssueOccurrencesResponseRange(rng),
		Buckets: buckets,
	})
}

// releaseCursor is the opaque keyset cursor of the releases list: release
// versions are free text, so the platform's UUID cursor does not fit.
type releaseCursor struct {
	LastSeen time.Time `json:"t"`
	Version  string    `json:"v"`
}

// ListProjectReleases lists the releases seen in a project (CTO #73).
func (h *Handler) ListProjectReleases(w http.ResponseWriter, r *http.Request, orgId api.OrgIDPath, projectId api.ProjectIDPath, params api.ListProjectReleasesParams) {
	actor, tid, ok := h.actorAndTenant(w, r, orgId)
	if !ok {
		return
	}
	limit := defaultPageLimit
	if params.Limit != nil {
		limit = *params.Limit
	}
	var (
		curSeen    *time.Time
		curVersion string
	)
	if params.Cursor != nil && *params.Cursor != "" {
		raw, err := base64.RawURLEncoding.DecodeString(*params.Cursor)
		var c releaseCursor
		if err != nil || len(raw) > 512 || json.Unmarshal(raw, &c) != nil || c.LastSeen.IsZero() || c.Version == "" || len(c.Version) > 200 {
			httpserver.WriteError(w, r, http.StatusBadRequest, "INVALID_CURSOR", "Invalid pagination cursor.")
			return
		}
		t := c.LastSeen.UTC()
		curSeen, curVersion = &t, c.Version
	}
	list, err := h.svc.ListReleases(r.Context(), tid, actor, projectId, curSeen, curVersion, limit)
	if err != nil {
		h.writeError(w, r, err)
		return
	}
	items := make([]api.ReleaseResponse, 0, len(list))
	for _, rel := range list {
		items = append(items, api.ReleaseResponse{
			Version:    rel.Version,
			FirstSeen:  rel.FirstSeen,
			LastSeen:   rel.LastSeen,
			EventCount: rel.EventCount,
		})
	}
	var nextCursor *string
	if len(list) == limit && len(list) > 0 {
		last := list[len(list)-1]
		raw, _ := json.Marshal(releaseCursor{LastSeen: last.LastSeen, Version: last.Version})
		c := base64.RawURLEncoding.EncodeToString(raw)
		nextCursor = &c
	}
	httpserver.WriteJSON(w, http.StatusOK, api.ReleaseListResponse{Items: items, NextCursor: nextCursor})
}

func (h *Handler) IgnoreOrganizationIssue(w http.ResponseWriter, r *http.Request, orgId api.OrgIDPath, issueId api.IssueIDPath, _ api.IgnoreOrganizationIssueParams) {
	h.handleStatusChange(w, r, orgId, issueId, "ignored")
}

func (h *Handler) UnresolveOrganizationIssue(w http.ResponseWriter, r *http.Request, orgId api.OrgIDPath, issueId api.IssueIDPath, _ api.UnresolveOrganizationIssueParams) {
	h.handleStatusChange(w, r, orgId, issueId, "unresolved")
}

func (h *Handler) AssignOrganizationIssue(w http.ResponseWriter, r *http.Request, orgId api.OrgIDPath, issueId api.IssueIDPath, _ api.AssignOrganizationIssueParams) {
	actor, tid, ok := h.actorAndTenant(w, r, orgId)
	if !ok {
		return
	}
	var req api.AssignIssueRequest
	if !httpserver.DecodeJSON(w, r, &req) {
		return
	}
	userID := ""
	if req.UserId != nil {
		userID = *req.UserId
	}
	iss, err := h.svc.Assign(r.Context(), tid, actor, issueId, userID)
	if err != nil {
		h.writeError(w, r, err)
		return
	}
	httpserver.WriteJSON(w, http.StatusOK, toIssueResponse(iss))
}

func (h *Handler) handleStatusChange(w http.ResponseWriter, r *http.Request, orgId, issueId, status string) {
	actor, tid, ok := h.actorAndTenant(w, r, orgId)
	if !ok {
		return
	}
	iss, err := h.svc.UpdateStatus(r.Context(), tid, actor, issueId, status)
	if err != nil {
		h.writeError(w, r, err)
		return
	}
	httpserver.WriteJSON(w, http.StatusOK, toIssueResponse(iss))
}

func (h *Handler) actorAndTenant(w http.ResponseWriter, r *http.Request, orgID string) (organizations.Actor, database.TenantID, bool) {
	actor, ok := organizations.ActorFromRequest(r, h.trustedProxies)
	if !ok {
		httpserver.WriteError(w, r, http.StatusUnauthorized, "UNAUTHENTICATED", "Authentication is required.")
		return organizations.Actor{}, database.TenantID{}, false
	}
	tid, err := database.ParseTenantID(orgID)
	if err != nil {
		httpserver.WriteError(w, r, http.StatusBadRequest, "VALIDATION_FAILED", "Invalid organization ID.")
		return organizations.Actor{}, database.TenantID{}, false
	}
	return actor, tid, true
}

func (h *Handler) writeError(w http.ResponseWriter, r *http.Request, err error) {
	switch {
	case errors.Is(err, ErrInvalidInput):
		httpserver.WriteError(w, r, http.StatusBadRequest, "VALIDATION_FAILED", err.Error())
	case errors.Is(err, ErrInvalidAssignee):
		httpserver.WriteError(w, r, http.StatusUnprocessableEntity, "VALIDATION_FAILED", "Assignee must be an active member of this organization.")
	case errors.Is(err, ErrMFARequired):
		httpserver.WriteError(w, r, http.StatusForbidden, "MFA_SETUP_REQUIRED", "Multi-factor authentication setup is required for privileged roles.")
	case errors.Is(err, ErrForbidden):
		httpserver.WriteError(w, r, http.StatusForbidden, "FORBIDDEN", "You do not have permission to perform this action.")
	case errors.Is(err, ErrNotFound):
		httpserver.WriteError(w, r, http.StatusNotFound, "RESOURCE_NOT_FOUND", "The requested resource was not found.")
	default:
		if h.logger != nil {
			h.logger.Error("issues handler internal error",
				slog.String("request_id", httpserver.RequestIDFromContext(r.Context())),
				slog.String("error", err.Error()),
			)
		}
		httpserver.WriteError(w, r, http.StatusInternalServerError, "INTERNAL_ERROR", "An internal error occurred.")
	}
}

func toIssueResponse(i Issue) api.IssueResponse {
	return api.IssueResponse{
		Id:                    i.ID,
		OrganizationId:        i.OrganizationID,
		ProjectId:             i.ProjectID,
		GroupingVersion:       i.GroupingVersion,
		Title:                 i.Title,
		Culprit:               i.Culprit,
		Level:                 i.Level,
		Status:                i.Status,
		AssignedTo:            i.AssignedTo,
		FirstSeen:             i.FirstSeen,
		LastSeen:              i.LastSeen,
		ResolvedAt:            i.ResolvedAt,
		EventCount:            i.EventCount,
		AffectedUsersEstimate: i.AffectedUsersEstimate,
		LastEnvironment:       i.LastEnvironment,
		LastRelease:           i.LastRelease,
		ResolvedInRelease:     i.ResolvedInRelease,
		CreatedAt:             i.CreatedAt,
		UpdatedAt:             i.UpdatedAt,
	}
}

func optionalString(s string) *string {
	if s == "" {
		return nil
	}
	return &s
}
