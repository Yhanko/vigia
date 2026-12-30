package stream

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/netip"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/Yhanko/vigia/internal/modules/credentials"
	"github.com/Yhanko/vigia/internal/modules/identity"
	"github.com/Yhanko/vigia/internal/modules/organizations"
	"github.com/Yhanko/vigia/internal/platform/clock"
	"github.com/Yhanko/vigia/internal/platform/database"
	"github.com/Yhanko/vigia/internal/platform/httpserver"
)

// Authorizer validates organization RBAC membership.
type Authorizer interface {
	Authorize(ctx context.Context, tenantID database.TenantID, actor organizations.Actor, perm organizations.Permission) (string, error)
}

// Revalidator verifies whether a session+membership or vg_cli_ credential is
// still active every 60s (ADR-011 §3.2).
type Revalidator interface {
	ValidateSessionMembership(ctx context.Context, sessionID, userID, orgID string) bool
	ValidateCredential(ctx context.Context, credID, orgID string) bool
}

// PostgresRevalidator checks live session, membership, and credential status in PostgreSQL.
type PostgresRevalidator struct {
	pool *pgxpool.Pool
}

// NewPostgresRevalidator constructs a DB-backed Revalidator.
func NewPostgresRevalidator(pool *pgxpool.Pool) *PostgresRevalidator {
	return &PostgresRevalidator{pool: pool}
}

// ValidateSessionMembership verifies that the session is unrevoked & unexpired
// AND the user still holds an active membership in orgID.
func (r *PostgresRevalidator) ValidateSessionMembership(ctx context.Context, sessionID, userID, orgID string) bool {
	if r == nil || r.pool == nil {
		return false
	}
	tid, err := database.ParseTenantID(orgID)
	if err != nil {
		return false
	}
	var ok bool
	err = database.WithTenantTx(ctx, r.pool, tid, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, `
			SELECT EXISTS (
				SELECT 1
				FROM memberships m
				JOIN users u ON u.id = m.user_id
				JOIN sessions s ON s.user_id = m.user_id
				WHERE m.organization_id = $1
				  AND m.user_id = $2
				  AND m.status = 'active'
				  AND u.status = 'active'
				  AND s.id = $3
				  AND s.revoked_at IS NULL
				  AND s.expires_at > now()
			)
		`, orgID, userID, sessionID).Scan(&ok)
	})
	return err == nil && ok
}

// ValidateCredential verifies that the vg_cli_ credential is not revoked or expired.
func (r *PostgresRevalidator) ValidateCredential(ctx context.Context, credID, orgID string) bool {
	if r == nil || r.pool == nil {
		return false
	}
	tid, err := database.ParseTenantID(orgID)
	if err != nil {
		return false
	}
	var ok bool
	err = database.WithTenantTx(ctx, r.pool, tid, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, `
			SELECT EXISTS (
				SELECT 1
				FROM api_credentials c
				WHERE c.organization_id = $1
				  AND c.id = $2
				  AND c.kind = 'client'
				  AND c.revoked_at IS NULL
				  AND (c.expires_at IS NULL OR c.expires_at > now())
			)
		`, orgID, credID).Scan(&ok)
	})
	return err == nil && ok
}

// HandlerConfig configures the SSE stream and in-app notifications Handler.
type HandlerConfig struct {
	Broker          *Broker
	Pool            *pgxpool.Pool
	Authorizer      Authorizer
	CredAuth        credentials.Authenticator
	Revalidator     Revalidator
	TrustedProxies  []netip.Prefix
	HeartbeatPeriod time.Duration
	RevalidateEvery time.Duration
	MaxConnDuration time.Duration
	MaxConnJitter   time.Duration
	WriteDeadline   time.Duration
	Clock           clock.Clock
	Logger          *slog.Logger
}

// Handler serves:
//   - POST /api/v1/stream/ticket (session + CSRF)
//   - GET  /api/v1/stream        (ticket OR Authorization: Bearer vg_cli_...)
//   - GET  /api/v1/notifications
//   - PATCH /api/v1/notifications/{notificationId}/read
//   - POST /api/v1/notifications/read-all
type Handler struct {
	broker          *Broker
	pool            *pgxpool.Pool
	authz           Authorizer
	credAuth        credentials.Authenticator
	revalidator     Revalidator
	trustedProxies  []netip.Prefix
	heartbeatPeriod time.Duration
	revalidateEvery time.Duration
	maxConnDuration time.Duration
	maxConnJitter   time.Duration
	writeDeadline   time.Duration
	clk             clock.Clock
	logger          *slog.Logger
}

// NewHandler constructs a stream Handler with ADR-011 defaults.
func NewHandler(cfg HandlerConfig) (*Handler, error) {
	if cfg.Broker == nil {
		return nil, errors.New("stream handler: broker is required")
	}
	hb := cfg.HeartbeatPeriod
	if hb <= 0 {
		hb = DefaultHeartbeatPeriod
	}
	rv := cfg.RevalidateEvery
	if rv <= 0 {
		rv = DefaultRevalidateEvery
	}
	maxDur := cfg.MaxConnDuration
	if maxDur <= 0 {
		maxDur = DefaultMaxConnDuration
	}
	jitter := cfg.MaxConnJitter
	if jitter < 0 {
		jitter = 0
	}
	wd := cfg.WriteDeadline
	if wd <= 0 {
		wd = DefaultWriteDeadline
	}
	clk := cfg.Clock
	if clk == nil {
		clk = clock.System{}
	}
	logger := cfg.Logger
	if logger == nil {
		logger = slog.Default()
	}
	reval := cfg.Revalidator
	if reval == nil && cfg.Pool != nil {
		reval = NewPostgresRevalidator(cfg.Pool)
	}
	return &Handler{
		broker:          cfg.Broker,
		pool:            cfg.Pool,
		authz:           cfg.Authorizer,
		credAuth:        cfg.CredAuth,
		revalidator:     reval,
		trustedProxies:  cfg.TrustedProxies,
		heartbeatPeriod: hb,
		revalidateEvery: rv,
		maxConnDuration: maxDur,
		maxConnJitter:   jitter,
		writeDeadline:   wd,
		clk:             clk,
		logger:          logger,
	}, nil
}

// MountStream registers GET /api/v1/stream outside the cookie+CSRF middleware
// because it authenticates via single-use ?ticket= or Bearer vg_cli_ token
// (ADR-011 §3.1).
func (h *Handler) MountStream(r chi.Router) {
	r.Get("/api/v1/stream", h.handleStream)
}

// MountAuthenticated registers session+CSRF protected endpoints inside /api/v1:
//   - POST /api/v1/stream/ticket
//   - GET /api/v1/notifications
//   - PATCH /api/v1/notifications/{notificationId}/read
//   - POST /api/v1/notifications/read-all
func (h *Handler) MountAuthenticated(v1 chi.Router) {
	v1.Post("/stream/ticket", h.handleIssueTicket)
	v1.Get("/notifications", h.handleListInAppNotifications)
	v1.Patch("/notifications/{notificationId}/read", h.handleMarkNotificationRead)
	v1.Post("/notifications/read-all", h.handleMarkAllNotificationsRead)
}

func (h *Handler) handleIssueTicket(w http.ResponseWriter, r *http.Request) {
	active, ok := identity.ActiveSessionFromContext(r.Context())
	if !ok {
		httpserver.WriteError(w, r, http.StatusUnauthorized, "UNAUTHENTICATED", "Authentication is required.")
		return
	}
	var req struct {
		OrganizationID string `json:"organizationId"`
	}
	if !httpserver.DecodeJSON(w, r, &req) {
		return
	}
	tid, err := database.ParseTenantID(req.OrganizationID)
	if err != nil {
		httpserver.WriteError(w, r, http.StatusBadRequest, "VALIDATION_FAILED", "Invalid organizationId.")
		return
	}
	if h.authz != nil {
		ipStr := httpserver.ClientIP(r, h.trustedProxies)
		uaStr := r.UserAgent()
		actor := organizations.Actor{
			UserID:     active.UserID,
			Email:      active.UserEmail,
			MFAEnabled: active.UserMFAEnabled,
			LastAuthAt: active.LastAuthAt,
			RequestID:  httpserver.RequestIDFromContext(r.Context()),
			IPPrefix:   &ipStr,
			UserAgent:  &uaStr,
		}
		if _, err := h.authz.Authorize(r.Context(), tid, actor, organizations.PermProjectRead); err != nil {
			httpserver.WriteError(w, r, http.StatusForbidden, "FORBIDDEN", "Insufficient permissions.")
			return
		}
	}

	rawTicket, expiresAt, err := h.broker.IssueTicket(r.Context(), TicketPayload{
		UserID:         active.UserID,
		SessionID:      active.ID,
		OrganizationID: tid.String(),
	})
	if err != nil {
		w.Header().Set("Retry-After", "5")
		httpserver.WriteError(w, r, http.StatusServiceUnavailable, "SERVICE_UNAVAILABLE", "Real-time stream backend unavailable.")
		return
	}
	httpserver.WriteJSON(w, http.StatusCreated, map[string]any{
		"ticket":     rawTicket,
		"expires_at": expiresAt.UTC(),
	})
}

type streamPrincipal struct {
	isCredential  bool
	orgID         string
	userID        string
	sessionID     string
	credID        string
	projectID     string
	environmentID string
	slotKey       string
	maxSlots      int
}

func (h *Handler) handleStream(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	// ADR-011 §3.1: Reject any long-lived token passed in query string with 400!
	for _, forbiddenParam := range []string{"token", "access_token", "api_key", "key", "session", "authorization", "bearer"} {
		if strings.TrimSpace(q.Get(forbiddenParam)) != "" {
			httpserver.WriteError(w, r, http.StatusBadRequest, "LONG_LIVED_TOKEN_IN_QUERY", "Long-lived credentials must never be passed in query parameters.")
			return
		}
	}
	rawTicket := strings.TrimSpace(q.Get("ticket"))
	if strings.HasPrefix(rawTicket, "vg_") {
		httpserver.WriteError(w, r, http.StatusBadRequest, "LONG_LIVED_TOKEN_IN_QUERY", "API keys cannot be passed as SSE tickets.")
		return
	}

	prin, ok := h.authenticateStream(w, r, rawTicket)
	if !ok {
		return
	}

	// Validate optional Last-Event-ID (header takes precedence over query param).
	lastEventID := strings.TrimSpace(r.Header.Get("Last-Event-ID"))
	if lastEventID == "" {
		lastEventID = strings.TrimSpace(q.Get("lastEventId"))
	}
	if lastEventID != "" && !ValidateStreamID(lastEventID) {
		httpserver.WriteError(w, r, http.StatusBadRequest, "VALIDATION_FAILED", "Invalid Last-Event-ID format.")
		return
	}

	connID, err := uuid.NewV7()
	if err != nil {
		httpserver.WriteError(w, r, http.StatusInternalServerError, "INTERNAL_ERROR", "Failed to initialize stream.")
		return
	}
	lease := max(DefaultSlotLease, h.heartbeatPeriod*3)
	if err := h.broker.AcquireSlot(r.Context(), prin.orgID, prin.slotKey, connID.String(), prin.maxSlots, lease); err != nil {
		if errors.Is(err, ErrConnectionLimit) {
			w.Header().Set("Retry-After", "10")
			httpserver.WriteError(w, r, http.StatusTooManyRequests, "TOO_MANY_STREAMS", "Too many active real-time connections.")
			return
		}
		w.Header().Set("Retry-After", "5")
		httpserver.WriteError(w, r, http.StatusServiceUnavailable, "SERVICE_UNAVAILABLE", "Real-time stream backend unavailable.")
		return
	}
	defer h.broker.ReleaseSlot(r.Context(), prin.orgID, prin.slotKey, connID.String())

	sub, replay, resetNeeded, err := h.broker.Subscribe(r.Context(), prin.orgID, lastEventID)
	if err != nil {
		if errors.Is(err, ErrInvalidEventID) {
			httpserver.WriteError(w, r, http.StatusBadRequest, "VALIDATION_FAILED", "Invalid Last-Event-ID format.")
			return
		}
		w.Header().Set("Retry-After", "5")
		httpserver.WriteError(w, r, http.StatusServiceUnavailable, "SERVICE_UNAVAILABLE", "Real-time stream backend unavailable.")
		return
	}
	defer h.broker.Unsubscribe(sub)

	// Configure SSE response headers (ADR-011 §3.4).
	rc := http.NewResponseController(w)
	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Accel-Buffering", "no")
	w.Header().Set("Connection", "keep-alive")
	w.WriteHeader(http.StatusOK)

	writeSSE := func(payload string) bool {
		// Renew write deadline per write (10s) so global 15s WriteTimeout never cuts SSE!
		_ = rc.SetWriteDeadline(time.Now().Add(h.writeDeadline))
		if _, wErr := fmt.Fprint(w, payload); wErr != nil {
			return false
		}
		_ = rc.Flush()
		return true
	}

	// Send initial comment to flush headers immediately.
	if !writeSSE(": connected\n\n") {
		return
	}

	lastEmittedID := lastEventID
	if resetNeeded {
		if !writeSSE("event: reset\ndata: {}\n\n") {
			return
		}
		lastEmittedID = ""
	} else {
		for _, ev := range replay {
			if !prin.allowsEvent(ev) {
				continue
			}
			if !emitEvent(writeSSE, ev) {
				return
			}
			lastEmittedID = ev.ID
		}
	}

	hbTicker := time.NewTicker(h.heartbeatPeriod)
	defer hbTicker.Stop()

	revalTicker := time.NewTicker(h.revalidateEvery)
	defer revalTicker.Stop()

	maxDur := h.maxConnDuration + randomJitter(h.maxConnJitter)
	maxTimer := time.NewTimer(maxDur)
	defer maxTimer.Stop()

	for {
		select {
		case <-r.Context().Done():
			return
		case <-maxTimer.C:
			_ = writeSSE("event: reconnect\ndata: {}\n\n")
			return
		case <-hbTicker.C:
			h.broker.RenewSlot(r.Context(), prin.orgID, prin.slotKey, connID.String(), lease)
			if !writeSSE(": ping\n\n") {
				return
			}
		case <-revalTicker.C:
			if !h.isPrincipalStillValid(r.Context(), prin) {
				_ = writeSSE("event: unauthorized\ndata: {}\n\n")
				return
			}
		case del, open := <-sub.Events():
			if !open {
				return
			}
			if del.Close != "" {
				_ = writeSSE(fmt.Sprintf("event: %s\ndata: {}\n\n", del.Close))
				return
			}
			if del.Reset {
				if !writeSSE("event: reset\ndata: {}\n\n") {
					return
				}
				continue
			}
			// Deduplicate events already replayed from XRANGE.
			if lastEmittedID != "" && del.Event.ID != "" && compareStreamID(del.Event.ID, lastEmittedID) <= 0 {
				continue
			}
			if !prin.allowsEvent(del.Event) {
				continue
			}
			if !emitEvent(writeSSE, del.Event) {
				return
			}
			if del.Event.ID != "" {
				lastEmittedID = del.Event.ID
			}
		}
	}
}

func (h *Handler) authenticateStream(w http.ResponseWriter, r *http.Request, rawTicket string) (streamPrincipal, bool) {
	if rawTicket != "" {
		tp, err := h.broker.ConsumeTicket(r.Context(), rawTicket)
		if err != nil {
			if errors.Is(err, ErrServiceUnavailable) {
				w.Header().Set("Retry-After", "5")
				httpserver.WriteError(w, r, http.StatusServiceUnavailable, "SERVICE_UNAVAILABLE", "Real-time stream backend unavailable.")
				return streamPrincipal{}, false
			}
			httpserver.WriteError(w, r, http.StatusUnauthorized, "UNAUTHORIZED", "Invalid or expired stream ticket.")
			return streamPrincipal{}, false
		}
		return streamPrincipal{
			isCredential: false,
			orgID:        tp.OrganizationID,
			userID:       tp.UserID,
			sessionID:    tp.SessionID,
			slotKey:      "user:" + tp.UserID,
			maxSlots:     MaxConnsPerUser,
		}, true
	}

	// Machine-to-machine path: Authorization: Bearer vg_cli_... (ADR-011 §3.1).
	authz := strings.TrimSpace(r.Header.Get("Authorization"))
	if strings.HasPrefix(authz, "Bearer ") && h.credAuth != nil {
		rawKey := strings.TrimSpace(strings.TrimPrefix(authz, "Bearer "))
		if len(rawKey) == credentials.DSNKeyLength {
			httpserver.WriteError(w, r, http.StatusForbidden, "INSUFFICIENT_SCOPE", "DSN keys cannot access stream.")
			return streamPrincipal{}, false
		}
		cred, err := h.credAuth.AuthenticateSecret(r.Context(), rawKey, httpserver.ClientIP(r, h.trustedProxies))
		if err != nil {
			httpserver.WriteError(w, r, http.StatusUnauthorized, "UNAUTHORIZED", "Invalid or revoked API credential.")
			return streamPrincipal{}, false
		}
		if cred.Kind != credentials.KindClient {
			httpserver.WriteError(w, r, http.StatusForbidden, "INSUFFICIENT_SCOPE", "Only vg_cli_ read credentials can open streams.")
			return streamPrincipal{}, false
		}
		return streamPrincipal{
			isCredential:  true,
			orgID:         cred.OrganizationID,
			credID:        cred.ID,
			projectID:     cred.ProjectID,
			environmentID: cred.EnvironmentID,
			slotKey:       "cred:" + cred.ID,
			maxSlots:      MaxConnsPerCredential,
		}, true
	}

	httpserver.WriteError(w, r, http.StatusUnauthorized, "UNAUTHENTICATED", "Valid stream ticket or vg_cli_ Bearer token is required.")
	return streamPrincipal{}, false
}

func (p streamPrincipal) allowsEvent(ev Event) bool {
	if ev.Organization != p.orgID {
		return false
	}
	if p.isCredential {
		// M2M credentials NEVER receive user in-app notifications and are scoped to their project/env.
		if ev.Type == "notification.created" || ev.TargetUserID != "" {
			return false
		}
		if p.projectID != "" && ev.ProjectID != "" && ev.ProjectID != p.projectID {
			return false
		}
		if p.environmentID != "" && ev.EnvironmentID != "" && ev.EnvironmentID != p.environmentID {
			return false
		}
		return true
	}
	// Human session: if event targets a specific user, deliver ONLY to that user.
	if ev.TargetUserID != "" && ev.TargetUserID != p.userID {
		return false
	}
	return true
}

func (h *Handler) isPrincipalStillValid(ctx context.Context, p streamPrincipal) bool {
	if h.revalidator == nil {
		return true
	}
	if p.isCredential {
		return h.revalidator.ValidateCredential(ctx, p.credID, p.orgID)
	}
	return h.revalidator.ValidateSessionMembership(ctx, p.sessionID, p.userID, p.orgID)
}

func emitEvent(writeFn func(string) bool, ev Event) bool {
	b, err := ev.PublicJSON()
	if err != nil {
		return true // drop oversized/invalid event without killing healthy stream
	}
	var sb strings.Builder
	if ev.ID != "" {
		sb.WriteString("id: ")
		sb.WriteString(ev.ID)
		sb.WriteByte('\n')
	}
	sb.WriteString("event: ")
	sb.WriteString(ev.Type)
	sb.WriteByte('\n')
	sb.WriteString("data: ")
	sb.Write(b)
	sb.WriteString("\n\n")
	return writeFn(sb.String())
}

func randomJitter(maxJitter time.Duration) time.Duration {
	if maxJitter <= 0 {
		return 0
	}
	var buf [8]byte
	if _, err := rand.Read(buf[:]); err != nil {
		return 0
	}
	n := binary.LittleEndian.Uint64(buf[:])
	return time.Duration(n % uint64(maxJitter)) //nolint:gosec // maxJitter is positive and small (<= 5m)
}

// InAppNotification represents one user-scoped in-app notification row.
type InAppNotification struct {
	ID          string     `json:"id"`
	ProjectID   *string    `json:"project_id,omitempty"`
	IncidentID  *string    `json:"incident_id,omitempty"`
	EventType   string     `json:"event_type"`
	Severity    string     `json:"severity"`
	Title       string     `json:"title"`
	Body        string     `json:"body"`
	ResourceURL string     `json:"resource_url"`
	ReadAt      *time.Time `json:"read_at,omitempty"`
	CreatedAt   time.Time  `json:"created_at"`
}

func (h *Handler) handleListInAppNotifications(w http.ResponseWriter, r *http.Request) {
	active, tid, ok := h.notificationSessionAndTenant(w, r)
	if !ok {
		return
	}
	if h.pool == nil {
		httpserver.WriteError(w, r, http.StatusServiceUnavailable, "SERVICE_UNAVAILABLE", "Database unavailable.")
		return
	}
	unreadOnly := r.URL.Query().Get("unread") == "true"

	var items []InAppNotification
	err := database.WithTenantTx(r.Context(), h.pool, tid, func(tx pgx.Tx) error {
		rows, qErr := tx.Query(r.Context(), `
			SELECT id, project_id, incident_id, event_type, severity, title, body, resource_url, read_at, created_at
			FROM in_app_notifications
			WHERE organization_id = $1
			  AND user_id = $2
			  AND ($3 = false OR read_at IS NULL)
			ORDER BY created_at DESC, id DESC
			LIMIT 100
		`, tid.String(), active.UserID, unreadOnly)
		if qErr != nil {
			return qErr
		}
		defer rows.Close()
		items = make([]InAppNotification, 0)
		for rows.Next() {
			var (
				n       InAppNotification
				id      uuid.UUID
				pid, ii *uuid.UUID
			)
			if sErr := rows.Scan(&id, &pid, &ii, &n.EventType, &n.Severity, &n.Title, &n.Body, &n.ResourceURL, &n.ReadAt, &n.CreatedAt); sErr != nil {
				return sErr
			}
			n.ID = id.String()
			if pid != nil {
				s := pid.String()
				n.ProjectID = &s
			}
			if ii != nil {
				s := ii.String()
				n.IncidentID = &s
			}
			items = append(items, n)
		}
		return rows.Err()
	})
	if err != nil {
		httpserver.WriteError(w, r, http.StatusInternalServerError, "INTERNAL_ERROR", "Failed to load notifications.")
		return
	}
	httpserver.WriteJSON(w, http.StatusOK, map[string]any{"items": items})
}

func (h *Handler) handleMarkNotificationRead(w http.ResponseWriter, r *http.Request) {
	active, tid, ok := h.notificationSessionAndTenant(w, r)
	if !ok {
		return
	}
	notifID, err := uuid.Parse(chi.URLParam(r, "notificationId"))
	if err != nil {
		httpserver.WriteError(w, r, http.StatusBadRequest, "VALIDATION_FAILED", "Invalid notificationId.")
		return
	}
	var updated bool
	err = database.WithTenantTx(r.Context(), h.pool, tid, func(tx pgx.Tx) error {
		tag, qErr := tx.Exec(r.Context(), `
			UPDATE in_app_notifications
			SET read_at = COALESCE(read_at, now())
			WHERE organization_id = $1 AND user_id = $2 AND id = $3
		`, tid.String(), active.UserID, notifID)
		if qErr != nil {
			return qErr
		}
		updated = tag.RowsAffected() > 0
		return nil
	})
	if err != nil {
		httpserver.WriteError(w, r, http.StatusInternalServerError, "INTERNAL_ERROR", "Failed to mark notification read.")
		return
	}
	if !updated {
		httpserver.WriteError(w, r, http.StatusNotFound, "RESOURCE_NOT_FOUND", "Notification not found.")
		return
	}
	httpserver.WriteJSON(w, http.StatusOK, map[string]any{"id": notifID.String(), "read": true})
}

func (h *Handler) handleMarkAllNotificationsRead(w http.ResponseWriter, r *http.Request) {
	active, tid, ok := h.notificationSessionAndTenant(w, r)
	if !ok {
		return
	}
	var count int64
	err := database.WithTenantTx(r.Context(), h.pool, tid, func(tx pgx.Tx) error {
		tag, qErr := tx.Exec(r.Context(), `
			UPDATE in_app_notifications
			SET read_at = now()
			WHERE organization_id = $1 AND user_id = $2 AND read_at IS NULL
		`, tid.String(), active.UserID)
		if qErr != nil {
			return qErr
		}
		count = tag.RowsAffected()
		return nil
	})
	if err != nil {
		httpserver.WriteError(w, r, http.StatusInternalServerError, "INTERNAL_ERROR", "Failed to mark notifications read.")
		return
	}
	httpserver.WriteJSON(w, http.StatusOK, map[string]any{"updated": count})
}

func (h *Handler) notificationSessionAndTenant(w http.ResponseWriter, r *http.Request) (identity.ActiveSession, database.TenantID, bool) {
	active, ok := identity.ActiveSessionFromContext(r.Context())
	if !ok {
		httpserver.WriteError(w, r, http.StatusUnauthorized, "UNAUTHENTICATED", "Authentication is required.")
		return identity.ActiveSession{}, database.TenantID{}, false
	}
	orgID := strings.TrimSpace(r.URL.Query().Get("organization_id"))
	if orgID == "" {
		orgID = strings.TrimSpace(r.Header.Get("X-Vigia-Org-Id"))
	}
	if orgID == "" && r.Method == http.MethodPost {
		var body struct {
			OrganizationID string `json:"organization_id"`
		}
		_ = json.NewDecoder(r.Body).Decode(&body)
		orgID = strings.TrimSpace(body.OrganizationID)
	}
	tid, err := database.ParseTenantID(orgID)
	if err != nil {
		httpserver.WriteError(w, r, http.StatusBadRequest, "VALIDATION_FAILED", "organization_id is required.")
		return identity.ActiveSession{}, database.TenantID{}, false
	}
	if h.authz != nil {
		ipStr := httpserver.ClientIP(r, h.trustedProxies)
		uaStr := r.UserAgent()
		actor := organizations.Actor{
			UserID:     active.UserID,
			Email:      active.UserEmail,
			MFAEnabled: active.UserMFAEnabled,
			LastAuthAt: active.LastAuthAt,
			RequestID:  httpserver.RequestIDFromContext(r.Context()),
			IPPrefix:   &ipStr,
			UserAgent:  &uaStr,
		}
		if _, err := h.authz.Authorize(r.Context(), tid, actor, organizations.PermProjectRead); err != nil {
			httpserver.WriteError(w, r, http.StatusForbidden, "FORBIDDEN", "Insufficient permissions.")
			return identity.ActiveSession{}, database.TenantID{}, false
		}
	}
	return active, tid, true
}
