package notifications

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"math/big"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/Yhanko/vigia/internal/api"
	"github.com/Yhanko/vigia/internal/modules/notifications/port"
	"github.com/Yhanko/vigia/internal/modules/organizations"
	"github.com/Yhanko/vigia/internal/platform/clock"
	"github.com/Yhanko/vigia/internal/platform/crypto"
	"github.com/Yhanko/vigia/internal/platform/database"
	"github.com/Yhanko/vigia/internal/platform/database/sqlcgen"
	"github.com/Yhanko/vigia/internal/platform/httpserver"
)

const (
	whatsappOptInTTL        = 10 * time.Minute // ADR-018 §3.4
	whatsappOptInMaxPerDay  = 5                // ADR-018 §3.4
	defaultHistoryPageLimit = 25
	maxHistoryPageLimit     = 100
)

// Authorizer checks tenant RBAC permissions inside WithTenantTx.
type Authorizer interface {
	Authorize(ctx context.Context, tenantID database.TenantID, actor organizations.Actor, perm organizations.Permission) (string, error)
}

// TargetLimiter tells, inside the transaction that inserts a destination,
// whether the organization already has every destination its plan allows.
type TargetLimiter interface {
	NotificationTargetLimitReachedTx(ctx context.Context, tx pgx.Tx, orgUUID pgtype.UUID) (bool, error)
}

// ErrTargetLimit means the plan allows no more notification destinations.
var ErrTargetLimit = errors.New("notifications: plan destination limit exceeded")

func checkTargetLimit(ctx context.Context, limiter TargetLimiter, tx pgx.Tx, orgUUID pgtype.UUID) error {
	if limiter == nil {
		return nil
	}
	reached, err := limiter.NotificationTargetLimitReachedTx(ctx, tx, orgUUID)
	if err != nil {
		return err
	}
	if reached {
		return ErrTargetLimit
	}
	return nil
}

func writeTargetLimit(w http.ResponseWriter, r *http.Request) {
	httpserver.WriteError(w, r, http.StatusTooManyRequests, "QUOTA_EXCEEDED", "Organization notification destination limit reached for your plan.")
}

// Handler implements the OpenAPI notification endpoints (CTO #66):
//   - Destinations (list, create email, delete): each user's own, plus the
//     integrations of the organization for its managers
//   - Telegram single-use link (user_chat & group_project)
//   - WhatsApp user-initiated opt-in (POST code + wa.me link, max 5/day; GET status)
//   - User notification subscriptions / quiet hours
//   - Redacted, cursor-paginated delivery history respecting DeliveryReceipts capability.
type Handler struct {
	pool                 *pgxpool.Pool
	q                    *sqlcgen.Queries
	authz                Authorizer
	limiter              TargetLimiter
	cipher               SecretCipher
	addressPepper        []byte
	deliveryReceipts     map[port.Channel]bool
	botUsername          string
	whatsappSenderNumber string
	trustedProxies       []netip.Prefix
	clk                  clock.Clock
	logger               *slog.Logger
}

// HandlerConfig configures notifications.Handler.
type HandlerConfig struct {
	Pool                 *pgxpool.Pool
	Authorizer           Authorizer
	Limiter              TargetLimiter
	Cipher               SecretCipher
	AddressPepper        []byte
	DeliveryReceipts     map[port.Channel]bool
	BotUsername          string
	WhatsAppSenderNumber string
	TrustedProxies       []netip.Prefix
	Clock                clock.Clock
	Logger               *slog.Logger
}

// NewHandler constructs a notifications HTTP Handler.
func NewHandler(cfg HandlerConfig) (*Handler, error) {
	if cfg.Pool == nil {
		return nil, errors.New("notifications: pgx pool is required")
	}
	if cfg.Authorizer == nil {
		return nil, errors.New("notifications: authorizer is required")
	}
	clk := cfg.Clock
	if clk == nil {
		clk = clock.System{}
	}
	logger := cfg.Logger
	if logger == nil {
		logger = slog.Default()
	}
	var pepper []byte
	if len(cfg.AddressPepper) > 0 {
		pepper = make([]byte, len(cfg.AddressPepper))
		copy(pepper, cfg.AddressPepper)
	}
	receipts := make(map[port.Channel]bool, len(cfg.DeliveryReceipts))
	for k, v := range cfg.DeliveryReceipts {
		receipts[k] = v
	}
	return &Handler{
		pool:                 cfg.Pool,
		q:                    sqlcgen.New(cfg.Pool),
		authz:                cfg.Authorizer,
		limiter:              cfg.Limiter,
		cipher:               cfg.Cipher,
		addressPepper:        pepper,
		deliveryReceipts:     receipts,
		botUsername:          strings.TrimSpace(cfg.BotUsername),
		whatsappSenderNumber: strings.TrimSpace(cfg.WhatsAppSenderNumber),
		trustedProxies:       cfg.TrustedProxies,
		clk:                  clk,
		logger:               logger,
	}, nil
}

// ListNotificationDestinations handles GET /api/v1/organizations/{orgId}/notification-destinations.
func (h *Handler) ListNotificationDestinations(w http.ResponseWriter, r *http.Request, orgId api.OrgIDPath) {
	actor, tid, orgUUID, userUUID, ok := h.authOrg(w, r, orgId, organizations.PermProjectRead)
	if !ok {
		return
	}
	manager, ok := h.isManager(w, r, tid, actor)
	if !ok {
		return
	}
	var rows []sqlcgen.ListUserNotificationDestinationsRow
	err := database.WithTenantTx(r.Context(), h.pool, tid, func(tx pgx.Tx) error {
		var qErr error
		rows, qErr = h.q.WithTx(tx).ListUserNotificationDestinations(r.Context(), sqlcgen.ListUserNotificationDestinationsParams{
			OrganizationID: orgUUID,
			OwnerUserID:    userUUID,
			Manager:        manager,
		})
		return qErr
	})
	if err != nil {
		httpserver.WriteError(w, r, http.StatusInternalServerError, "INTERNAL_ERROR", "Failed to list notification destinations.")
		return
	}
	items := make([]api.NotificationDestinationResponse, 0, len(rows))
	for _, row := range rows {
		items = append(items, mapDestinationFields(row.ID, row.OrganizationID, row.Channel, row.Name, row.Status, row.DisabledReason, row.CreatedAt))
	}
	httpserver.WriteJSON(w, http.StatusOK, api.NotificationDestinationListResponse{Items: items})
}

// CreateEmailNotificationDestination handles POST /api/v1/organizations/{orgId}/notification-destinations/email.
func (h *Handler) CreateEmailNotificationDestination(w http.ResponseWriter, r *http.Request, orgId api.OrgIDPath, _ api.CreateEmailNotificationDestinationParams) {
	actor, tid, orgUUID, userUUID, ok := h.authOrg(w, r, orgId, organizations.PermProjectRead)
	if !ok {
		return
	}
	if h.cipher == nil {
		httpserver.WriteError(w, r, http.StatusServiceUnavailable, "SERVICE_UNAVAILABLE", "Encryption is not configured.")
		return
	}
	var req api.CreateEmailDestinationRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		httpserver.WriteError(w, r, http.StatusBadRequest, "INVALID_JSON", "Invalid JSON request body.")
		return
	}
	email := strings.ToLower(strings.TrimSpace(req.Email))
	if email == "" || len(email) > 254 || !strings.Contains(email, "@") || strings.ContainsAny(email, "\r\n\x00 ") {
		httpserver.WriteError(w, r, http.StatusBadRequest, "VALIDATION_FAILED", "A valid email address is required.")
		return
	}
	destName := maskEmail(email)
	if req.Name != nil && strings.TrimSpace(*req.Name) != "" {
		destName = TruncateText(strings.TrimSpace(*req.Name), 80)
	}

	destUUID := newPgUUID()
	cfgPlain, _ := json.Marshal(map[string]string{"address": email})
	enc, err := h.cipher.Encrypt(crypto.Scope{
		OwnerType: "org",
		OwnerID:   tid.String(),
		Table:     "notification_destinations",
		Column:    "config_encrypted",
		RecordID:  destUUID.String(),
	}, cfgPlain)
	if err != nil {
		httpserver.WriteError(w, r, http.StatusInternalServerError, "INTERNAL_ERROR", "Failed to encrypt destination.")
		return
	}
	addrHMAC := ComputeAddressHMAC(h.addressPepper, port.ChannelEmail, email)
	now := h.clk.Now().UTC()

	var created sqlcgen.CreateNotificationDestinationRow
	err = database.WithTenantTx(r.Context(), h.pool, tid, func(tx pgx.Tx) error {
		if lErr := checkTargetLimit(r.Context(), h.limiter, tx, orgUUID); lErr != nil {
			return lErr
		}
		var cErr error
		created, cErr = h.q.WithTx(tx).CreateNotificationDestination(r.Context(), sqlcgen.CreateNotificationDestinationParams{
			ID:              destUUID,
			OrganizationID:  orgUUID,
			OwnerUserID:     userUUID,
			Channel:         string(port.ChannelEmail),
			Btrim:           destName,
			ConfigEncrypted: enc,
			AddressHmac:     addrHMAC,
			Status:          "active",
			CreatedAt:       pgtype.Timestamptz{Time: now, Valid: true},
		})
		if cErr != nil {
			return cErr
		}
		return auditDestinationTx(r.Context(), tx, tid, actor, "notification_destination.created", destUUID.String(), map[string]any{"channel": "email", "name": destName})
	})
	if errors.Is(err, ErrTargetLimit) {
		writeTargetLimit(w, r)
		return
	}
	if err != nil {
		httpserver.WriteError(w, r, http.StatusInternalServerError, "INTERNAL_ERROR", "Failed to create destination.")
		return
	}
	httpserver.WriteJSON(w, http.StatusCreated, mapDestinationFields(created.ID, created.OrganizationID, created.Channel, created.Name, created.Status, created.DisabledReason, created.CreatedAt))
}

// DeleteNotificationDestination handles DELETE /api/v1/organizations/{orgId}/notification-destinations/{destinationId}.
func (h *Handler) DeleteNotificationDestination(w http.ResponseWriter, r *http.Request, orgId api.OrgIDPath, destinationId api.DestinationIDPath, _ api.DeleteNotificationDestinationParams) {
	actor, tid, orgUUID, userUUID, ok := h.authOrg(w, r, orgId, organizations.PermProjectRead)
	if !ok {
		return
	}
	destUUID, err := parseUUID(destinationId)
	if err != nil {
		httpserver.WriteError(w, r, http.StatusNotFound, "RESOURCE_NOT_FOUND", "Notification destination not found.")
		return
	}
	manager, ok := h.isManager(w, r, tid, actor)
	if !ok {
		return
	}
	err = database.WithTenantTx(r.Context(), h.pool, tid, func(tx pgx.Tx) error {
		_, dErr := h.q.WithTx(tx).DeleteUserNotificationDestination(r.Context(), sqlcgen.DeleteUserNotificationDestinationParams{
			OrganizationID: orgUUID,
			ID:             destUUID,
			OwnerUserID:    userUUID,
			Manager:        manager,
		})
		if dErr != nil {
			return dErr
		}
		return auditDestinationTx(r.Context(), tx, tid, actor, "notification_destination.deleted", destUUID.String(), nil)
	})
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			httpserver.WriteError(w, r, http.StatusNotFound, "RESOURCE_NOT_FOUND", "Notification destination not found.")
			return
		}
		httpserver.WriteError(w, r, http.StatusInternalServerError, "INTERNAL_ERROR", "Failed to delete destination.")
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// CreateTelegramNotificationLink handles POST /api/v1/organizations/{orgId}/notifications/telegram/link.
func (h *Handler) CreateTelegramNotificationLink(w http.ResponseWriter, r *http.Request, orgId api.OrgIDPath, _ api.CreateTelegramNotificationLinkParams) {
	var req api.CreateTelegramLinkRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		httpserver.WriteError(w, r, http.StatusBadRequest, "INVALID_JSON", "Invalid JSON request body.")
		return
	}
	perm := organizations.PermProjectRead
	if req.Purpose == api.GroupProject {
		// Group linking requires management permission (TASKS 2.7, CTO #66).
		perm = organizations.PermProjectUpdate
	}
	actor, tid, orgUUID, _, ok := h.authOrg(w, r, orgId, perm)
	if !ok {
		return
	}
	// The webhook checks the limit again when it creates the destination, but
	// only here can the user be told about it.
	limitErr := database.WithTenantTx(r.Context(), h.pool, tid, func(tx pgx.Tx) error {
		return checkTargetLimit(r.Context(), h.limiter, tx, orgUUID)
	})
	if errors.Is(limitErr, ErrTargetLimit) {
		writeTargetLimit(w, r)
		return
	}
	if limitErr != nil {
		httpserver.WriteError(w, r, http.StatusInternalServerError, "INTERNAL_ERROR", "Failed to create the Telegram link.")
		return
	}
	projID := ""
	if req.ProjectId != nil {
		projID = *req.ProjectId
	}
	_, linkURL, expiresAt, err := CreateTelegramLinkToken(r.Context(), h.pool, tid, actor, string(req.Purpose), projID, h.botUsername, h.clk)
	if err != nil {
		httpserver.WriteError(w, r, http.StatusBadRequest, "VALIDATION_FAILED", err.Error())
		return
	}
	httpserver.WriteJSON(w, http.StatusCreated, api.CreateTelegramLinkResponse{
		LinkUrl:   linkURL,
		ExpiresAt: expiresAt,
	})
}

// StartWhatsAppOptIn handles POST /api/v1/organizations/{orgId}/notifications/whatsapp/opt-in (ADR-018 §3.4).
func (h *Handler) StartWhatsAppOptIn(w http.ResponseWriter, r *http.Request, orgId api.OrgIDPath, _ api.StartWhatsAppOptInParams) {
	_, tid, orgUUID, userUUID, ok := h.authOrg(w, r, orgId, organizations.PermProjectRead)
	if !ok {
		return
	}
	if h.cipher == nil {
		httpserver.WriteError(w, r, http.StatusServiceUnavailable, "SERVICE_UNAVAILABLE", "Encryption is not configured.")
		return
	}
	var req api.StartWhatsAppOptInRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		httpserver.WriteError(w, r, http.StatusBadRequest, "INVALID_JSON", "Invalid JSON request body.")
		return
	}
	normPhone := NormalizeDestinationAddress(port.ChannelWhatsApp, req.Phone)
	digits := strings.TrimPrefix(normPhone, "+")
	if len(digits) < 7 || len(digits) > 15 {
		httpserver.WriteError(w, r, http.StatusBadRequest, "VALIDATION_FAILED", "A valid E.164 phone number is required.")
		return
	}

	code, err := generateSixDigitCode()
	if err != nil {
		httpserver.WriteError(w, r, http.StatusInternalServerError, "INTERNAL_ERROR", "Failed to generate verification code.")
		return
	}
	codeHash := sha256.Sum256([]byte(code))
	phoneHMAC := ComputeAddressHMAC(h.addressPepper, port.ChannelWhatsApp, normPhone)
	masked := MaskPhone(normPhone)

	destUUID := newPgUUID()
	cfgPlain, _ := json.Marshal(map[string]string{"address": normPhone})
	enc, err := h.cipher.Encrypt(crypto.Scope{
		OwnerType: "org",
		OwnerID:   tid.String(),
		Table:     "notification_destinations",
		Column:    "config_encrypted",
		RecordID:  destUUID.String(),
	}, cfgPlain)
	if err != nil {
		httpserver.WriteError(w, r, http.StatusInternalServerError, "INTERNAL_ERROR", "Failed to encrypt phone destination.")
		return
	}

	now := h.clk.Now().UTC()
	expiresAt := now.Add(whatsappOptInTTL)
	dayAgo := now.Add(-24 * time.Hour)
	var rateLimited bool

	err = database.WithTenantTx(r.Context(), h.pool, tid, func(tx pgx.Tx) error {
		qtx := h.q.WithTx(tx)
		cnt, cErr := qtx.CountUserWhatsAppOptInsSince(r.Context(), sqlcgen.CountUserWhatsAppOptInsSinceParams{
			OrganizationID: orgUUID,
			UserID:         userUUID,
			CreatedAt:      pgtype.Timestamptz{Time: dayAgo, Valid: true},
		})
		if cErr != nil {
			return cErr
		}
		if cnt >= whatsappOptInMaxPerDay {
			rateLimited = true
			return nil
		}
		if lErr := checkTargetLimit(r.Context(), h.limiter, tx, orgUUID); lErr != nil {
			return lErr
		}
		if _, dErr := qtx.CreateNotificationDestination(r.Context(), sqlcgen.CreateNotificationDestinationParams{
			ID:              destUUID,
			OrganizationID:  orgUUID,
			OwnerUserID:     userUUID,
			Channel:         string(port.ChannelWhatsApp),
			Btrim:           "WhatsApp · " + masked,
			ConfigEncrypted: enc,
			AddressHmac:     phoneHMAC,
			Status:          "pending_verification",
			CreatedAt:       pgtype.Timestamptz{Time: now, Valid: true},
		}); dErr != nil {
			return dErr
		}
		_, chErr := qtx.CreateWhatsAppOptInChallenge(r.Context(), sqlcgen.CreateWhatsAppOptInChallengeParams{
			ID:             newPgUUID(),
			OrganizationID: orgUUID,
			UserID:         userUUID,
			DestinationID:  destUUID,
			PhoneHmac:      phoneHMAC,
			CodeHash:       codeHash[:],
			ExpiresAt:      pgtype.Timestamptz{Time: expiresAt, Valid: true},
			CreatedAt:      pgtype.Timestamptz{Time: now, Valid: true},
		})
		return chErr
	})
	if errors.Is(err, ErrTargetLimit) {
		writeTargetLimit(w, r)
		return
	}
	if err != nil {
		httpserver.WriteError(w, r, http.StatusInternalServerError, "INTERNAL_ERROR", "Failed to start WhatsApp opt-in.")
		return
	}
	if rateLimited {
		w.Header().Set("Retry-After", "3600")
		httpserver.WriteError(w, r, http.StatusTooManyRequests, "RATE_LIMIT_EXCEEDED", "Daily WhatsApp verification limit (5/day) reached.")
		return
	}

	senderDigits := strings.TrimPrefix(NormalizeDestinationAddress(port.ChannelWhatsApp, h.whatsappSenderNumber), "+")
	if senderDigits == "" {
		senderDigits = "244000000000"
	}
	waLink := fmt.Sprintf("https://wa.me/%s?text=%s", senderDigits, url.QueryEscape("VIGIA "+code))
	httpserver.WriteJSON(w, http.StatusCreated, api.StartWhatsAppOptInResponse{
		DestinationId: destUUID.String(),
		Code:          code,
		WaLink:        waLink,
		MaskedPhone:   masked,
		ExpiresAt:     expiresAt,
	})
}

// GetWhatsAppOptInStatus handles GET /api/v1/organizations/{orgId}/notifications/whatsapp/opt-in.
func (h *Handler) GetWhatsAppOptInStatus(w http.ResponseWriter, r *http.Request, orgId api.OrgIDPath) {
	_, tid, orgUUID, userUUID, ok := h.authOrg(w, r, orgId, organizations.PermProjectRead)
	if !ok {
		return
	}
	var row sqlcgen.GetLatestUserWhatsAppOptInRow
	var found bool
	err := database.WithTenantTx(r.Context(), h.pool, tid, func(tx pgx.Tx) error {
		var gErr error
		row, gErr = h.q.WithTx(tx).GetLatestUserWhatsAppOptIn(r.Context(), sqlcgen.GetLatestUserWhatsAppOptInParams{
			OrganizationID: orgUUID,
			UserID:         userUUID,
		})
		if errors.Is(gErr, pgx.ErrNoRows) {
			return nil
		}
		if gErr != nil {
			return gErr
		}
		found = true
		return nil
	})
	if err != nil {
		httpserver.WriteError(w, r, http.StatusInternalServerError, "INTERNAL_ERROR", "Failed to fetch WhatsApp opt-in status.")
		return
	}
	if !found {
		httpserver.WriteJSON(w, http.StatusOK, api.WhatsAppOptInStatusResponse{
			Status: api.WhatsAppOptInStatusResponseStatusNone,
		})
		return
	}
	now := h.clk.Now().UTC()
	st := api.WhatsAppOptInStatusResponseStatusPendingVerification
	if row.DestinationStatus == "active" {
		st = api.WhatsAppOptInStatusResponseStatusActive
	} else if !row.ExpiresAt.Time.After(now) || row.Attempts >= 5 {
		st = api.WhatsAppOptInStatusResponseStatusExpired
	}
	destID := row.DestinationID.String()
	destName := row.DestinationName
	attempts := int(row.Attempts)
	exp := row.ExpiresAt.Time.UTC()
	httpserver.WriteJSON(w, http.StatusOK, api.WhatsAppOptInStatusResponse{
		Status:          st,
		DestinationId:   &destID,
		DestinationName: &destName,
		Attempts:        &attempts,
		ExpiresAt:       &exp,
	})
}

// ListNotificationSubscriptions handles GET /api/v1/organizations/{orgId}/notification-subscriptions.
func (h *Handler) ListNotificationSubscriptions(w http.ResponseWriter, r *http.Request, orgId api.OrgIDPath) {
	_, tid, orgUUID, userUUID, ok := h.authOrg(w, r, orgId, organizations.PermProjectRead)
	if !ok {
		return
	}
	var rows []sqlcgen.NotificationSubscription
	err := database.WithTenantTx(r.Context(), h.pool, tid, func(tx pgx.Tx) error {
		var qErr error
		rows, qErr = h.q.WithTx(tx).ListUserNotificationSubscriptions(r.Context(), sqlcgen.ListUserNotificationSubscriptionsParams{
			OrganizationID: orgUUID,
			UserID:         userUUID,
		})
		return qErr
	})
	if err != nil {
		httpserver.WriteError(w, r, http.StatusInternalServerError, "INTERNAL_ERROR", "Failed to list notification preferences.")
		return
	}
	items := make([]api.NotificationSubscriptionResponse, 0, len(rows))
	for _, row := range rows {
		items = append(items, mapSubscriptionResponse(row))
	}
	httpserver.WriteJSON(w, http.StatusOK, api.NotificationSubscriptionListResponse{Items: items})
}

// UpsertNotificationSubscription handles PUT /api/v1/organizations/{orgId}/notification-subscriptions/{destinationId}.
func (h *Handler) UpsertNotificationSubscription(w http.ResponseWriter, r *http.Request, orgId api.OrgIDPath, destinationId api.DestinationIDPath, _ api.UpsertNotificationSubscriptionParams) {
	_, tid, orgUUID, userUUID, ok := h.authOrg(w, r, orgId, organizations.PermProjectRead)
	if !ok {
		return
	}
	destUUID, err := parseUUID(destinationId)
	if err != nil {
		httpserver.WriteError(w, r, http.StatusNotFound, "RESOURCE_NOT_FOUND", "Notification destination not found.")
		return
	}
	var req api.UpsertNotificationSubscriptionRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		httpserver.WriteError(w, r, http.StatusBadRequest, "INVALID_JSON", "Invalid JSON request body.")
		return
	}
	tz := "UTC"
	if req.QuietHoursTz != nil && strings.TrimSpace(*req.QuietHoursTz) != "" {
		if _, lErr := time.LoadLocation(strings.TrimSpace(*req.QuietHoursTz)); lErr != nil {
			httpserver.WriteError(w, r, http.StatusBadRequest, "VALIDATION_FAILED", "Invalid timezone.")
			return
		}
		tz = strings.TrimSpace(*req.QuietHoursTz)
	}
	sev := []string{"warning", "critical"}
	if req.SeverityFilter != nil {
		sev = *req.SeverityFilter
	}
	projFilter := make([]pgtype.UUID, 0)
	if req.ProjectFilter != nil {
		for _, pid := range *req.ProjectFilter {
			u, pErr := parseUUID(pid)
			if pErr != nil {
				httpserver.WriteError(w, r, http.StatusBadRequest, "VALIDATION_FAILED", "Invalid project UUID in projectFilter.")
				return
			}
			projFilter = append(projFilter, u)
		}
	}
	var qStart, qEnd *int16
	if req.QuietHoursStart != nil {
		if *req.QuietHoursStart < 0 || *req.QuietHoursStart > 23 {
			httpserver.WriteError(w, r, http.StatusBadRequest, "VALIDATION_FAILED", "quietHoursStart must be between 0 and 23.")
			return
		}
		v := int16(*req.QuietHoursStart) //nolint:gosec // validated 0..23
		qStart = &v
	}
	if req.QuietHoursEnd != nil {
		if *req.QuietHoursEnd < 0 || *req.QuietHoursEnd > 23 {
			httpserver.WriteError(w, r, http.StatusBadRequest, "VALIDATION_FAILED", "quietHoursEnd must be between 0 and 23.")
			return
		}
		v := int16(*req.QuietHoursEnd) //nolint:gosec // validated 0..23
		qEnd = &v
	}

	now := h.clk.Now().UTC()
	var saved sqlcgen.NotificationSubscription
	var notFound bool
	err = database.WithTenantTx(r.Context(), h.pool, tid, func(tx pgx.Tx) error {
		qtx := h.q.WithTx(tx)
		// Enforce destination ownership: users manage ONLY their own destinations (CTO #66).
		dest, gErr := qtx.GetNotificationDestinationByID(r.Context(), sqlcgen.GetNotificationDestinationByIDParams{
			OrganizationID: orgUUID,
			ID:             destUUID,
		})
		if errors.Is(gErr, pgx.ErrNoRows) || !dest.OwnerUserID.Valid || dest.OwnerUserID != userUUID {
			notFound = true
			return nil
		}
		if gErr != nil {
			return gErr
		}
		var uErr error
		saved, uErr = qtx.UpsertNotificationSubscription(r.Context(), sqlcgen.UpsertNotificationSubscriptionParams{
			ID:              newPgUUID(),
			OrganizationID:  orgUUID,
			UserID:          userUUID,
			DestinationID:   destUUID,
			SeverityFilter:  sev,
			ProjectFilter:   projFilter,
			QuietHoursStart: qStart,
			QuietHoursEnd:   qEnd,
			QuietHoursTz:    tz,
			Enabled:         req.Enabled,
			CreatedAt:       pgtype.Timestamptz{Time: now, Valid: true},
		})
		return uErr
	})
	if err != nil {
		httpserver.WriteError(w, r, http.StatusInternalServerError, "INTERNAL_ERROR", "Failed to save notification preferences.")
		return
	}
	if notFound {
		httpserver.WriteError(w, r, http.StatusNotFound, "RESOURCE_NOT_FOUND", "Notification destination not found.")
		return
	}
	httpserver.WriteJSON(w, http.StatusOK, mapSubscriptionResponse(saved))
}

// ListOrganizationNotifications handles GET /api/v1/organizations/{orgId}/notifications.
func (h *Handler) ListOrganizationNotifications(w http.ResponseWriter, r *http.Request, orgId api.OrgIDPath, params api.ListOrganizationNotificationsParams) {
	_, tid, orgUUID, _, ok := h.authOrg(w, r, orgId, organizations.PermProjectRead)
	if !ok {
		return
	}
	limit := defaultHistoryPageLimit
	if params.Limit != nil && *params.Limit >= 1 && *params.Limit <= maxHistoryPageLimit {
		limit = *params.Limit
	}
	qParams := sqlcgen.ListOrganizationNotificationsParams{
		OrganizationID: orgUUID,
		PageLimit:      int32(limit + 1), //nolint:gosec // bounded <= 101
	}
	if params.Cursor != nil && strings.TrimSpace(*params.Cursor) != "" {
		curTime, curID, err := decodeHistoryCursor(*params.Cursor)
		if err != nil {
			httpserver.WriteError(w, r, http.StatusBadRequest, "VALIDATION_FAILED", "Invalid cursor.")
			return
		}
		qParams.CursorCreatedAt = pgtype.Timestamptz{Time: curTime, Valid: true}
		qParams.CursorID = curID
	}

	var rows []sqlcgen.ListOrganizationNotificationsRow
	err := database.WithTenantTx(r.Context(), h.pool, tid, func(tx pgx.Tx) error {
		var qErr error
		rows, qErr = h.q.WithTx(tx).ListOrganizationNotifications(r.Context(), qParams)
		return qErr
	})
	if err != nil {
		httpserver.WriteError(w, r, http.StatusInternalServerError, "INTERNAL_ERROR", "Failed to list notification history.")
		return
	}

	var nextCursor *string
	if len(rows) > limit {
		rows = rows[:limit]
		last := rows[len(rows)-1]
		c := encodeHistoryCursor(last.CreatedAt.Time.UTC(), last.ID.String())
		nextCursor = &c
	}

	items := make([]api.NotificationHistoryItemResponse, 0, len(rows))
	for _, row := range rows {
		ch := port.Channel(row.Channel)
		receipts := h.deliveryReceipts[ch]
		display := "pendente"
		switch row.Status {
		case "sent":
			// ADR-018 §3.3 & CTO #66: "enviado" vs "entregue" strictly from DeliveryReceipts capability.
			if receipts {
				display = "entregue"
			} else {
				display = "enviado"
			}
		case "failed":
			display = "falhado"
		case "suppressed":
			display = "suprimido"
		}
		var sentAt *time.Time
		if row.SentAt.Valid {
			t := row.SentAt.Time.UTC()
			sentAt = &t
		}
		items = append(items, api.NotificationHistoryItemResponse{
			Id:                        row.ID.String(),
			Channel:                   api.NotificationHistoryItemResponseChannel(row.Channel),
			Provider:                  row.Provider,
			DestinationLabel:          row.DestinationLabel,
			TriggerType:               row.TriggerType,
			Status:                    api.NotificationHistoryItemResponseStatus(row.Status),
			DisplayStatus:             display,
			DeliveryReceiptsSupported: receipts,
			SuppressionReason:         row.SuppressionReason,
			LastErrorCode:             row.LastErrorCode,
			AttemptCount:              int(row.AttemptCount),
			SentAt:                    sentAt,
			CreatedAt:                 row.CreatedAt.Time.UTC(),
		})
	}

	httpserver.WriteJSON(w, http.StatusOK, api.NotificationHistoryPageResponse{
		Items:      items,
		NextCursor: nextCursor,
	})
}

// isManager tells whether the user may handle the integrations of the
// organization. ok is false when it already answered with an error.
func (h *Handler) isManager(w http.ResponseWriter, r *http.Request, tid database.TenantID, actor organizations.Actor) (manager, ok bool) {
	_, err := h.authz.Authorize(r.Context(), tid, actor, organizations.PermProjectUpdate)
	if err != nil && !errors.Is(err, organizations.ErrForbidden) {
		organizations.WriteAuthorizeError(w, r, err)
		return false, false
	}
	return err == nil, true
}

func (h *Handler) authOrg(w http.ResponseWriter, r *http.Request, orgID string, perm organizations.Permission) (organizations.Actor, database.TenantID, pgtype.UUID, pgtype.UUID, bool) {
	actor, ok := organizations.ActorFromRequest(r, h.trustedProxies)
	if !ok {
		httpserver.WriteError(w, r, http.StatusUnauthorized, "UNAUTHENTICATED", "Authentication is required.")
		return organizations.Actor{}, database.TenantID{}, pgtype.UUID{}, pgtype.UUID{}, false
	}
	tid, err := database.ParseTenantID(orgID)
	if err != nil {
		httpserver.WriteError(w, r, http.StatusNotFound, "RESOURCE_NOT_FOUND", "Organization not found.")
		return organizations.Actor{}, database.TenantID{}, pgtype.UUID{}, pgtype.UUID{}, false
	}
	if _, err := h.authz.Authorize(r.Context(), tid, actor, perm); err != nil {
		switch {
		case errors.Is(err, organizations.ErrNotFound):
			httpserver.WriteError(w, r, http.StatusNotFound, "RESOURCE_NOT_FOUND", "Organization not found.")
		case errors.Is(err, organizations.ErrMFASetupRequired):
			httpserver.WriteError(w, r, http.StatusForbidden, "MFA_SETUP_REQUIRED", "MFA is required.")
		case errors.Is(err, organizations.ErrForbidden):
			httpserver.WriteError(w, r, http.StatusForbidden, "FORBIDDEN", "Insufficient permissions.")
		default:
			httpserver.WriteError(w, r, http.StatusInternalServerError, "INTERNAL_ERROR", "Authorization failed.")
		}
		return organizations.Actor{}, database.TenantID{}, pgtype.UUID{}, pgtype.UUID{}, false
	}
	orgUUID, _ := parseUUID(tid.String())
	userUUID, _ := parseUUID(actor.UserID)
	return actor, tid, orgUUID, userUUID, true
}

func mapDestinationFields(id, orgID pgtype.UUID, channel, name, status string, disabledReason *string, createdAt pgtype.Timestamptz) api.NotificationDestinationResponse {
	return api.NotificationDestinationResponse{
		Id:             id.String(),
		OrganizationId: orgID.String(),
		Channel:        api.NotificationDestinationResponseChannel(channel),
		Name:           name,
		Status:         api.NotificationDestinationResponseStatus(status),
		DisabledReason: disabledReason,
		CreatedAt:      createdAt.Time.UTC(),
	}
}

func mapSubscriptionResponse(row sqlcgen.NotificationSubscription) api.NotificationSubscriptionResponse {
	projs := make([]string, 0, len(row.ProjectFilter))
	for _, p := range row.ProjectFilter {
		if p.Valid {
			projs = append(projs, p.String())
		}
	}
	var qStart, qEnd *int
	if row.QuietHoursStart != nil {
		v := int(*row.QuietHoursStart)
		qStart = &v
	}
	if row.QuietHoursEnd != nil {
		v := int(*row.QuietHoursEnd)
		qEnd = &v
	}
	return api.NotificationSubscriptionResponse{
		Id:              row.ID.String(),
		DestinationId:   row.DestinationID.String(),
		SeverityFilter:  row.SeverityFilter,
		ProjectFilter:   projs,
		QuietHoursStart: qStart,
		QuietHoursEnd:   qEnd,
		QuietHoursTz:    row.QuietHoursTz,
		Enabled:         row.Enabled,
	}
}

func generateSixDigitCode() (string, error) {
	n, err := rand.Int(rand.Reader, big.NewInt(1000000))
	if err != nil {
		return "", err
	}
	return fmt.Sprintf("%06d", n.Int64()), nil
}

func encodeHistoryCursor(createdAt time.Time, id string) string {
	raw := createdAt.UTC().Format(time.RFC3339Nano) + "|" + id
	return base64.RawURLEncoding.EncodeToString([]byte(raw))
}

func decodeHistoryCursor(cursor string) (time.Time, pgtype.UUID, error) {
	b, err := base64.RawURLEncoding.DecodeString(strings.TrimSpace(cursor))
	if err != nil {
		return time.Time{}, pgtype.UUID{}, err
	}
	parts := strings.SplitN(string(b), "|", 2)
	if len(parts) != 2 {
		return time.Time{}, pgtype.UUID{}, errors.New("malformed cursor")
	}
	t, err := time.Parse(time.RFC3339Nano, parts[0])
	if err != nil {
		return time.Time{}, pgtype.UUID{}, err
	}
	u, err := parseUUID(parts[1])
	if err != nil {
		return time.Time{}, pgtype.UUID{}, err
	}
	return t.UTC(), u, nil
}
