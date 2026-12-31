package notifications

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"math"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/Yhanko/vigia/internal/modules/identity"
	"github.com/Yhanko/vigia/internal/modules/notifications/port"
	"github.com/Yhanko/vigia/internal/modules/organizations"
	"github.com/Yhanko/vigia/internal/platform/clock"
	"github.com/Yhanko/vigia/internal/platform/crypto"
	"github.com/Yhanko/vigia/internal/platform/database"
	"github.com/Yhanko/vigia/internal/platform/httpserver"
	"github.com/Yhanko/vigia/internal/platform/ratelimit"
	"github.com/Yhanko/vigia/internal/platform/ssrf"
	"github.com/Yhanko/vigia/internal/platform/textutil"
)

const (
	webhookDestScopeEntity = "notification_destination"
	webhookVerifyRateLimit = 10 // max verify/test calls per destination per minute
	webhookTestRateLimit   = 10
	webhookRateLimitWindow = time.Minute

	// PreviousSecretLifetime is how long the previous secret of a webhook signs
	// next to the new one, so that the receiver can change it without failures.
	PreviousSecretLifetime = 24 * time.Hour
)

// WebhookConfig mirrors the encrypted JSON stored for webhook destinations.
type WebhookConfig struct {
	URL            string `json:"url"`
	SigningKey     string `json:"signing_key"`
	PrevSigningKey string `json:"prev_signing_key,omitempty"`
	// PrevKeyExpiresAt is when the previous key stops signing.
	PrevKeyExpiresAt time.Time `json:"prev_key_expires_at,omitzero"`
}

// WebPushSubscription mirrors the encrypted JSON stored for Web Push destinations.
type WebPushSubscription struct {
	Endpoint string `json:"endpoint"`
	Keys     struct {
		P256dh string `json:"p256dh"`
		Auth   string `json:"auth"`
	} `json:"keys"`
}

// WebhookOperator abstracts SSRF-hardened Challenge-Echo verification, signing
// secret generation, and test delivery without importing providers/* (ADR-020).
type WebhookOperator interface {
	GenerateSecret() (string, error)
	VerifyChallenge(ctx context.Context, cfg WebhookConfig) error
	SendTest(ctx context.Context, dest port.Destination, msg port.OutboundMessage) (port.SendResult, error)
}

// Phase5HandlerConfig wires Phase 5 Webhook & Web Push HTTP endpoints.
type Phase5HandlerConfig struct {
	Targets        TargetLimiter
	Pool           *pgxpool.Pool
	Authorizer     Authorizer
	Cipher         SecretCipher
	WebhookOp      WebhookOperator
	Limiter        ratelimit.Limiter
	VAPIDPublicKey string
	RequireHTTPS   bool
	TrustedProxies []netip.Prefix
	Clock          clock.Clock
	Logger         *slog.Logger
}

// Phase5Handler serves Phase 5 Webhook and Web Push endpoints inside /api/v1.
type Phase5Handler struct {
	targets        TargetLimiter
	pool           *pgxpool.Pool
	authz          Authorizer
	cipher         SecretCipher
	webhookOp      WebhookOperator
	limiter        ratelimit.Limiter
	vapidPublicKey string
	requireHTTPS   bool
	trustedProxies []netip.Prefix
	clk            clock.Clock
	logger         *slog.Logger
}

// NewPhase5Handler constructs a Phase5Handler.
func NewPhase5Handler(cfg Phase5HandlerConfig) (*Phase5Handler, error) {
	if cfg.Pool == nil {
		return nil, errors.New("notifications phase5: pool is required")
	}
	if cfg.Cipher == nil {
		return nil, errors.New("notifications phase5: cipher is required")
	}
	clk := cfg.Clock
	if clk == nil {
		clk = clock.System{}
	}
	logger := cfg.Logger
	if logger == nil {
		logger = slog.Default()
	}
	return &Phase5Handler{
		targets:        cfg.Targets,
		pool:           cfg.Pool,
		authz:          cfg.Authorizer,
		cipher:         cfg.Cipher,
		webhookOp:      cfg.WebhookOp,
		limiter:        cfg.Limiter,
		vapidPublicKey: strings.TrimSpace(cfg.VAPIDPublicKey),
		requireHTTPS:   cfg.RequireHTTPS,
		trustedProxies: cfg.TrustedProxies,
		clk:            clk,
		logger:         logger,
	}, nil
}

// Mount registers Phase 5 webhook and Web Push routes on the authenticated /api/v1 router.
func (h *Phase5Handler) Mount(v1 chi.Router) {
	v1.Post("/organizations/{orgId}/notification-destinations/webhook", h.handleCreateWebhookDestination)
	v1.Post("/organizations/{orgId}/notification-destinations/{destinationId}/verify", h.handleVerifyWebhookDestination)
	v1.Post("/organizations/{orgId}/notification-destinations/{destinationId}/test", h.handleTestWebhookDestination)
	v1.Post("/organizations/{orgId}/notification-destinations/{destinationId}/rotate-secret", h.handleRotateWebhookSecret)

	v1.Get("/webpush/vapid-public-key", h.handleGetVAPIDPublicKey)
	v1.Post("/organizations/{orgId}/webpush/subscriptions", h.handleCreateWebPushSubscription)
	v1.Delete("/organizations/{orgId}/webpush/subscriptions/{destinationId}", h.handleDeleteWebPushSubscription)
}

func (h *Phase5Handler) actorAndTenant(w http.ResponseWriter, r *http.Request, perm organizations.Permission) (organizations.Actor, database.TenantID, bool) {
	return authorizeOrg(w, r, h.authz, h.trustedProxies, perm)
}

func authorizeOrg(w http.ResponseWriter, r *http.Request, authz Authorizer, proxies []netip.Prefix, perm organizations.Permission) (organizations.Actor, database.TenantID, bool) {
	actor, tid, ok := organizations.ActorAndTenant(w, r, chi.URLParam(r, "orgId"), proxies)
	if !ok {
		return organizations.Actor{}, database.TenantID{}, false
	}
	if authz != nil {
		if _, err := authz.Authorize(r.Context(), tid, actor, perm); err != nil {
			organizations.WriteAuthorizeError(w, r, err)
			return organizations.Actor{}, database.TenantID{}, false
		}
	}
	return actor, tid, true
}

func (h *Phase5Handler) checkDestRateLimit(w http.ResponseWriter, r *http.Request, action, orgID, destID string, limit int) bool {
	if h.limiter == nil {
		return true
	}
	res, err := h.limiter.Allow(r.Context(), "notif:"+action+":"+orgID+":"+destID, limit, webhookRateLimitWindow)
	if err != nil {
		w.Header().Set("Retry-After", "5")
		httpserver.WriteError(w, r, http.StatusServiceUnavailable, "SERVICE_UNAVAILABLE", "Rate limiter unavailable.")
		return false
	}
	if !res.Allowed {
		retrySec := max(1, int(math.Ceil(res.RetryAfter.Seconds())))
		w.Header().Set("Retry-After", strconv.Itoa(retrySec))
		httpserver.WriteError(w, r, http.StatusTooManyRequests, "RATE_LIMIT_EXCEEDED", "Too many requests for this destination.")
		return false
	}
	return true
}

func (h *Phase5Handler) handleCreateWebhookDestination(w http.ResponseWriter, r *http.Request) {
	actor, tid, ok := h.actorAndTenant(w, r, organizations.PermProjectUpdate)
	if !ok {
		return
	}
	if h.webhookOp == nil {
		httpserver.WriteError(w, r, http.StatusServiceUnavailable, "SERVICE_UNAVAILABLE", "Webhook delivery is not configured.")
		return
	}
	var req struct {
		Name string `json:"name"`
		URL  string `json:"url"`
	}
	if !httpserver.DecodeJSON(w, r, &req) {
		return
	}
	req.Name = strings.TrimSpace(req.Name)
	req.URL = strings.TrimSpace(req.URL)
	if req.Name == "" || utf8.RuneCountInString(req.Name) > 120 {
		httpserver.WriteError(w, r, http.StatusBadRequest, "VALIDATION_FAILED", "Name must be 1..120 characters.")
		return
	}
	if h.requireHTTPS {
		if _, _, _, err := ssrf.ValidateURL(req.URL, ssrf.URLOptions{RequireHTTPS: true, AllowedPorts: map[uint16]struct{}{443: {}}}); err != nil {
			httpserver.WriteError(w, r, http.StatusBadRequest, "VALIDATION_FAILED", "Webhook URL must be a valid public HTTPS URL.")
			return
		}
	} else {
		u, err := url.Parse(req.URL)
		if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
			httpserver.WriteError(w, r, http.StatusBadRequest, "VALIDATION_FAILED", "Invalid webhook URL.")
			return
		}
	}

	secret, err := h.webhookOp.GenerateSecret()
	if err != nil {
		httpserver.WriteError(w, r, http.StatusInternalServerError, "INTERNAL_ERROR", "Failed to generate signing secret.")
		return
	}
	destID, err := uuid.NewV7()
	if err != nil {
		httpserver.WriteError(w, r, http.StatusInternalServerError, "INTERNAL_ERROR", "Failed to allocate destination ID.")
		return
	}
	cfgBytes, err := json.Marshal(WebhookConfig{URL: req.URL, SigningKey: secret})
	if err != nil {
		httpserver.WriteError(w, r, http.StatusInternalServerError, "INTERNAL_ERROR", "Failed to encode webhook config.")
		return
	}
	enc, err := h.cipher.Encrypt(destConfigScope(tid.String(), destID.String()), cfgBytes)
	if err != nil {
		httpserver.WriteError(w, r, http.StatusInternalServerError, "INTERNAL_ERROR", "Failed to encrypt webhook config.")
		return
	}
	ownerUUID, _ := uuid.Parse(actor.UserID)
	var ownerPtr *uuid.UUID
	if ownerUUID != uuid.Nil {
		ownerPtr = &ownerUUID
	}

	if err := database.WithTenantTx(r.Context(), h.pool, tid, func(tx pgx.Tx) error {
		if lErr := checkTargetLimit(r.Context(), h.targets, tx, pgtype.UUID{Bytes: uuid.MustParse(tid.String()), Valid: true}); lErr != nil {
			return lErr
		}
		_, iErr := tx.Exec(r.Context(), `
			INSERT INTO notification_destinations (id, organization_id, owner_user_id, channel, name, config_encrypted, status)
			VALUES ($1, $2, $3, 'webhook', $4, $5, 'pending_verification')
		`, destID, tid.String(), ownerPtr, req.Name, enc)
		if iErr != nil {
			return iErr
		}
		return auditDestinationTx(r.Context(), tx, tid, actor, "notification_destination.created", destID.String(), map[string]any{"channel": "webhook", "name": req.Name})
	}); err != nil {
		if errors.Is(err, ErrTargetLimit) {
			writeTargetLimit(w, r)
			return
		}
		httpserver.WriteError(w, r, http.StatusInternalServerError, "INTERNAL_ERROR", "Failed to persist webhook destination.")
		return
	}

	// Signing secret is returned ONCE on creation and NEVER returned again.
	httpserver.WriteJSON(w, http.StatusCreated, map[string]any{
		"id":             destID.String(),
		"channel":        "webhook",
		"name":           req.Name,
		"status":         "pending_verification",
		"signing_secret": secret,
	})
}

func (h *Phase5Handler) handleVerifyWebhookDestination(w http.ResponseWriter, r *http.Request) {
	actor, tid, ok := h.actorAndTenant(w, r, organizations.PermProjectUpdate)
	if !ok {
		return
	}
	if h.webhookOp == nil {
		httpserver.WriteError(w, r, http.StatusServiceUnavailable, "SERVICE_UNAVAILABLE", "Webhook delivery is not configured.")
		return
	}
	destID, err := uuid.Parse(chi.URLParam(r, "destinationId"))
	if err != nil {
		httpserver.WriteError(w, r, http.StatusBadRequest, "VALIDATION_FAILED", "Invalid destinationId.")
		return
	}
	if !h.checkDestRateLimit(w, r, "webhook-verify", tid.String(), destID.String(), webhookVerifyRateLimit) {
		return
	}

	cfg, found, err := h.loadWebhookConfig(r.Context(), tid, destID)
	if err != nil {
		httpserver.WriteError(w, r, http.StatusInternalServerError, "INTERNAL_ERROR", "Failed to load webhook destination.")
		return
	}
	if !found {
		httpserver.WriteError(w, r, http.StatusNotFound, "RESOURCE_NOT_FOUND", "Webhook destination not found.")
		return
	}

	if err := h.webhookOp.VerifyChallenge(r.Context(), cfg); err != nil {
		httpserver.WriteError(w, r, http.StatusUnprocessableEntity, "WEBHOOK_VERIFICATION_FAILED", "Webhook challenge-echo verification failed.")
		return
	}

	if err := database.WithTenantTx(r.Context(), h.pool, tid, func(tx pgx.Tx) error {
		tag, uErr := tx.Exec(r.Context(), `
			UPDATE notification_destinations
			SET status = 'active', disabled_reason = NULL, updated_at = now()
			WHERE organization_id = $1 AND id = $2 AND channel = 'webhook'
		`, tid.String(), destID)
		if uErr != nil {
			return uErr
		}
		if tag.RowsAffected() == 0 {
			return pgx.ErrNoRows
		}
		return auditDestinationTx(r.Context(), tx, tid, actor, "notification_destination.verified", destID.String(), map[string]any{"channel": "webhook"})
	}); err != nil {
		httpserver.WriteError(w, r, http.StatusInternalServerError, "INTERNAL_ERROR", "Failed to activate webhook destination.")
		return
	}
	httpserver.WriteJSON(w, http.StatusOK, map[string]any{"id": destID.String(), "status": "active", "verified": true})
}

func (h *Phase5Handler) handleTestWebhookDestination(w http.ResponseWriter, r *http.Request) {
	_, tid, ok := h.actorAndTenant(w, r, organizations.PermProjectUpdate)
	if !ok {
		return
	}
	if h.webhookOp == nil {
		httpserver.WriteError(w, r, http.StatusServiceUnavailable, "SERVICE_UNAVAILABLE", "Webhook delivery is not configured.")
		return
	}
	destID, err := uuid.Parse(chi.URLParam(r, "destinationId"))
	if err != nil {
		httpserver.WriteError(w, r, http.StatusBadRequest, "VALIDATION_FAILED", "Invalid destinationId.")
		return
	}
	if !h.checkDestRateLimit(w, r, "webhook-test", tid.String(), destID.String(), webhookTestRateLimit) {
		return
	}

	cfg, found, err := h.loadWebhookConfig(r.Context(), tid, destID)
	if err != nil {
		httpserver.WriteError(w, r, http.StatusInternalServerError, "INTERNAL_ERROR", "Failed to load webhook destination.")
		return
	}
	if !found {
		httpserver.WriteError(w, r, http.StatusNotFound, "RESOURCE_NOT_FOUND", "Webhook destination not found.")
		return
	}

	cfgJSON, _ := json.Marshal(cfg)
	evID, _ := uuid.NewV7()
	res, err := h.webhookOp.SendTest(r.Context(), port.Destination{
		Channel:       port.ChannelWebhook,
		DestinationID: destID.String(),
		Address:       string(cfgJSON),
	}, port.OutboundMessage{
		IdempotencyKey: "test_" + evID.String(),
		TemplateID:     "webhook_test",
		Subject:        "Vigia Webhook Test",
		TextBody:       "Esta é uma notificação de teste enviada pelo Vigia.",
		TriggeredAt:    h.clk.Now().UTC(),
		Metadata:       map[string]string{"test": "true"},
	})
	if err != nil {
		httpserver.WriteError(w, r, http.StatusBadGateway, "UPSTREAM_UNAVAILABLE", "Test webhook delivery failed.")
		return
	}
	httpserver.WriteJSON(w, http.StatusOK, map[string]any{"sent": true, "event_id": res.ProviderMessageID})
}

func (h *Phase5Handler) handleRotateWebhookSecret(w http.ResponseWriter, r *http.Request) {
	actor, tid, ok := h.actorAndTenant(w, r, organizations.PermProjectUpdate)
	if !ok {
		return
	}
	now := h.clk.Now().UTC()
	if actor.LastAuthAt.IsZero() || now.Sub(actor.LastAuthAt) > organizations.ReauthWindow {
		httpserver.WriteError(w, r, http.StatusUnauthorized, "REAUTH_REQUIRED", "Recent authentication is required for this operation.")
		return
	}
	if h.webhookOp == nil {
		httpserver.WriteError(w, r, http.StatusServiceUnavailable, "SERVICE_UNAVAILABLE", "Webhook delivery is not configured.")
		return
	}
	destID, err := uuid.Parse(chi.URLParam(r, "destinationId"))
	if err != nil {
		httpserver.WriteError(w, r, http.StatusBadRequest, "VALIDATION_FAILED", "Invalid destinationId.")
		return
	}
	newSecret, err := h.webhookOp.GenerateSecret()
	if err != nil {
		httpserver.WriteError(w, r, http.StatusInternalServerError, "INTERNAL_ERROR", "Failed to generate new signing secret.")
		return
	}
	expires := now.Add(PreviousSecretLifetime)
	// One transaction with the row locked: of two rotations at once, neither
	// secret may be lost.
	err = database.WithTenantTx(r.Context(), h.pool, tid, func(tx pgx.Tx) error {
		cfg, err := h.webhookConfigTx(r.Context(), tx, tid, destID, " FOR UPDATE")
		if err != nil {
			return err
		}
		plain, err := json.Marshal(WebhookConfig{URL: cfg.URL, SigningKey: newSecret, PrevSigningKey: cfg.SigningKey, PrevKeyExpiresAt: expires})
		if err != nil {
			return err
		}
		enc, err := h.cipher.Encrypt(destConfigScope(tid.String(), destID.String()), plain)
		if err != nil {
			return err
		}
		if _, err := tx.Exec(r.Context(), `
			UPDATE notification_destinations SET config_encrypted = $3, updated_at = now()
			WHERE organization_id = $1 AND id = $2 AND channel = 'webhook'
		`, tid.String(), destID, enc); err != nil {
			return err
		}
		return auditDestinationTx(r.Context(), tx, tid, actor, "notification_destination.secret_rotated", destID.String(),
			map[string]any{"channel": "webhook", "previous_secret_expires_at": expires})
	})
	if errors.Is(err, pgx.ErrNoRows) {
		httpserver.WriteError(w, r, http.StatusNotFound, "RESOURCE_NOT_FOUND", "Webhook destination not found.")
		return
	}
	if err != nil {
		httpserver.WriteError(w, r, http.StatusInternalServerError, "INTERNAL_ERROR", "Failed to save rotated secret.")
		return
	}
	httpserver.WriteJSON(w, http.StatusOK, map[string]any{
		"id":                         destID.String(),
		"signing_secret":             newSecret,
		"previous_secret_expires_at": expires,
	})
}

func (h *Phase5Handler) loadWebhookConfig(ctx context.Context, tid database.TenantID, destID uuid.UUID) (cfg WebhookConfig, found bool, err error) {
	err = database.WithTenantTx(ctx, h.pool, tid, func(tx pgx.Tx) (err error) {
		cfg, err = h.webhookConfigTx(ctx, tx, tid, destID, "")
		return err
	})
	if errors.Is(err, pgx.ErrNoRows) {
		return WebhookConfig{}, false, nil
	}
	return cfg, err == nil, err
}

// webhookConfigTx returns pgx.ErrNoRows when the organization has no such webhook.
func (h *Phase5Handler) webhookConfigTx(ctx context.Context, tx pgx.Tx, tid database.TenantID, destID uuid.UUID, lock string) (cfg WebhookConfig, err error) {
	var enc []byte
	if err := tx.QueryRow(ctx, `
		SELECT config_encrypted FROM notification_destinations
		WHERE organization_id = $1 AND id = $2 AND channel = 'webhook'`+lock, tid.String(), destID).Scan(&enc); err != nil {
		return cfg, err
	}
	plain, err := h.cipher.Decrypt(destConfigScope(tid.String(), destID.String()), enc)
	if err != nil {
		return cfg, err
	}
	return cfg, json.Unmarshal(plain, &cfg)
}

func (h *Phase5Handler) handleGetVAPIDPublicKey(w http.ResponseWriter, r *http.Request) {
	if _, ok := identity.ActiveSessionFromContext(r.Context()); !ok {
		httpserver.WriteError(w, r, http.StatusUnauthorized, "UNAUTHENTICATED", "Authentication is required.")
		return
	}
	if h.vapidPublicKey == "" {
		httpserver.WriteError(w, r, http.StatusServiceUnavailable, "WEBPUSH_NOT_CONFIGURED", "Web Push VAPID key is not configured.")
		return
	}
	httpserver.WriteJSON(w, http.StatusOK, map[string]string{"public_key": h.vapidPublicKey})
}

func (h *Phase5Handler) handleCreateWebPushSubscription(w http.ResponseWriter, r *http.Request) {
	actor, tid, ok := h.actorAndTenant(w, r, organizations.PermProjectRead)
	if !ok {
		return
	}
	var req struct {
		Name     string `json:"name"`
		Endpoint string `json:"endpoint"`
		Keys     struct {
			P256dh string `json:"p256dh"`
			Auth   string `json:"auth"`
		} `json:"keys"`
	}
	if !httpserver.DecodeJSON(w, r, &req) {
		return
	}
	req.Endpoint = strings.TrimSpace(req.Endpoint)
	if req.Endpoint == "" || strings.TrimSpace(req.Keys.P256dh) == "" || strings.TrimSpace(req.Keys.Auth) == "" {
		httpserver.WriteError(w, r, http.StatusBadRequest, "VALIDATION_FAILED", "endpoint, keys.p256dh, and keys.auth are required.")
		return
	}
	if h.requireHTTPS {
		if _, _, _, err := ssrf.ValidateURL(req.Endpoint, ssrf.URLOptions{RequireHTTPS: true, AllowedPorts: map[uint16]struct{}{443: {}}}); err != nil {
			httpserver.WriteError(w, r, http.StatusBadRequest, "VALIDATION_FAILED", "Web Push endpoint must be a valid public HTTPS URL.")
			return
		}
	}
	name := strings.TrimSpace(req.Name)
	if name == "" {
		name = "Browser Push"
	}
	name = textutil.Truncate(name, 120)

	destID, err := uuid.NewV7()
	if err != nil {
		httpserver.WriteError(w, r, http.StatusInternalServerError, "INTERNAL_ERROR", "Failed to allocate subscription ID.")
		return
	}
	sub := WebPushSubscription{Endpoint: req.Endpoint}
	sub.Keys.P256dh = strings.TrimSpace(req.Keys.P256dh)
	sub.Keys.Auth = strings.TrimSpace(req.Keys.Auth)
	plain, _ := json.Marshal(sub)
	enc, err := h.cipher.Encrypt(destConfigScope(tid.String(), destID.String()), plain)
	if err != nil {
		httpserver.WriteError(w, r, http.StatusInternalServerError, "INTERNAL_ERROR", "Failed to encrypt Web Push subscription.")
		return
	}
	ownerUUID, _ := uuid.Parse(actor.UserID)

	if err := database.WithTenantTx(r.Context(), h.pool, tid, func(tx pgx.Tx) error {
		if lErr := checkTargetLimit(r.Context(), h.targets, tx, pgtype.UUID{Bytes: uuid.MustParse(tid.String()), Valid: true}); lErr != nil {
			return lErr
		}
		_, iErr := tx.Exec(r.Context(), `
			INSERT INTO notification_destinations (id, organization_id, owner_user_id, channel, name, config_encrypted, status)
			VALUES ($1, $2, $3, 'webpush', $4, $5, 'active')
		`, destID, tid.String(), ownerUUID, name, enc)
		if iErr != nil {
			return iErr
		}
		return auditDestinationTx(r.Context(), tx, tid, actor, "notification_destination.created", destID.String(), map[string]any{"channel": "webpush", "name": name})
	}); err != nil {
		if errors.Is(err, ErrTargetLimit) {
			writeTargetLimit(w, r)
			return
		}
		httpserver.WriteError(w, r, http.StatusInternalServerError, "INTERNAL_ERROR", "Failed to store Web Push subscription.")
		return
	}
	httpserver.WriteJSON(w, http.StatusCreated, map[string]any{
		"id":      destID.String(),
		"channel": "webpush",
		"name":    name,
		"status":  "active",
	})
}

func (h *Phase5Handler) handleDeleteWebPushSubscription(w http.ResponseWriter, r *http.Request) {
	actor, tid, ok := h.actorAndTenant(w, r, organizations.PermProjectRead)
	if !ok {
		return
	}
	destID, err := uuid.Parse(chi.URLParam(r, "destinationId"))
	if err != nil {
		httpserver.WriteError(w, r, http.StatusBadRequest, "VALIDATION_FAILED", "Invalid destinationId.")
		return
	}
	var deleted bool
	err = database.WithTenantTx(r.Context(), h.pool, tid, func(tx pgx.Tx) error {
		tag, dErr := tx.Exec(r.Context(), `
			DELETE FROM notification_destinations
			WHERE organization_id = $1 AND id = $2 AND owner_user_id = $3 AND channel = 'webpush'
		`, tid.String(), destID, actor.UserID)
		if dErr != nil {
			return dErr
		}
		if deleted = tag.RowsAffected() > 0; !deleted {
			return nil
		}
		return auditDestinationTx(r.Context(), tx, tid, actor, "notification_destination.deleted", destID.String(), map[string]any{"channel": "webpush"})
	})
	if err != nil {
		httpserver.WriteError(w, r, http.StatusInternalServerError, "INTERNAL_ERROR", "Failed to remove Web Push subscription.")
		return
	}
	if !deleted {
		httpserver.WriteError(w, r, http.StatusNotFound, "RESOURCE_NOT_FOUND", "Subscription not found.")
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func destConfigScope(orgID, destID string) crypto.Scope {
	return crypto.Scope{
		OwnerType: "org",
		OwnerID:   orgID,
		Table:     "notification_destinations",
		Column:    "config_encrypted",
		RecordID:  destID,
	}
}
