package notifications

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"math"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/Yhanko/vigia/internal/modules/notifications/port"
	"github.com/Yhanko/vigia/internal/modules/organizations"
	"github.com/Yhanko/vigia/internal/platform/clock"
	"github.com/Yhanko/vigia/internal/platform/crypto"
	"github.com/Yhanko/vigia/internal/platform/database"
	"github.com/Yhanko/vigia/internal/platform/httpserver"
	"github.com/Yhanko/vigia/internal/platform/ratelimit"
	"github.com/Yhanko/vigia/internal/platform/textutil"
)

// NativeIntegrationOperator abstracts Slack and Teams URL validation and test
// delivery without importing providers/* inside internal/modules (ADR-020).
type NativeIntegrationOperator interface {
	ValidateURL(channel port.Channel, rawURL string) error
	SendTest(ctx context.Context, channel port.Channel, dest port.Destination, msg port.OutboundMessage) (port.SendResult, error)
}

// Phase10HandlerConfig wires native Slack and Microsoft Teams destination APIs.
type Phase10HandlerConfig struct {
	Targets        TargetLimiter
	Pool           *pgxpool.Pool
	Authorizer     Authorizer
	Cipher         SecretCipher
	Operator       NativeIntegrationOperator
	Limiter        ratelimit.Limiter
	TrustedProxies []netip.Prefix
	Clock          clock.Clock
	Logger         *slog.Logger
}

// Phase10Handler serves native Slack & Teams destination creation and test
// endpoints under /api/v1 (ADR-023 §2.2).
type Phase10Handler struct {
	targets        TargetLimiter
	pool           *pgxpool.Pool
	authz          Authorizer
	cipher         SecretCipher
	op             NativeIntegrationOperator
	limiter        ratelimit.Limiter
	trustedProxies []netip.Prefix
	clk            clock.Clock
	logger         *slog.Logger
}

// NewPhase10Handler constructs a Phase10Handler.
func NewPhase10Handler(cfg Phase10HandlerConfig) (*Phase10Handler, error) {
	if cfg.Pool == nil {
		return nil, errors.New("notifications phase10: pool is required")
	}
	if cfg.Cipher == nil {
		return nil, errors.New("notifications phase10: cipher is required")
	}
	if cfg.Operator == nil {
		return nil, errors.New("notifications phase10: operator is required")
	}
	clk := cfg.Clock
	if clk == nil {
		clk = clock.System{}
	}
	logger := cfg.Logger
	if logger == nil {
		logger = slog.Default()
	}
	return &Phase10Handler{
		targets:        cfg.Targets,
		pool:           cfg.Pool,
		authz:          cfg.Authorizer,
		cipher:         cfg.Cipher,
		op:             cfg.Operator,
		limiter:        cfg.Limiter,
		trustedProxies: cfg.TrustedProxies,
		clk:            clk,
		logger:         logger,
	}, nil
}

// Mount registers native Slack and Teams endpoints on the authenticated /api/v1 router.
func (h *Phase10Handler) Mount(v1 chi.Router) {
	v1.Post("/organizations/{orgId}/notification-destinations/slack", h.handleCreateSlack)
	v1.Post("/organizations/{orgId}/notification-destinations/teams", h.handleCreateTeams)
	v1.Post("/organizations/{orgId}/notification-destinations/{destId}/test-integration", h.handleTestIntegration)
}

func (h *Phase10Handler) handleCreateSlack(w http.ResponseWriter, r *http.Request) {
	h.handleCreateNative(w, r, port.ChannelSlack, "slack")
}

func (h *Phase10Handler) handleCreateTeams(w http.ResponseWriter, r *http.Request) {
	h.handleCreateNative(w, r, port.ChannelTeams, "teams")
}

func (h *Phase10Handler) handleCreateNative(w http.ResponseWriter, r *http.Request, ch port.Channel, providerName string) {
	actor, tid, ok := authorizeOrg(w, r, h.authz, h.trustedProxies, organizations.PermProjectUpdate)
	if !ok {
		return
	}

	var req struct {
		Name       string `json:"name"`
		WebhookURL string `json:"webhook_url"`
		ChannelTag string `json:"channel_tag,omitempty"`
	}
	if !httpserver.DecodeJSON(w, r, &req) {
		return
	}
	req.Name = strings.TrimSpace(req.Name)
	req.WebhookURL = strings.TrimSpace(req.WebhookURL)
	req.ChannelTag = strings.TrimSpace(req.ChannelTag)
	if req.Name == "" || utf8.RuneCountInString(req.Name) > 120 {
		httpserver.WriteError(w, r, http.StatusBadRequest, "VALIDATION_FAILED", "Name must be 1..120 characters.")
		return
	}
	if err := h.op.ValidateURL(ch, req.WebhookURL); err != nil {
		httpserver.WriteError(w, r, http.StatusBadRequest, "VALIDATION_FAILED", err.Error())
		return
	}

	orgUUID, _ := uuid.Parse(tid.String())
	destID, err := uuid.NewV7()
	if err != nil {
		httpserver.WriteError(w, r, http.StatusInternalServerError, "INTERNAL_ERROR", "Failed to generate destination ID.")
		return
	}
	cfgPayload, _ := json.Marshal(map[string]string{
		"webhook_url": req.WebhookURL,
		"channel_tag": req.ChannelTag,
	})
	enc, err := h.cipher.Encrypt(crypto.Scope{
		OwnerType: "org",
		OwnerID:   orgUUID.String(),
		Table:     "notification_destinations",
		Column:    "config_encrypted",
		RecordID:  destID.String(),
	}, cfgPayload)
	if err != nil {
		httpserver.WriteError(w, r, http.StatusInternalServerError, "INTERNAL_ERROR", "Failed to encrypt integration configuration.")
		return
	}

	label := req.Name
	if req.ChannelTag != "" {
		label = req.Name + " (" + req.ChannelTag + ")"
	}
	label = textutil.Truncate(label, 4*160) // 160 characters

	var ownerPtr *uuid.UUID
	if uid, pErr := uuid.Parse(actor.UserID); pErr == nil {
		ownerPtr = &uid
	}

	err = database.WithTenantTx(r.Context(), h.pool, tid, func(tx pgx.Tx) error {
		if lErr := checkTargetLimit(r.Context(), h.targets, tx, pgtype.UUID{Bytes: orgUUID, Valid: true}); lErr != nil {
			return lErr
		}
		_, qErr := tx.Exec(r.Context(), `
			INSERT INTO notification_destinations (
				id, organization_id, owner_user_id, channel, name,
				config_encrypted, status
			) VALUES ($1, $2, $3, $4, $5, $6, 'active')
		`, destID, orgUUID, ownerPtr, string(ch), label, enc)
		if qErr != nil {
			return qErr
		}
		return auditDestinationTx(r.Context(), tx, tid, actor, "notification_destination.created", destID.String(), map[string]any{"channel": string(ch), "name": label})
	})
	if err != nil {
		if errors.Is(err, ErrTargetLimit) {
			writeTargetLimit(w, r)
			return
		}
		h.logger.Error("create native integration destination failed", "channel", string(ch), "error", err)
		httpserver.WriteError(w, r, http.StatusInternalServerError, "INTERNAL_ERROR", "Failed to create notification destination.")
		return
	}

	// NEVER return webhook_url (it is a bearer secret).
	httpserver.WriteJSON(w, http.StatusCreated, map[string]any{
		"id":          destID.String(),
		"channel":     string(ch),
		"provider":    providerName,
		"label":       label,
		"enabled":     true,
		"has_webhook": true,
	})
}

func (h *Phase10Handler) handleTestIntegration(w http.ResponseWriter, r *http.Request) {
	_, tid, ok := authorizeOrg(w, r, h.authz, h.trustedProxies, organizations.PermProjectUpdate)
	if !ok {
		return
	}
	destID, err := uuid.Parse(chi.URLParam(r, "destId"))
	if err != nil {
		httpserver.WriteError(w, r, http.StatusBadRequest, "VALIDATION_FAILED", "Invalid destination ID.")
		return
	}
	if h.limiter != nil {
		res, lErr := h.limiter.Allow(r.Context(), "notif:native_test:"+destID.String(), webhookTestRateLimit, webhookRateLimitWindow)
		if lErr != nil {
			w.Header().Set("Retry-After", "5")
			httpserver.WriteError(w, r, http.StatusServiceUnavailable, "SERVICE_UNAVAILABLE", "Rate limiter unavailable.")
			return
		}
		if !res.Allowed {
			retrySec := max(1, int(math.Ceil(res.RetryAfter.Seconds())))
			w.Header().Set("Retry-After", strconv.Itoa(retrySec))
			httpserver.WriteError(w, r, http.StatusTooManyRequests, "RATE_LIMIT_EXCEEDED", "Too many test notifications for this destination.")
			return
		}
	}

	orgUUID, _ := uuid.Parse(tid.String())
	var (
		channel string
		label   string
		encCfg  []byte
	)
	err = database.WithTenantTx(r.Context(), h.pool, tid, func(tx pgx.Tx) error {
		return tx.QueryRow(r.Context(), `
			SELECT channel, name, config_encrypted
			FROM notification_destinations
			WHERE organization_id = $1 AND id = $2 AND channel IN ('slack', 'teams')
		`, orgUUID, destID).Scan(&channel, &label, &encCfg)
	})
	if errors.Is(err, pgx.ErrNoRows) {
		httpserver.WriteError(w, r, http.StatusNotFound, "RESOURCE_NOT_FOUND", "Integration destination not found.")
		return
	}
	if err != nil {
		httpserver.WriteError(w, r, http.StatusInternalServerError, "INTERNAL_ERROR", "Failed to load integration destination.")
		return
	}

	plain, err := h.cipher.Decrypt(crypto.Scope{
		OwnerType: "org",
		OwnerID:   orgUUID.String(),
		Table:     "notification_destinations",
		Column:    "config_encrypted",
		RecordID:  destID.String(),
	}, encCfg)
	if err != nil {
		httpserver.WriteError(w, r, http.StatusInternalServerError, "INTERNAL_ERROR", "Failed to decrypt integration configuration.")
		return
	}

	ch := port.Channel(channel)
	_, err = h.op.SendTest(r.Context(), ch, port.Destination{
		Channel:       ch,
		DestinationID: destID.String(),
		Address:       string(plain),
		Label:         label,
	}, port.OutboundMessage{
		IdempotencyKey: "test-" + destID.String() + "-" + strconv.FormatInt(h.clk.Now().Unix(), 10),
		Subject:        "Vigia — Teste de integração " + strings.ToUpper(channel),
		TextBody:       "Esta é uma notificação de teste enviada pelo Vigia para confirmar que a integração está operacional.",
		TriggeredAt:    h.clk.Now().UTC(),
		Metadata: map[string]string{
			"severity": "info",
		},
	})
	if err != nil {
		httpserver.WriteError(w, r, http.StatusBadGateway, "UPSTREAM_UNAVAILABLE", "Failed to deliver test notification to external integration.")
		return
	}
	httpserver.WriteJSON(w, http.StatusOK, map[string]any{"delivered": true})
}
