package notifications

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/Yhanko/vigia/internal/modules/notifications/port"
	"github.com/Yhanko/vigia/internal/modules/organizations"
	"github.com/Yhanko/vigia/internal/platform/clock"
	"github.com/Yhanko/vigia/internal/platform/crypto"
	"github.com/Yhanko/vigia/internal/platform/database"
	"github.com/Yhanko/vigia/internal/platform/database/sqlcgen"
	"github.com/Yhanko/vigia/internal/platform/httpserver"
	"github.com/Yhanko/vigia/internal/platform/ratelimit"
)

const (
	telegramLinkTokenTTL = 10 * time.Minute // business-defaults.md §2
	inboundMaxBodyBytes  = 256 * 1024       // 256 KiB (ADR-018 §3.5, ADR-019 §3.4)
	inboundRatePerMin    = 120              // business-defaults.md §4
)

// InboundHTTPHandler wraps any provider's port.InboundHandler with uniform
// security controls (per-IP rate limiting, bounded body read, signature/secret
// verification via handler.Verify) and processes the normalized port.InboundEvent
// list in the domain without ever parsing provider-specific JSON (ADR-020 §3.2, §3.6).
type InboundHTTPHandler struct {
	handler        port.InboundHandler
	pool           *pgxpool.Pool
	q              *sqlcgen.Queries
	cipher         SecretCipher
	limiter        ratelimit.Limiter
	trustedProxies []netip.Prefix
	clk            clock.Clock
	logger         *slog.Logger
}

// InboundHTTPConfig configures InboundHTTPHandler.
type InboundHTTPConfig struct {
	Handler        port.InboundHandler
	Pool           *pgxpool.Pool
	Cipher         SecretCipher
	Limiter        ratelimit.Limiter
	TrustedProxies []netip.Prefix
	Clock          clock.Clock
	Logger         *slog.Logger
}

// NewInboundHTTPHandler constructs a domain webhook HTTP handler for any port.InboundHandler.
func NewInboundHTTPHandler(cfg InboundHTTPConfig) (*InboundHTTPHandler, error) {
	if cfg.Handler == nil {
		return nil, errors.New("notifications: inbound handler is required")
	}
	if cfg.Pool == nil {
		return nil, errors.New("notifications: pgx pool is required")
	}
	clk := cfg.Clock
	if clk == nil {
		clk = clock.System{}
	}
	logger := cfg.Logger
	if logger == nil {
		logger = slog.Default()
	}
	return &InboundHTTPHandler{
		handler:        cfg.Handler,
		pool:           cfg.Pool,
		q:              sqlcgen.New(cfg.Pool),
		cipher:         cfg.Cipher,
		limiter:        cfg.Limiter,
		trustedProxies: cfg.TrustedProxies,
		clk:            clk,
		logger:         logger,
	}, nil
}

// Route returns the provider-namespaced webhook route (e.g. /integrations/telegram/botapi/webhook).
func (h *InboundHTTPHandler) Route() string { return h.handler.Route() }

// ServeHTTP verifies, parses, and processes provider inbound events.
func (h *InboundHTTPHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	// 1. Per-IP rate limit (120 req/min per business-defaults.md §4).
	if h.limiter != nil {
		clientIP := httpserver.ClientIP(r, h.trustedProxies)
		key := fmt.Sprintf("wh:%s:%s:%s", h.handler.Channel(), h.handler.Provider(), clientIP)
		res, lErr := h.limiter.Allow(r.Context(), key, inboundRatePerMin, time.Minute)
		if lErr == nil && !res.Allowed {
			w.Header().Set("Retry-After", strconv.Itoa(max(1, int(res.RetryAfter.Seconds()))))
			httpserver.WriteError(w, r, http.StatusTooManyRequests, "RATE_LIMITED", "Too many webhook requests.")
			return
		}
	}

	// 2. Bounded body read (64 KiB max).
	body, err := io.ReadAll(io.LimitReader(r.Body, inboundMaxBodyBytes+1))
	if err != nil || len(body) > inboundMaxBodyBytes {
		httpserver.WriteError(w, r, http.StatusRequestEntityTooLarge, "PAYLOAD_TOO_LARGE", "Webhook payload exceeds limit.")
		return
	}

	// 3. Provider-specific authentication / signature verification.
	if err := h.handler.Verify(r, body); err != nil {
		if errors.Is(err, port.ErrWebhookNotFound) {
			httpserver.WriteError(w, r, http.StatusNotFound, "RESOURCE_NOT_FOUND", "The requested resource was not found.")
			return
		}
		httpserver.WriteError(w, r, http.StatusUnauthorized, "INVALID_WEBHOOK_SECRET", "Invalid webhook signature or secret.")
		return
	}

	// 4. Parse provider payload into normalized domain events.
	events, err := h.handler.Parse(body)
	if err != nil {
		httpserver.WriteError(w, r, http.StatusBadRequest, "INVALID_JSON", "Malformed webhook payload.")
		return
	}

	for _, ev := range events {
		h.processEvent(r.Context(), ev)
	}
	w.WriteHeader(http.StatusOK)
}

func (h *InboundHTTPHandler) processEvent(ctx context.Context, ev port.InboundEvent) {
	switch ev.Type {
	case port.EventLinkAccount:
		h.handleLinkAccount(ctx, ev)
	case port.EventOptOut:
		h.logger.Info("notification opt-out received",
			"channel", string(ev.Channel),
			"provider", ev.Provider,
			"reason", ev.Reason,
		)
	case port.EventDelivered, port.EventBouncedHard, port.EventBouncedSoft,
		port.EventComplaint, port.EventUnsubscribed, port.EventOptInReply,
		port.EventConnectionUp, port.EventConnectionDown:
		h.logger.Info("notification inbound event received",
			"event_type", string(ev.Type),
			"channel", string(ev.Channel),
			"provider", ev.Provider,
		)
	}
}

func (h *InboundHTTPHandler) handleLinkAccount(ctx context.Context, ev port.InboundEvent) {
	if strings.TrimSpace(ev.Token) == "" || strings.TrimSpace(ev.Address) == "" {
		return
	}
	sum := sha256.Sum256([]byte(strings.TrimSpace(ev.Token)))
	tokRow, err := h.q.LookupTelegramLinkToken(ctx, sum[:])
	if err != nil {
		return
	}
	tid, err := database.ParseTenantID(tokRow.OrganizationID.String())
	if err != nil {
		return
	}
	if h.cipher == nil {
		return
	}
	destUUID := newPgUUID()
	cfgPlain, _ := json.Marshal(map[string]string{"chat_id": ev.Address})
	enc, err := h.cipher.Encrypt(crypto.Scope{
		OwnerType: "org",
		OwnerID:   tokRow.OrganizationID.String(),
		Table:     "notification_destinations",
		Column:    "config_encrypted",
		RecordID:  destUUID.String(),
	}, cfgPlain)
	if err != nil {
		return
	}
	destName := "Telegram"
	if strings.TrimSpace(ev.ChatTitle) != "" {
		destName = "Telegram · " + TruncateText(ev.ChatTitle, 40)
	}
	now := h.clk.Now().UTC()

	_ = database.WithTenantTx(ctx, h.pool, tid, func(tx pgx.Tx) error {
		qtx := h.q.WithTx(tx)
		// Single-use atomic token consumption (prevents replay!).
		if _, cErr := qtx.ConsumeTelegramLinkToken(ctx, sqlcgen.ConsumeTelegramLinkTokenParams{
			OrganizationID: tokRow.OrganizationID,
			ID:             tokRow.TokenID,
			UsedAt:         pgtype.Timestamptz{Time: now, Valid: true},
		}); cErr != nil {
			return cErr
		}
		_, dErr := qtx.CreateNotificationDestination(ctx, sqlcgen.CreateNotificationDestinationParams{
			ID:              destUUID,
			OrganizationID:  tokRow.OrganizationID,
			OwnerUserID:     tokRow.UserID,
			Channel:         string(ev.Channel),
			Btrim:           destName,
			ConfigEncrypted: enc,
			Status:          "active",
			CreatedAt:       pgtype.Timestamptz{Time: now, Valid: true},
		})
		return dErr
	})
}

// CreateTelegramLinkToken generates a 32-byte CSPRNG single-use Telegram link
// token (10-minute TTL, stored only as SHA-256 hash) for /start (user_chat) or
// /link (group_project) (TASKS 2.7).
func CreateTelegramLinkToken(
	ctx context.Context,
	pool *pgxpool.Pool,
	tenantID database.TenantID,
	actor organizations.Actor,
	purpose string,
	projectID string,
	botUsername string,
	clk clock.Clock,
) (token string, linkURL string, expiresAt time.Time, err error) {
	if purpose != "user_chat" && purpose != "group_project" {
		return "", "", time.Time{}, errors.New("notifications: invalid telegram link purpose")
	}
	orgUUID, err := parseUUID(tenantID.String())
	if err != nil {
		return "", "", time.Time{}, err
	}
	userUUID, err := parseUUID(actor.UserID)
	if err != nil {
		return "", "", time.Time{}, err
	}
	var projUUID pgtype.UUID
	if purpose == "group_project" {
		projUUID, err = parseUUID(projectID)
		if err != nil {
			return "", "", time.Time{}, errors.New("notifications: project_id is required for group_project link")
		}
	}

	var raw [32]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return "", "", time.Time{}, fmt.Errorf("csprng token: %w", err)
	}
	token = base64.RawURLEncoding.EncodeToString(raw[:])
	sum := sha256.Sum256([]byte(token))

	if clk == nil {
		clk = clock.System{}
	}
	now := clk.Now().UTC()
	expiresAt = now.Add(telegramLinkTokenTTL)

	q := sqlcgen.New(pool)
	err = database.WithTenantTx(ctx, pool, tenantID, func(tx pgx.Tx) error {
		_, cErr := q.WithTx(tx).CreateTelegramLinkToken(ctx, sqlcgen.CreateTelegramLinkTokenParams{
			ID:             newPgUUID(),
			OrganizationID: orgUUID,
			UserID:         userUUID,
			ProjectID:      projUUID,
			Purpose:        purpose,
			TokenHash:      sum[:],
			ExpiresAt:      pgtype.Timestamptz{Time: expiresAt, Valid: true},
			CreatedAt:      pgtype.Timestamptz{Time: now, Valid: true},
		})
		return cErr
	})
	if err != nil {
		return "", "", time.Time{}, err
	}

	bot := strings.TrimPrefix(strings.TrimSpace(botUsername), "@")
	if bot == "" {
		bot = "VigiaBot"
	}
	if purpose == "user_chat" {
		linkURL = fmt.Sprintf("https://t.me/%s?start=%s", bot, token)
	} else {
		linkURL = fmt.Sprintf("/link %s", token)
	}
	return token, linkURL, expiresAt, nil
}
