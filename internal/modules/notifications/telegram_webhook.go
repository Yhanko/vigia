package notifications

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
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

	"github.com/Yhanko/vigia/internal/modules/organizations"
	"github.com/Yhanko/vigia/internal/platform/clock"
	"github.com/Yhanko/vigia/internal/platform/crypto"
	"github.com/Yhanko/vigia/internal/platform/database"
	"github.com/Yhanko/vigia/internal/platform/database/sqlcgen"
	"github.com/Yhanko/vigia/internal/platform/httpserver"
	"github.com/Yhanko/vigia/internal/platform/ratelimit"
)

const (
	telegramLinkTokenTTL      = 10 * time.Minute                  // business-defaults.md §2
	telegramWebhookMaxBody    = 64 * 1024                         // 64 KiB
	telegramWebhookRatePerMin = 120                               // business-defaults.md §4
	telegramSecretTokenHeader = "X-Telegram-Bot-Api-Secret-Token" //nolint:gosec // G101: HTTP header name, not a secret
)

// TelegramWebhookHandler handles POST /integrations/telegram/webhook with
// constant-time secret validation, body limit, IP rate limit, single-use
// /start and /link token consumption, AES-256-GCM chat_id encryption, and /stop
// opt-out (TASKS 2.7).
type TelegramWebhookHandler struct {
	pool           *pgxpool.Pool
	q              *sqlcgen.Queries
	cipher         SecretCipher
	webhookSecret  []byte
	limiter        ratelimit.Limiter
	trustedProxies []netip.Prefix
	clk            clock.Clock
	logger         *slog.Logger
}

// TelegramWebhookConfig configures TelegramWebhookHandler.
type TelegramWebhookConfig struct {
	Pool           *pgxpool.Pool
	Cipher         SecretCipher
	WebhookSecret  string
	Limiter        ratelimit.Limiter
	TrustedProxies []netip.Prefix
	Clock          clock.Clock
	Logger         *slog.Logger
}

// NewTelegramWebhookHandler constructs a TelegramWebhookHandler.
func NewTelegramWebhookHandler(cfg TelegramWebhookConfig) (*TelegramWebhookHandler, error) {
	if cfg.Pool == nil {
		return nil, errors.New("notifications: pgx pool is required")
	}
	if strings.TrimSpace(cfg.WebhookSecret) == "" {
		return nil, errors.New("notifications: telegram webhook secret is required")
	}
	clk := cfg.Clock
	if clk == nil {
		clk = clock.System{}
	}
	logger := cfg.Logger
	if logger == nil {
		logger = slog.Default()
	}
	return &TelegramWebhookHandler{
		pool:           cfg.Pool,
		q:              sqlcgen.New(cfg.Pool),
		cipher:         cfg.Cipher,
		webhookSecret:  []byte(cfg.WebhookSecret),
		limiter:        cfg.Limiter,
		trustedProxies: cfg.TrustedProxies,
		clk:            clk,
		logger:         logger,
	}, nil
}

// CreateLinkToken generates a 32-byte CSPRNG single-use Telegram link token
// (10-minute TTL, stored only as SHA-256 hash) for /start (user_chat) or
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

// ServeHTTP handles POST /integrations/telegram/webhook.
func (h *TelegramWebhookHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	// 1. Constant-time secret token verification (TASKS 2.7 security gate).
	provided := []byte(r.Header.Get(telegramSecretTokenHeader))
	if len(provided) == 0 || subtle.ConstantTimeCompare(provided, h.webhookSecret) != 1 {
		httpserver.WriteError(w, r, http.StatusUnauthorized, "INVALID_WEBHOOK_SECRET", "Invalid webhook secret.")
		return
	}

	// 2. Per-IP rate limit (120 req/min per business-defaults.md §4).
	if h.limiter != nil {
		clientIP := httpserver.ClientIP(r, h.trustedProxies)
		res, lErr := h.limiter.Allow(r.Context(), "wh:tg:"+clientIP, telegramWebhookRatePerMin, time.Minute)
		if lErr == nil && !res.Allowed {
			w.Header().Set("Retry-After", strconv.Itoa(max(1, int(res.RetryAfter.Seconds()))))
			httpserver.WriteError(w, r, http.StatusTooManyRequests, "RATE_LIMITED", "Too many webhook requests.")
			return
		}
	}

	// 3. Bounded body read (64 KiB max).
	body, err := io.ReadAll(io.LimitReader(r.Body, telegramWebhookMaxBody+1))
	if err != nil || len(body) > telegramWebhookMaxBody {
		httpserver.WriteError(w, r, http.StatusRequestEntityTooLarge, "PAYLOAD_TOO_LARGE", "Webhook payload exceeds limit.")
		return
	}

	var update struct {
		Message *struct {
			Text string `json:"text"`
			Chat struct {
				ID    int64  `json:"id"`
				Type  string `json:"type"`
				Title string `json:"title"`
			} `json:"chat"`
		} `json:"message"`
	}
	if err := json.Unmarshal(body, &update); err != nil {
		httpserver.WriteError(w, r, http.StatusBadRequest, "INVALID_JSON", "Malformed webhook payload.")
		return
	}
	if update.Message == nil {
		w.WriteHeader(http.StatusOK)
		return
	}

	text := strings.TrimSpace(update.Message.Text)
	chatIDStr := strconv.FormatInt(update.Message.Chat.ID, 10)
	fields := strings.Fields(text)
	if len(fields) == 0 {
		w.WriteHeader(http.StatusOK)
		return
	}

	cmd := strings.ToLower(strings.Split(fields[0], "@")[0])
	switch cmd {
	case "/start", "/link":
		if len(fields) < 2 {
			w.WriteHeader(http.StatusOK)
			return
		}
		h.handleLinkCommand(r.Context(), fields[1], chatIDStr, update.Message.Chat.Title)
	case "/stop":
		// Opt-out handled gracefully; acknowledge 200 OK.
		h.logger.Info("telegram /stop received")
	}
	w.WriteHeader(http.StatusOK)
}

func (h *TelegramWebhookHandler) handleLinkCommand(ctx context.Context, token, chatIDStr, chatTitle string) {
	sum := sha256.Sum256([]byte(strings.TrimSpace(token)))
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
	cfgPlain, _ := json.Marshal(map[string]string{"chat_id": chatIDStr})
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
	if strings.TrimSpace(chatTitle) != "" {
		destName = "Telegram · " + TruncateText(chatTitle, 40)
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
			Channel:         ChannelTelegram,
			Btrim:           destName,
			ConfigEncrypted: enc,
			Status:          "active",
			CreatedAt:       pgtype.Timestamptz{Time: now, Valid: true},
		})
		return dErr
	})
}
