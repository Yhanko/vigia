package notifications

import (
	"bytes"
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
// verification via handler.Verify) and executes real domain effects for every
// normalized port.InboundEvent inside WithTenantTx (ADR-020, CTO #65).
type InboundHTTPHandler struct {
	handler        port.InboundHandler
	pool           *pgxpool.Pool
	q              *sqlcgen.Queries
	cipher         SecretCipher
	addressPepper  []byte
	secondPepper   []byte // nil unless the pepper is being replaced
	health         *HealthMonitor
	senders        map[port.Channel]port.Sender
	verifiedSender string // Optional platform sender number for WhatsApp verified_sender binding
	limiter        ratelimit.Limiter
	targets        TargetLimiter
	trustedProxies []netip.Prefix
	clk            clock.Clock
	logger         *slog.Logger
}

// InboundHTTPConfig configures InboundHTTPHandler.
type InboundHTTPConfig struct {
	Handler       port.InboundHandler
	Pool          *pgxpool.Pool
	Cipher        SecretCipher
	AddressPepper []byte
	// SecondaryAddressPepper also finds addresses, while the pepper is being replaced.
	SecondaryAddressPepper []byte
	Health                 *HealthMonitor
	Senders                []port.Sender
	VerifiedSender         string
	Limiter                ratelimit.Limiter
	Targets                TargetLimiter // plan limit on destinations
	TrustedProxies         []netip.Prefix
	Clock                  clock.Clock
	Logger                 *slog.Logger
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
	senderMap := make(map[port.Channel]port.Sender, len(cfg.Senders))
	for _, s := range cfg.Senders {
		if s != nil {
			senderMap[s.Channel()] = s
		}
	}
	var pepper []byte
	if len(cfg.AddressPepper) > 0 {
		pepper = make([]byte, len(cfg.AddressPepper))
		copy(pepper, cfg.AddressPepper)
	}
	return &InboundHTTPHandler{
		handler:        cfg.Handler,
		pool:           cfg.Pool,
		q:              sqlcgen.New(cfg.Pool),
		cipher:         cfg.Cipher,
		addressPepper:  pepper,
		secondPepper:   bytes.Clone(cfg.SecondaryAddressPepper),
		health:         cfg.Health,
		senders:        senderMap,
		verifiedSender: strings.TrimSpace(cfg.VerifiedSender),
		limiter:        cfg.Limiter,
		targets:        cfg.Targets,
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
			httpserver.WriteError(w, r, http.StatusTooManyRequests, "RATE_LIMIT_EXCEEDED", "Too many webhook requests.")
			return
		}
	}

	// 2. Bounded body read (256 KiB max).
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
		h.handleOptOut(ctx, ev)
	case port.EventBouncedHard, port.EventComplaint:
		h.handlePermanentBounceOrComplaint(ctx, ev)
	case port.EventBouncedSoft:
		h.handleSoftBounce(ctx, ev)
	case port.EventUnsubscribed:
		h.handleUnsubscribed(ctx, ev)
	case port.EventOptInReply:
		h.handleOptInReply(ctx, ev)
	case port.EventConnectionUp:
		h.health.RecordEvent(ev.Channel, true, ev.Reason)
	case port.EventConnectionDown:
		h.health.RecordEvent(ev.Channel, false, ev.Reason)
	case port.EventDelivered:
		h.logger.Info("notification delivery receipt received",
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
	addrHMAC := ComputeAddressHMAC(h.addressPepper, ev.Channel, ev.Address)
	now := h.clk.Now().UTC()

	err = database.WithTenantTx(ctx, h.pool, tid, func(tx pgx.Tx) error {
		qtx := h.q.WithTx(tx)
		if lErr := checkTargetLimit(ctx, h.targets, tx, tokRow.OrganizationID); lErr != nil {
			return lErr
		}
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
			AddressHmac:     addrHMAC,
			Status:          "active",
			CreatedAt:       pgtype.Timestamptz{Time: now, Valid: true},
		})
		return dErr
	})
	if err != nil {
		h.logger.WarnContext(ctx, "telegram destination not linked",
			"organization_id", tokRow.OrganizationID.String(), "limit_reached", errors.Is(err, ErrTargetLimit))
	}
}

// addressHMACs are the indexes an address may be stored under.
func (h *InboundHTTPHandler) addressHMACs(ch port.Channel, address string) [][]byte {
	var out [][]byte
	for _, pepper := range [][]byte{h.addressPepper, h.secondPepper} {
		if sum := ComputeAddressHMAC(pepper, ch, address); len(sum) > 0 {
			out = append(out, sum)
		}
	}
	return out
}

// destinationsOf finds the destinations of an address, in all organizations.
func (h *InboundHTTPHandler) destinationsOf(ctx context.Context, ev port.InboundEvent) []sqlcgen.LookupDestinationsByAddressHMACRow {
	var out []sqlcgen.LookupDestinationsByAddressHMACRow
	for _, sum := range h.addressHMACs(ev.Channel, ev.Address) {
		found, err := h.q.LookupDestinationsByAddressHMAC(ctx, sqlcgen.LookupDestinationsByAddressHMACParams{
			Channel: string(ev.Channel), AddressHmac: sum,
		})
		if err != nil {
			h.logger.WarnContext(ctx, "destination lookup failed", "channel", string(ev.Channel), "error", err)
			continue
		}
		out = append(out, found...)
	}
	return out
}

// handleOptOut disables matching destinations across ALL organizations for this
// address (WhatsApp PARAR/STOP, Telegram /stop) and sends a confirmation message (CTO #65).
func (h *InboundHTTPHandler) handleOptOut(ctx context.Context, ev port.InboundEvent) {
	matches := h.destinationsOf(ctx, ev)
	if len(matches) == 0 {
		return
	}

	now := h.clk.Now().UTC()
	reason := "opt_out"
	if strings.TrimSpace(ev.Reason) != "" {
		reason = strings.TrimSpace(ev.Reason)
	}
	disabledAny := false
	for _, m := range matches {
		tid, tErr := database.ParseTenantID(m.OrganizationID.String())
		if tErr != nil {
			continue
		}
		txErr := database.WithTenantTx(ctx, h.pool, tid, func(tx pgx.Tx) error {
			qtx := h.q.WithTx(tx)
			if _, dErr := qtx.DisableNotificationDestination(ctx, sqlcgen.DisableNotificationDestinationParams{
				OrganizationID: m.OrganizationID,
				ID:             m.DestinationID,
				DisabledReason: &reason,
				UpdatedAt:      pgtype.Timestamptz{Time: now, Valid: true},
			}); dErr != nil {
				return dErr
			}
			return qtx.DisableSubscriptionsForDestination(ctx, sqlcgen.DisableSubscriptionsForDestinationParams{
				OrganizationID: m.OrganizationID,
				DestinationID:  m.DestinationID,
				UpdatedAt:      pgtype.Timestamptz{Time: now, Valid: true},
			})
		})
		if txErr == nil {
			disabledAny = true
		}
	}

	if disabledAny {
		h.sendConfirmation(ctx, ev.Channel, ev.Address, "Vigia: notificações desactivadas. Não receberá mais alertas neste destino.")
	}
}

// handlePermanentBounceOrComplaint disables matching email destinations across
// organizations on hard_bounce, invalid_email, blocked, or spam complaint (ADR-019 §3.4, CTO #65).
func (h *InboundHTTPHandler) handlePermanentBounceOrComplaint(ctx context.Context, ev port.InboundEvent) {
	matches := h.destinationsOf(ctx, ev)
	if len(matches) == 0 {
		return
	}

	now := h.clk.Now().UTC()
	reason := string(ev.Type)
	for _, m := range matches {
		tid, tErr := database.ParseTenantID(m.OrganizationID.String())
		if tErr != nil {
			continue
		}
		_ = database.WithTenantTx(ctx, h.pool, tid, func(tx pgx.Tx) error {
			_, dErr := h.q.WithTx(tx).DisableNotificationDestination(ctx, sqlcgen.DisableNotificationDestinationParams{
				OrganizationID: m.OrganizationID,
				ID:             m.DestinationID,
				DisabledReason: &reason,
				UpdatedAt:      pgtype.Timestamptz{Time: now, Valid: true},
			})
			return dErr
		})
	}
}

// handleSoftBounce increments the 72-hour rolling soft-bounce counter; 5 soft
// bounces in 72 hours automatically disable the destination (ADR-019 §3.4, CTO #65).
func (h *InboundHTTPHandler) handleSoftBounce(ctx context.Context, ev port.InboundEvent) {
	matches := h.destinationsOf(ctx, ev)
	if len(matches) == 0 {
		return
	}

	now := h.clk.Now().UTC()
	for _, m := range matches {
		tid, tErr := database.ParseTenantID(m.OrganizationID.String())
		if tErr != nil {
			continue
		}
		_ = database.WithTenantTx(ctx, h.pool, tid, func(tx pgx.Tx) error {
			_, rErr := h.q.WithTx(tx).RecordSoftBounce(ctx, sqlcgen.RecordSoftBounceParams{
				OrganizationID: m.OrganizationID,
				ID:             m.DestinationID,
				UpdatedAt:      pgtype.Timestamptz{Time: now, Valid: true},
			})
			return rErr
		})
	}
}

// handleUnsubscribed disables ONLY alert email subscriptions and alert destinations,
// never touching users.email (ADR-019 §3.4, CTO #65).
func (h *InboundHTTPHandler) handleUnsubscribed(ctx context.Context, ev port.InboundEvent) {
	matches := h.destinationsOf(ctx, ev)
	if len(matches) == 0 {
		return
	}

	now := h.clk.Now().UTC()
	reason := "unsubscribed"
	for _, m := range matches {
		tid, tErr := database.ParseTenantID(m.OrganizationID.String())
		if tErr != nil {
			continue
		}
		_ = database.WithTenantTx(ctx, h.pool, tid, func(tx pgx.Tx) error {
			qtx := h.q.WithTx(tx)
			if err := qtx.DisableSubscriptionsForDestination(ctx, sqlcgen.DisableSubscriptionsForDestinationParams{
				OrganizationID: m.OrganizationID,
				DestinationID:  m.DestinationID,
				UpdatedAt:      pgtype.Timestamptz{Time: now, Valid: true},
			}); err != nil {
				return err
			}
			_, dErr := qtx.DisableNotificationDestination(ctx, sqlcgen.DisableNotificationDestinationParams{
				OrganizationID: m.OrganizationID,
				ID:             m.DestinationID,
				DisabledReason: &reason,
				UpdatedAt:      pgtype.Timestamptz{Time: now, Valid: true},
			})
			return dErr
		})
	}
}

// handleOptInReply verifies a user-initiated WhatsApp "VIGIA <6-digit>" reply
// against pending whatsapp_optin_challenges matching the sender's phone HMAC.
// Enforces: sender match, constant-time code hash match, single-use, expiry,
// max 5 attempts, verified_sender binding, and confirmation reply (ADR-018 §3.4, CTO #65).
func (h *InboundHTTPHandler) handleOptInReply(ctx context.Context, ev port.InboundEvent) {
	if strings.TrimSpace(ev.Token) == "" || strings.TrimSpace(ev.Address) == "" {
		return
	}
	var challenges []sqlcgen.LookupWhatsAppOptInByPhoneHMACRow
	for _, phoneHMAC := range h.addressHMACs(port.ChannelWhatsApp, ev.Address) {
		found, err := h.q.LookupWhatsAppOptInByPhoneHMAC(ctx, phoneHMAC)
		if err != nil {
			h.logger.WarnContext(ctx, "whatsapp opt-in lookup failed", "error", err)
			return
		}
		challenges = append(challenges, found...)
	}
	if len(challenges) == 0 {
		return
	}

	providedHash := sha256.Sum256([]byte(strings.TrimSpace(ev.Token)))
	now := h.clk.Now().UTC()
	verifiedSender := h.verifiedSender
	if verifiedSender == "" {
		verifiedSender = ev.Provider
	}

	for _, chRef := range challenges {
		tid, tErr := database.ParseTenantID(chRef.OrganizationID.String())
		if tErr != nil {
			continue
		}
		var verified bool
		_ = database.WithTenantTx(ctx, h.pool, tid, func(tx pgx.Tx) error {
			qtx := h.q.WithTx(tx)
			row, gErr := qtx.GetWhatsAppOptInChallengeByID(ctx, sqlcgen.GetWhatsAppOptInChallengeByIDParams{
				OrganizationID: chRef.OrganizationID,
				ID:             chRef.ChallengeID,
			})
			if gErr != nil {
				return gErr
			}
			if row.UsedAt.Valid || !row.ExpiresAt.Time.After(now) || row.Attempts >= 5 {
				return nil
			}
			if subtle.ConstantTimeCompare(providedHash[:], row.CodeHash) != 1 {
				_, _ = qtx.IncrementWhatsAppOptInAttempts(ctx, sqlcgen.IncrementWhatsAppOptInAttemptsParams{
					OrganizationID: chRef.OrganizationID,
					ID:             chRef.ChallengeID,
				})
				return nil
			}
			if _, cErr := qtx.ConsumeWhatsAppOptInChallenge(ctx, sqlcgen.ConsumeWhatsAppOptInChallengeParams{
				OrganizationID: chRef.OrganizationID,
				ID:             chRef.ChallengeID,
				UsedAt:         pgtype.Timestamptz{Time: now, Valid: true},
			}); cErr != nil {
				return cErr
			}
			vs := verifiedSender
			if _, aErr := qtx.ActivateVerifiedDestination(ctx, sqlcgen.ActivateVerifiedDestinationParams{
				OrganizationID: chRef.OrganizationID,
				ID:             chRef.DestinationID,
				VerifiedSender: &vs,
				UpdatedAt:      pgtype.Timestamptz{Time: now, Valid: true},
			}); aErr != nil {
				return aErr
			}
			verified = true
			return nil
		})
		if verified {
			h.sendConfirmation(ctx, port.ChannelWhatsApp, ev.Address, "Vigia: número WhatsApp verificado com sucesso. Responda PARAR ou STOP para cancelar.")
			return
		}
	}
}

func (h *InboundHTTPHandler) sendConfirmation(ctx context.Context, ch port.Channel, address, text string) {
	sender, ok := h.senders[ch]
	if !ok || strings.TrimSpace(address) == "" {
		return
	}
	sendCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	_, _ = sender.Send(sendCtx, port.Destination{
		Channel: ch,
		Address: address,
	}, port.OutboundMessage{
		TemplateID:      "confirmation",
		TemplateVersion: TemplateVersionV1,
		TextBody:        text,
		HTMLBody:        text,
		TriggeredAt:     h.clk.Now().UTC(),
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
