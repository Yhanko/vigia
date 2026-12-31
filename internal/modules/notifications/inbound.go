package notifications

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/subtle"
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
	"github.com/Yhanko/vigia/internal/platform/database"
	"github.com/Yhanko/vigia/internal/platform/database/sqlcgen"
	"github.com/Yhanko/vigia/internal/platform/httpserver"
	"github.com/Yhanko/vigia/internal/platform/ratelimit"
)

const (
	inboundMaxBodyBytes = 256 * 1024 // 256 KiB (ADR-018 §3.5, ADR-019 §3.4)
	inboundRatePerMin   = 120        // business-defaults.md §4

	// A provider that waits for the answer sends the requests of all customers
	// from few addresses, so each person has a limit too (ADR-045 §3.4).
	responderRatePerMin = 1200
	personRatePerMin    = 20
	replayWindow        = 15 * time.Minute
	replyBudget         = 2 * time.Second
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
	authz          Authorizer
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
	Authorizer             Authorizer    // checks who created a link code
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
		authz:          cfg.Authorizer,
		targets:        cfg.Targets,
		trustedProxies: cfg.TrustedProxies,
		clk:            clk,
		logger:         logger,
	}, nil
}

// Route returns the provider-namespaced webhook route (e.g. /integrations/discord/botapi/interactions).
func (h *InboundHTTPHandler) Route() string { return h.handler.Route() }

// ServeHTTP verifies, parses, and processes provider inbound events.
func (h *InboundHTTPHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	responder, waits := h.handler.(port.Responder)

	// 1. Per-IP rate limit (business-defaults.md §4).
	limit := inboundRatePerMin
	if waits {
		limit = responderRatePerMin
	}
	if h.limiter != nil {
		clientIP := httpserver.ClientIP(r, h.trustedProxies)
		key := fmt.Sprintf("wh:%s:%s:%s", h.handler.Channel(), h.handler.Provider(), clientIP)
		res, lErr := h.limiter.Allow(r.Context(), key, limit, time.Minute)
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

	if waits {
		h.respond(w, r, responder, body, events)
		return
	}
	for _, ev := range events {
		h.processEvent(r.Context(), ev)
	}
	w.WriteHeader(http.StatusOK)
}

// respond handles a request whose answer the person reads.
func (h *InboundHTTPHandler) respond(w http.ResponseWriter, r *http.Request, responder port.Responder, body []byte, events []port.InboundEvent) {
	var reply *port.InboundReply
	if len(events) > 0 {
		ctx, cancel := context.WithTimeout(r.Context(), replyBudget)
		defer cancel()
		out, replayed := h.answer(ctx, events[0])
		if replayed {
			httpserver.WriteError(w, r, http.StatusConflict, "CONFLICT", "This request was already handled.")
			return
		}
		reply = &out
	}
	raw, err := responder.Respond(body, reply)
	if err != nil {
		httpserver.WriteError(w, r, http.StatusBadRequest, "INVALID_JSON", "Malformed webhook payload.")
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(raw)
}

// answer refuses a repeated request and does what the person asked. Without a
// working limiter a repeated request cannot be told apart, so nothing is done.
func (h *InboundHTTPHandler) answer(ctx context.Context, ev port.InboundEvent) (reply port.InboundReply, replayed bool) {
	tryAgain := port.InboundReply{Text: replyTryAgain}
	if h.limiter == nil || ev.RequestID == "" {
		return tryAgain, false
	}
	prefix := fmt.Sprintf("wh:%s:%s:", h.handler.Channel(), h.handler.Provider())
	res, err := h.limiter.Allow(ctx, prefix+"req:"+ev.RequestID, 1, replayWindow)
	if err == nil && !res.Allowed {
		return tryAgain, true
	}
	if err == nil {
		res, err = h.limiter.Allow(ctx, prefix+"person:"+ratelimit.HashIdentifier(h.addressPepper, ev.Address), personRatePerMin, time.Minute)
	}
	if err != nil {
		h.logger.WarnContext(ctx, "command refused: rate limiter unavailable", "error", err)
		return tryAgain, false
	}
	if !res.Allowed {
		return port.InboundReply{Text: replyTooMany}, false
	}
	if reply, err = h.replyTo(ctx, ev); err != nil {
		h.logger.ErrorContext(ctx, "command failed", "type", string(ev.Type), "error", err)
		return tryAgain, false
	}
	return reply, false
}

func (h *InboundHTTPHandler) processEvent(ctx context.Context, ev port.InboundEvent) {
	switch ev.Type {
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

// addressHMACs are the indexes an address may be stored under.
func (h *InboundHTTPHandler) addressHMACs(ch port.Channel, address string) [][]byte {
	return addressHMACs(ch, address, h.addressPepper, h.secondPepper)
}

// lookupAddress finds the destinations of an address, in all organizations.
func (h *InboundHTTPHandler) lookupAddress(ctx context.Context, ch port.Channel, address string) ([]sqlcgen.LookupDestinationsByAddressHMACRow, error) {
	var out []sqlcgen.LookupDestinationsByAddressHMACRow
	for _, sum := range h.addressHMACs(ch, address) {
		found, err := h.q.LookupDestinationsByAddressHMAC(ctx, sqlcgen.LookupDestinationsByAddressHMACParams{
			Channel: string(ch), AddressHmac: sum,
		})
		if err != nil {
			return out, err
		}
		out = append(out, found...)
	}
	return out, nil
}

func (h *InboundHTTPHandler) destinationsOf(ctx context.Context, ev port.InboundEvent) []sqlcgen.LookupDestinationsByAddressHMACRow {
	out, err := h.lookupAddress(ctx, ev.Channel, ev.Address)
	if err != nil {
		h.logger.WarnContext(ctx, "destination lookup failed", "channel", string(ev.Channel), "error", err)
	}
	return out
}

// handleOptOut disables matching destinations across ALL organizations for this
// address (WhatsApp PARAR/STOP) and sends a confirmation message (CTO #65).
func (h *InboundHTTPHandler) handleOptOut(ctx context.Context, ev port.InboundEvent) {
	reason := strings.TrimSpace(ev.Reason)
	if reason == "" {
		reason = "opt_out"
	}
	disabled, err := h.disableAddress(ctx, ev.Channel, ev.Address, reason)
	if err != nil {
		h.logger.WarnContext(ctx, "opt-out incomplete", "channel", string(ev.Channel), "error", err)
	}
	if disabled > 0 {
		h.sendConfirmation(ctx, ev.Channel, ev.Address, "Vigia: notificações desactivadas. Não receberá mais alertas neste destino.")
	}
}

// disableAddress stops every destination of an address, in all organizations.
// It returns how many there are, and an error when some may still be active.
func (h *InboundHTTPHandler) disableAddress(ctx context.Context, ch port.Channel, address, reason string) (disabled int, err error) {
	matches, err := h.lookupAddress(ctx, ch, address)
	now := timestamptz(h.clk.Now().UTC())
	for _, m := range matches {
		tid, tErr := database.ParseTenantID(m.OrganizationID.String())
		if tErr != nil {
			err = errors.Join(err, tErr)
			continue
		}
		txErr := database.WithTenantTx(ctx, h.pool, tid, func(tx pgx.Tx) error {
			qtx := h.q.WithTx(tx)
			changed, err := qtx.DisableActiveDestination(ctx, sqlcgen.DisableActiveDestinationParams{
				OrganizationID: m.OrganizationID, ID: m.DestinationID, DisabledReason: &reason, UpdatedAt: now,
			})
			if err != nil {
				return err
			}
			if err := qtx.DisableSubscriptionsForDestination(ctx, sqlcgen.DisableSubscriptionsForDestinationParams{
				OrganizationID: m.OrganizationID, DestinationID: m.DestinationID, UpdatedAt: now,
			}); err != nil || changed == 0 {
				return err
			}
			return auditDestinationTx(ctx, tx, tid, organizations.Actor{}, "notification_destination.stopped", m.DestinationID.String(),
				map[string]any{"channel": string(ch), "reason": reason})
		})
		if txErr != nil {
			err = errors.Join(err, txErr)
			continue
		}
		disabled++
	}
	return disabled, err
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
