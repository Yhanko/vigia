package notifications

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/riverqueue/river"

	"github.com/Yhanko/vigia/internal/modules/alerts"
	"github.com/Yhanko/vigia/internal/modules/notifications/port"
	"github.com/Yhanko/vigia/internal/platform/clock"
	"github.com/Yhanko/vigia/internal/platform/crypto"
	"github.com/Yhanko/vigia/internal/platform/database"
	"github.com/Yhanko/vigia/internal/platform/database/sqlcgen"
)

const defaultSendTimeout = 10 * time.Second

// SecretCipher encrypts and decrypts destination configs at rest (ADR-015).
type SecretCipher interface {
	Encrypt(scope crypto.Scope, plaintext []byte) ([]byte, error)
	Decrypt(scope crypto.Scope, ciphertext []byte) ([]byte, error)
}

// Dispatcher consumes alerts.AlertNotificationArgs jobs from the River
// notifications queue, enforces per-notification idempotency, user quiet-hours,
// per-channel timeouts and circuit breakers, retries with backoff+jitter, and
// DLQ state tracking (TASKS 2.6, ADR-004 §3.3, ADR-020).
// It depends ONLY on port.Sender and NEVER on concrete provider packages or names.
type Dispatcher struct {
	pool        *pgxpool.Pool
	q           *sqlcgen.Queries
	senders     map[port.Channel]port.Sender
	breaker     *CircuitBreaker
	health      *HealthMonitor
	quota       MessageQuota
	cipher      SecretCipher
	appURL      string
	sendTimeout time.Duration
	clk         clock.Clock
	logger      *slog.Logger
	observer    DeliveryObserver
}

// DeliveryOutcome is the bounded result of one delivery attempt.
type DeliveryOutcome string

// Delivery outcomes reported to a DeliveryObserver.
const (
	OutcomeSent       DeliveryOutcome = "sent"
	OutcomeRetry      DeliveryOutcome = "retry"
	OutcomeFailed     DeliveryOutcome = "failed"
	OutcomeSuppressed DeliveryOutcome = "suppressed"
)

// DeliveryObserver is told about every delivery attempt, so the platform can
// monitor deliveries per channel without the dispatcher knowing about
// Prometheus (README §14.1 "Notificações"). Implementations must be fast and
// must not block: they run on the delivery path.
type DeliveryObserver interface {
	ObserveDelivery(channel port.Channel, outcome DeliveryOutcome, providerLatency time.Duration)
}

func (d *Dispatcher) observe(channel port.Channel, outcome DeliveryOutcome, latency time.Duration) {
	if d.observer != nil {
		d.observer.ObserveDelivery(channel, outcome, latency)
	}
}

// MessageQuota is the monthly message quota for channels whose adapter
// declares Capabilities.MeteredMessages (ADR-018 §3.7, CTO #70). It is defined
// here, on the consumer side (ADR-020 §3.1 D), and served by the quotas module.
type MessageQuota interface {
	// ReserveMessage reserves one message; allowed=false means the monthly
	// quota is exhausted. An error means the quota could not be checked, and
	// the dispatcher must not send on the metered channel (fail-closed).
	ReserveMessage(ctx context.Context, tenantID database.TenantID, channel port.Channel) (allowed bool, err error)
	// ReleaseMessage returns a reserved message the provider did not accept.
	ReleaseMessage(ctx context.Context, tenantID database.TenantID, channel port.Channel)
}

// DispatcherConfig configures a notification Dispatcher.
type DispatcherConfig struct {
	Pool        *pgxpool.Pool
	Senders     []port.Sender
	Breaker     *CircuitBreaker
	Health      *HealthMonitor
	Quota       MessageQuota
	Cipher      SecretCipher
	AppURL      string
	SendTimeout time.Duration
	Clock       clock.Clock
	Logger      *slog.Logger
	// Observer is optional; nil disables delivery metrics.
	Observer DeliveryObserver
}

// NewDispatcher constructs a notification Dispatcher.
func NewDispatcher(cfg DispatcherConfig) (*Dispatcher, error) {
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
	timeout := cfg.SendTimeout
	if timeout <= 0 {
		timeout = defaultSendTimeout
	}
	breaker := cfg.Breaker
	if breaker == nil {
		breaker = NewCircuitBreaker(defaultBreakerThreshold, defaultBreakerCooldown, clk)
	}
	senderMap := make(map[port.Channel]port.Sender, len(cfg.Senders))
	for _, s := range cfg.Senders {
		if s != nil {
			senderMap[s.Channel()] = s
		}
	}
	return &Dispatcher{
		pool:        cfg.Pool,
		q:           sqlcgen.New(cfg.Pool),
		senders:     senderMap,
		breaker:     breaker,
		health:      cfg.Health,
		quota:       cfg.Quota,
		cipher:      cfg.Cipher,
		appURL:      strings.TrimRight(cfg.AppURL, "/"),
		sendTimeout: timeout,
		clk:         clk,
		logger:      logger,
		observer:    cfg.Observer,
	}, nil
}

// DeliverAlert processes a single AlertNotificationArgs idempotently.
// attempt and maxAttempts come from River's job metadata (used for DLQ finalization).
func (d *Dispatcher) DeliverAlert(ctx context.Context, args alerts.AlertNotificationArgs, attempt, maxAttempts int) error {
	tid, err := database.ParseTenantID(args.OrganizationID)
	if err != nil {
		return river.JobCancel(fmt.Errorf("notifications: invalid organization_id: %w", err))
	}
	orgUUID, err := parseUUID(args.OrganizationID)
	if err != nil {
		return river.JobCancel(err)
	}
	projUUID, _ := parseUUID(args.ProjectID)
	ruleUUID, _ := parseUUID(args.AlertRuleID)
	var issUUID pgtype.UUID
	if args.IssueID != "" {
		issUUID, _ = parseUUID(args.IssueID)
	}

	channel := inferChannelFromDestKey(args.DestinationKey)
	sender, hasSender := d.senders[channel]
	providerName := ""
	if hasSender {
		providerName = sender.Provider()
	}

	idempKey := "alert:" + args.DispatchID
	if args.DispatchID == "" {
		idempKey = fmt.Sprintf("alert:%s:%s:%s", args.AlertRuleID, args.DestinationKey, args.TriggeredAt.UTC().Format(time.RFC3339Nano))
	}
	now := d.clk.Now().UTC()

	// Step 1: Resolve target, check idempotency & quiet hours inside WithTenantTx.
	var (
		notifID     pgtype.UUID
		alreadyDone bool
		suppressed  bool // the notification was suppressed before any send (metrics)
		target      port.Destination
		projectName string
		destUUID    pgtype.UUID
		ownerEmail  string
	)
	err = database.WithTenantTx(ctx, d.pool, tid, func(tx pgx.Tx) error {
		qtx := d.q.WithTx(tx)

		// Fetch project name for template rendering (best-effort).
		if projUUID.Valid {
			if p, pErr := qtx.GetProjectByID(ctx, sqlcgen.GetProjectByIDParams{
				OrganizationID: orgUUID,
				ID:             projUUID,
			}); pErr == nil {
				projectName = p.Name
			}
		}

		// Check if notification already exists (idempotency guard per ADR-004 §3.3).
		existing, gErr := qtx.GetNotificationByIdempotencyKey(ctx, sqlcgen.GetNotificationByIdempotencyKeyParams{
			OrganizationID: orgUUID,
			IdempotencyKey: idempKey,
		})
		if gErr == nil {
			notifID = existing.ID
			if existing.Status == "sent" || existing.Status == "suppressed" {
				alreadyDone = true
				return nil
			}
		} else if !errors.Is(gErr, pgx.ErrNoRows) {
			return fmt.Errorf("lookup notification idempotency: %w", gErr)
		}

		// Resolve recipient target.
		var resolveErr error
		target, destUUID, ownerEmail, resolveErr = d.resolveTargetTx(ctx, qtx, orgUUID, channel, args)
		if resolveErr != nil {
			if !notifID.Valid {
				reason := "no_recipient"
				_, _ = qtx.InsertNotificationPending(ctx, sqlcgen.InsertNotificationPendingParams{
					ID:                newPgUUID(),
					OrganizationID:    orgUUID,
					ProjectID:         projUUID,
					AlertRuleID:       ruleUUID,
					IssueID:           issUUID,
					IdempotencyKey:    idempKey,
					Channel:           string(channel),
					Provider:          providerName,
					DestinationID:     destUUID,
					DestinationLabel:  "unresolvable",
					TriggerType:       args.TriggerType,
					Status:            "suppressed",
					SuppressionReason: &reason,
					CreatedAt:         pgtype.Timestamptz{Time: now, Valid: true},
				})
			}
			suppressed = true
			alreadyDone = true
			return nil
		}

		// Respect user subscriptions / quiet hours if configured for this user & destination.
		if args.RecipientUserID != "" && destUUID.Valid {
			if uUUID, uErr := parseUUID(args.RecipientUserID); uErr == nil {
				if subs, sErr := qtx.ListUserNotificationSubscriptions(ctx, sqlcgen.ListUserNotificationSubscriptionsParams{
					OrganizationID: orgUUID,
					UserID:         uUUID,
				}); sErr == nil {
					for _, sub := range subs {
						if sub.DestinationID != destUUID {
							continue
						}
						if !sub.Enabled || IsInQuietHours(now, sub.QuietHoursStart, sub.QuietHoursEnd, sub.QuietHoursTz) {
							if !notifID.Valid {
								reason := "quiet_hours"
								if !sub.Enabled {
									reason = "unsubscribed"
								}
								_, _ = qtx.InsertNotificationPending(ctx, sqlcgen.InsertNotificationPendingParams{
									ID:                newPgUUID(),
									OrganizationID:    orgUUID,
									ProjectID:         projUUID,
									AlertRuleID:       ruleUUID,
									IssueID:           issUUID,
									IdempotencyKey:    idempKey,
									Channel:           string(channel),
									Provider:          providerName,
									DestinationID:     destUUID,
									DestinationLabel:  target.Label,
									TriggerType:       args.TriggerType,
									Status:            "suppressed",
									SuppressionReason: &reason,
									CreatedAt:         pgtype.Timestamptz{Time: now, Valid: true},
								})
							}
							suppressed = true
							alreadyDone = true
							return nil
						}
					}
				}
			}
		}

		// Create pending notification record BEFORE calling external provider (ADR-004 §3.3).
		if !notifID.Valid {
			row, iErr := qtx.InsertNotificationPending(ctx, sqlcgen.InsertNotificationPendingParams{
				ID:               newPgUUID(),
				OrganizationID:   orgUUID,
				ProjectID:        projUUID,
				AlertRuleID:      ruleUUID,
				IssueID:          issUUID,
				IdempotencyKey:   idempKey,
				Channel:          string(channel),
				Provider:         providerName,
				DestinationID:    destUUID,
				DestinationLabel: target.Label,
				TriggerType:      args.TriggerType,
				Status:           "pending",
				CreatedAt:        pgtype.Timestamptz{Time: now, Valid: true},
			})
			if iErr != nil {
				return fmt.Errorf("insert pending notification: %w", iErr)
			}
			notifID = row.ID
		}
		return nil
	})
	if err != nil {
		return err
	}
	if alreadyDone {
		if suppressed {
			d.observe(channel, OutcomeSuppressed, 0)
		}
		return nil
	}

	// Step 2: Check channel adapter, health degradation (ADR-018 §3.6), and circuit breaker.
	if !hasSender {
		return d.recordFailureAndDecide(ctx, tid, orgUUID, notifID, destUUID, channel, providerName, ownerEmail, args,
			&port.DeliveryError{Class: port.ErrClassPermanent, Code: "channel_not_configured"}, attempt, maxAttempts)
	}
	if d.health != nil && d.health.IsDegraded(channel) {
		return d.recordFailureAndDecide(ctx, tid, orgUUID, notifID, destUUID, channel, providerName, ownerEmail, args,
			&port.DeliveryError{Class: port.ErrClassUnavailable, Code: "channel_unavailable"}, attempt, maxAttempts)
	}
	if !d.breaker.Allow(string(channel)) {
		return d.recordFailureAndDecide(ctx, tid, orgUUID, notifID, destUUID, channel, providerName, ownerEmail, args,
			&port.DeliveryError{Class: port.ErrClassRetryable, Code: "circuit_open", RetryAfter: 15 * time.Second}, attempt, maxAttempts)
	}

	// Metered channels (WhatsApp in the beta) consume the monthly message quota
	// before sending; an exhausted or unavailable quota suppresses the message
	// and sends the alert by email instead (ADR-018 §3.7, CTO #70).
	metered := sender.Capabilities().MeteredMessages && d.quota != nil
	if metered {
		allowed, qErr := d.quota.ReserveMessage(ctx, tid, channel)
		if qErr != nil || !allowed {
			reason := "quota_exceeded"
			if qErr != nil {
				reason = "quota_unavailable"
				d.logger.Warn("message quota unavailable; suppressing metered send", "channel", string(channel), "error", qErr)
			}
			_ = database.WithTenantTx(ctx, d.pool, tid, func(tx pgx.Tx) error {
				_, mErr := d.q.WithTx(tx).MarkNotificationSuppressed(ctx, sqlcgen.MarkNotificationSuppressedParams{
					OrganizationID:    orgUUID,
					ID:                notifID,
					Provider:          providerName,
					SuppressionReason: &reason,
					UpdatedAt:         pgtype.Timestamptz{Time: d.clk.Now().UTC(), Valid: true},
				})
				return mErr
			})
			d.observe(channel, OutcomeSuppressed, 0)
			d.sendEmailFallback(ctx, args, ownerEmail, "[WhatsApp: quota mensal esgotada] ")
			return nil
		}
	}

	issueURL := ""
	if d.appURL != "" && args.IssueID != "" {
		issueURL = fmt.Sprintf("%s/organizations/%s/issues/%s", d.appURL, args.OrganizationID, args.IssueID)
	}
	outMsg := RenderAlert(channel, sender.Capabilities(), AlertContent{
		IdempotencyKey:  idempKey,
		TemplateID:      "alert",
		TemplateVersion: TemplateVersionV1,
		ProjectName:     projectName,
		Environment:     args.Environment,
		TriggerType:     args.TriggerType,
		Level:           args.Level,
		Title:           args.IssueTitle,
		EventCount:      args.EventCount,
		IssueURL:        issueURL,
		TriggeredAt:     args.TriggeredAt,
	})

	// Step 3: External send with explicit timeout.
	sendCtx, sendCancel := context.WithTimeout(ctx, d.sendTimeout)
	defer sendCancel()
	sendStart := d.clk.Now()
	res, sendErr := sender.Send(sendCtx, target, outMsg)
	sendLatency := d.clk.Now().Sub(sendStart)
	if sendErr != nil && metered {
		// The provider did not accept the message: give the reserved unit back.
		releaseCtx, releaseCancel := context.WithTimeout(context.WithoutCancel(ctx), 2*time.Second)
		d.quota.ReleaseMessage(releaseCtx, tid, channel)
		releaseCancel()
	}

	if sendErr == nil {
		d.observe(channel, OutcomeSent, sendLatency)
		d.breaker.RecordSuccess(string(channel))
		sentAt := d.clk.Now().UTC()
		return database.WithTenantTx(ctx, d.pool, tid, func(tx pgx.Tx) error {
			var pID *string
			if res.ProviderMessageID != "" {
				pID = &res.ProviderMessageID
			}
			_, mErr := d.q.WithTx(tx).MarkNotificationSent(ctx, sqlcgen.MarkNotificationSentParams{
				OrganizationID:    orgUUID,
				ID:                notifID,
				Provider:          providerName,
				ProviderMessageID: pID,
				SentAt:            pgtype.Timestamptz{Time: sentAt, Valid: true},
			})
			return mErr
		})
	}

	return d.recordFailureAndDecide(ctx, tid, orgUUID, notifID, destUUID, channel, providerName, ownerEmail, args, sendErr, attempt, maxAttempts)
}

func (d *Dispatcher) recordFailureAndDecide(
	ctx context.Context,
	tid database.TenantID,
	orgUUID pgtype.UUID,
	notifID pgtype.UUID,
	destUUID pgtype.UUID,
	channel port.Channel,
	providerName string,
	ownerEmail string,
	args alerts.AlertNotificationArgs,
	sendErr error,
	attempt int,
	maxAttempts int,
) error {
	class, code, retryAfter := port.ClassifyError(sendErr)
	now := d.clk.Now().UTC()

	isFinal := class == port.ErrClassPermanent || class == port.ErrClassInvalidDestination || class == port.ErrClassUnavailable || (maxAttempts > 0 && attempt >= maxAttempts)
	status := "pending"
	if isFinal {
		status = "failed"
	}
	if class == port.ErrClassRetryable || class == port.ErrClassUnavailable {
		d.breaker.RecordFailure(string(channel))
	}
	if isFinal {
		d.observe(channel, OutcomeFailed, 0)
	} else {
		d.observe(channel, OutcomeRetry, 0)
	}

	_ = database.WithTenantTx(ctx, d.pool, tid, func(tx pgx.Tx) error {
		qtx := d.q.WithTx(tx)
		_, _ = qtx.MarkNotificationAttemptFailed(ctx, sqlcgen.MarkNotificationAttemptFailedParams{
			OrganizationID: orgUUID,
			ID:             notifID,
			Status:         status,
			Provider:       providerName,
			LastErrorCode:  &code,
			UpdatedAt:      pgtype.Timestamptz{Time: now, Valid: true},
		})
		if class == port.ErrClassInvalidDestination && destUUID.Valid {
			if channel == port.ChannelWebPush {
				// Phase 5: automatically remove expired/invalid (404/410) Web Push subscriptions.
				_, _ = tx.Exec(ctx, `DELETE FROM notification_destinations WHERE organization_id = $1 AND id = $2 AND channel = 'webpush'`, orgUUID, destUUID)
			} else {
				reason := code
				_, _ = qtx.DisableNotificationDestination(ctx, sqlcgen.DisableNotificationDestinationParams{
					OrganizationID: orgUUID,
					ID:             destUUID,
					DisabledReason: &reason,
					UpdatedAt:      pgtype.Timestamptz{Time: now, Valid: true},
				})
			}
		}
		return nil
	})

	// ADR-018 §3.6: when WhatsApp instance is unavailable/degraded, fall back immediately
	// to email so the alert is never lost, and cancel retries on the unavailable channel.
	if class == port.ErrClassUnavailable && channel == port.ChannelWhatsApp {
		d.sendEmailFallback(ctx, args, ownerEmail, "[Fallback WhatsApp indisponível] ")
	}

	// TASKS 2.7: if Telegram bot was blocked/removed (403 -> invalid_destination), notify owner by email.
	if class == port.ErrClassInvalidDestination && channel == port.ChannelTelegram && ownerEmail != "" {
		if emailSender, ok := d.senders[port.ChannelEmail]; ok {
			warnCtx, cancel := context.WithTimeout(ctx, d.sendTimeout)
			warnMsg := RenderAlert(port.ChannelEmail, emailSender.Capabilities(), AlertContent{
				TemplateID:      "telegram_disabled",
				TemplateVersion: TemplateVersionV1,
				ProjectName:     "Vigia",
				Environment:     "system",
				TriggerType:     "telegram_disabled",
				Level:           "warning",
				Title:           "O destino Telegram foi desactivado porque o bot foi bloqueado ou removido.",
				EventCount:      1,
				TriggeredAt:     now,
			})
			_, _ = emailSender.Send(warnCtx, port.Destination{
				Channel: port.ChannelEmail,
				Address: ownerEmail,
				Label:   maskEmail(ownerEmail),
			}, warnMsg)
			cancel()
		}
	}

	if class == port.ErrClassPermanent || class == port.ErrClassInvalidDestination || class == port.ErrClassUnavailable {
		return river.JobCancel(sendErr)
	}
	if retryAfter > 0 {
		return river.JobSnooze(RetryDelay(attempt, retryAfter))
	}
	return sendErr
}

// sendEmailFallback sends the alert to the owner's email when the WhatsApp
// message cannot go out, so the alert is never lost (ADR-018 §3.6, §3.7).
func (d *Dispatcher) sendEmailFallback(ctx context.Context, args alerts.AlertNotificationArgs, ownerEmail, titlePrefix string) {
	if ownerEmail == "" {
		return
	}
	emailSender, ok := d.senders[port.ChannelEmail]
	if !ok {
		return
	}
	fbCtx, cancel := context.WithTimeout(ctx, d.sendTimeout)
	defer cancel()
	issueURL := ""
	if d.appURL != "" && args.IssueID != "" {
		issueURL = fmt.Sprintf("%s/organizations/%s/issues/%s", d.appURL, args.OrganizationID, args.IssueID)
	}
	fbMsg := RenderAlert(port.ChannelEmail, emailSender.Capabilities(), AlertContent{
		TemplateID:      "alert_fallback",
		TemplateVersion: TemplateVersionV1,
		ProjectName:     "Vigia",
		Environment:     args.Environment,
		TriggerType:     args.TriggerType,
		Level:           args.Level,
		Title:           titlePrefix + args.IssueTitle,
		EventCount:      args.EventCount,
		IssueURL:        issueURL,
		TriggeredAt:     d.clk.Now().UTC(),
	})
	if _, err := emailSender.Send(fbCtx, port.Destination{
		Channel: port.ChannelEmail,
		Address: ownerEmail,
		Label:   maskEmail(ownerEmail),
	}, fbMsg); err != nil {
		d.logger.Warn("email fallback failed", "error", err)
	}
}

func (d *Dispatcher) resolveTargetTx(
	ctx context.Context,
	qtx *sqlcgen.Queries,
	orgUUID pgtype.UUID,
	channel port.Channel,
	args alerts.AlertNotificationArgs,
) (port.Destination, pgtype.UUID, string, error) {
	// Direct destination UUID format: "dest:<uuid>:<channel>".
	if strings.HasPrefix(args.DestinationKey, "dest:") {
		parts := strings.Split(args.DestinationKey, ":")
		if len(parts) >= 2 {
			if dUUID, err := parseUUID(parts[1]); err == nil {
				row, gErr := qtx.GetNotificationDestinationByID(ctx, sqlcgen.GetNotificationDestinationByIDParams{
					OrganizationID: orgUUID,
					ID:             dUUID,
				})
				if gErr != nil || row.Status != "active" {
					return port.Destination{}, pgtype.UUID{}, "", errors.New("destination inactive or missing")
				}
				addr, decErr := d.decryptDestinationAddress(row.OrganizationID.String(), row.ID.String(), row.ConfigEncrypted)
				if decErr != nil {
					return port.Destination{}, pgtype.UUID{}, "", decErr
				}
				var ownerEmail string
				if row.OwnerUserID.Valid {
					if u, uErr := qtx.GetVerifiedActiveUserByID(ctx, row.OwnerUserID); uErr == nil {
						ownerEmail = u.Email
					}
				}
				verifiedSender := ""
				if row.VerifiedSender != nil {
					verifiedSender = *row.VerifiedSender
				}
				return port.Destination{
					Channel:        port.Channel(row.Channel),
					DestinationID:  row.ID.String(),
					Address:        addr,
					Label:          row.Name,
					VerifiedSender: verifiedSender,
				}, row.ID, ownerEmail, nil
			}
		}
	}

	// Default org owner email resolution (user:<uuid>:email).
	if args.RecipientUserID != "" && channel == port.ChannelEmail {
		uUUID, err := parseUUID(args.RecipientUserID)
		if err != nil {
			return port.Destination{}, pgtype.UUID{}, "", err
		}
		u, err := qtx.GetVerifiedActiveUserByID(ctx, uUUID)
		if err != nil {
			return port.Destination{}, pgtype.UUID{}, "", err
		}
		return port.Destination{
			Channel: port.ChannelEmail,
			Address: u.Email,
			Label:   maskEmail(u.Email),
		}, pgtype.UUID{}, u.Email, nil
	}

	return port.Destination{}, pgtype.UUID{}, "", errors.New("no resolvable target")
}

func (d *Dispatcher) decryptDestinationAddress(orgID, destID string, ciphertext []byte) (string, error) {
	if d.cipher == nil {
		return "", errors.New("notifications: cipher not configured")
	}
	plain, err := d.cipher.Decrypt(crypto.Scope{
		OwnerType: "org",
		OwnerID:   orgID,
		Table:     "notification_destinations",
		Column:    "config_encrypted",
		RecordID:  destID,
	}, ciphertext)
	if err != nil {
		return "", fmt.Errorf("decrypt destination config: %w", err)
	}
	var cfg struct {
		Address string `json:"address"`
		ChatID  string `json:"chat_id"`
	}
	if err := json.Unmarshal(plain, &cfg); err != nil {
		return "", fmt.Errorf("unmarshal destination config: %w", err)
	}
	if cfg.ChatID != "" {
		return cfg.ChatID, nil
	}
	if cfg.Address != "" {
		return cfg.Address, nil
	}
	return "", errors.New("empty destination address")
}

// AlertNotificationWorker adapts Dispatcher to river.Worker[alerts.AlertNotificationArgs].
type AlertNotificationWorker struct {
	river.WorkerDefaults[alerts.AlertNotificationArgs]
	dispatcher *Dispatcher
}

// NewAlertNotificationWorker constructs an AlertNotificationWorker for vigia dispatcher.
func NewAlertNotificationWorker(d *Dispatcher) *AlertNotificationWorker {
	return &AlertNotificationWorker{dispatcher: d}
}

// Work executes a single AlertNotificationArgs job on the notifications queue.
func (w *AlertNotificationWorker) Work(ctx context.Context, job *river.Job[alerts.AlertNotificationArgs]) error {
	return w.dispatcher.DeliverAlert(ctx, job.Args, job.Attempt, job.MaxAttempts)
}

func inferChannelFromDestKey(destKey string) port.Channel {
	switch {
	case strings.HasSuffix(destKey, ":telegram"):
		return port.ChannelTelegram
	case strings.HasSuffix(destKey, ":whatsapp"):
		return port.ChannelWhatsApp
	default:
		return port.ChannelEmail
	}
}

func maskEmail(email string) string {
	at := strings.IndexByte(email, '@')
	if at <= 1 {
		return "***"
	}
	return email[:1] + "***" + email[at:]
}

func parseUUID(s string) (pgtype.UUID, error) {
	var u pgtype.UUID
	if err := u.Scan(strings.TrimSpace(s)); err != nil {
		return pgtype.UUID{}, err
	}
	return u, nil
}

func newPgUUID() pgtype.UUID {
	var u pgtype.UUID
	_ = u.Scan(uuid.NewString())
	return u
}
