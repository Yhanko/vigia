//go:build integration

package notifications_test

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgtype"
	"github.com/riverqueue/river"
	"github.com/testcontainers/testcontainers-go"
	"github.com/testcontainers/testcontainers-go/wait"

	"github.com/Yhanko/vigia/internal/api"
	"github.com/Yhanko/vigia/internal/modules/alerts"
	"github.com/Yhanko/vigia/internal/modules/identity"
	"github.com/Yhanko/vigia/internal/modules/notifications"
	"github.com/Yhanko/vigia/internal/modules/notifications/port"
	"github.com/Yhanko/vigia/internal/modules/organizations"
	"github.com/Yhanko/vigia/internal/platform/clock"
	"github.com/Yhanko/vigia/internal/platform/crypto"
	"github.com/Yhanko/vigia/internal/platform/database"
	"github.com/Yhanko/vigia/migrations"
)

const timescaleImage = "timescale/timescaledb:2.32.1-pg18@sha256:70e6526ad8e31e3f4833f2c5863b50b92d7a6bee4d432ad1f660e2c6dd956d94"

type fakeSender struct {
	channel  port.Channel
	provider string
	caps     port.Capabilities
	calls    atomic.Int32
	fn       func(ctx context.Context, dest port.Destination, msg port.OutboundMessage) (port.SendResult, error)
}

func (f *fakeSender) Channel() port.Channel           { return f.channel }
func (f *fakeSender) Provider() string                { return f.provider }
func (f *fakeSender) Capabilities() port.Capabilities { return f.caps }
func (f *fakeSender) Send(ctx context.Context, dest port.Destination, msg port.OutboundMessage) (port.SendResult, error) {
	f.calls.Add(1)
	return f.fn(ctx, dest, msg)
}

type fakeInbound struct {
	secret string
}

func (f *fakeInbound) Channel() port.Channel { return port.ChannelTelegram }
func (f *fakeInbound) Provider() string      { return "fakebot" }
func (f *fakeInbound) Route() string         { return "/integrations/telegram/fakebot/webhook" }
func (f *fakeInbound) Verify(r *http.Request, _ []byte) error {
	if r.Header.Get("X-Fake-Secret") != f.secret {
		return errors.New("bad secret")
	}
	return nil
}
func (f *fakeInbound) Parse(body []byte) ([]port.InboundEvent, error) {
	var p struct {
		Token     string `json:"token"`
		ChatID    string `json:"chat_id"`
		ChatTitle string `json:"chat_title"`
	}
	if err := json.Unmarshal(body, &p); err != nil {
		return nil, err
	}
	return []port.InboundEvent{{
		Type:       port.EventLinkAccount,
		Channel:    port.ChannelTelegram,
		Provider:   "fakebot",
		Address:    p.ChatID,
		Token:      p.Token,
		ChatTitle:  p.ChatTitle,
		OccurredAt: time.Now().UTC(),
	}}, nil
}

// TestNotificationsDomainDispatcherInboundAndCTO61 verifies the provider-agnostic
// notifications domain (TASKS 2.6, 2.7, CTO #61, ADR-020) without importing any
// concrete provider adapter package:
//   - CTO #61: alert_rules CHECK (target_kind='policy' requires notification_policy_id) & composite FK
//   - Idempotency: retrying an already-sent notification sends ZERO duplicates
//   - Provider column persistence: notifications.provider populated from sender.Provider()
//   - Simulated failures: 5xx retryable, 429 RetryAfter (JobSnooze), DLQ (failed on max attempts)
//   - InboundHTTPHandler: invalid secret -> 401, valid link -> encrypted chat_id, replay rejected
//   - Telegram invalid_destination (403) -> destination disabled + owner warned via email sender.
func TestNotificationsDomainDispatcherInboundAndCTO61(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()

	pgCtr, err := testcontainers.Run(ctx, timescaleImage,
		testcontainers.WithEnv(map[string]string{
			"POSTGRES_USER":        "vigia_admin",
			"POSTGRES_PASSWORD":    "test_admin_password",
			"POSTGRES_DB":          "vigia",
			"POSTGRES_INITDB_ARGS": "--nosync --set fsync=off",
			"NO_TS_TUNE":           "true",
		}),
		testcontainers.WithExposedPorts("5432/tcp"),
		testcontainers.WithWaitStrategyAndDeadline(
			2*time.Minute,
			wait.ForLog("database system is ready to accept connections").WithOccurrence(2).WithStartupTimeout(2*time.Minute),
			wait.ForListeningPort("5432/tcp").WithStartupTimeout(2*time.Minute),
		),
	)
	if err != nil {
		t.Fatalf("start timescaledb: %v", err)
	}
	t.Cleanup(func() { _ = testcontainers.TerminateContainer(pgCtr) })

	pgHost, _ := pgCtr.Host(ctx)
	pgPort, _ := pgCtr.MappedPort(ctx, "5432/tcp")
	adminDSN := fmt.Sprintf("postgres://vigia_admin:test_admin_password@%s:%s/vigia?sslmode=disable", pgHost, pgPort.Port())
	if err := database.EnsureRoles(ctx, adminDSN, "test_app_password"); err != nil {
		t.Fatalf("EnsureRoles: %v", err)
	}
	if err := database.Migrate(ctx, adminDSN, migrations.FS, "up"); err != nil {
		t.Fatalf("Migrate up: %v", err)
	}

	adminPool, err := database.NewPool(ctx, adminDSN, database.PoolOptions{MaxConns: 4, StatementTimeout: 10 * time.Second})
	if err != nil {
		t.Fatalf("admin pool: %v", err)
	}
	t.Cleanup(adminPool.Close)

	appDSN := fmt.Sprintf("postgres://vigia_app:test_app_password@%s:%s/vigia?sslmode=disable", pgHost, pgPort.Port())
	pool, err := database.NewPool(ctx, appDSN, database.PoolOptions{MaxConns: 8, StatementTimeout: 10 * time.Second})
	if err != nil {
		t.Fatalf("app pool: %v", err)
	}
	t.Cleanup(pool.Close)

	rawKey := make([]byte, 32)
	_, _ = rand.Read(rawKey)
	kr, err := crypto.ParseKeyring([]byte("k1:" + hex.EncodeToString(rawKey)))
	if err != nil {
		t.Fatalf("ParseKeyring: %v", err)
	}
	enc, err := crypto.NewEnvelopeEncrypter(kr)
	if err != nil {
		t.Fatalf("NewEnvelopeEncrypter: %v", err)
	}

	userA, orgA, orgB, projA := uuid.New(), uuid.New(), uuid.New(), uuid.New()
	_, err = adminPool.Exec(ctx, `INSERT INTO users (id, email, name, password_hash, status, email_verified_at) VALUES ($1, 'owner@vigia.ao', 'Owner A', 'h', 'active', now())`, userA)
	if err != nil {
		t.Fatalf("seed user: %v", err)
	}
	_, err = adminPool.Exec(ctx, `INSERT INTO organizations (id, name, slug, status) VALUES ($1, 'Org A', 'org-a', 'active'), ($2, 'Org B', 'org-b', 'active')`, orgA, orgB)
	if err != nil {
		t.Fatalf("seed orgs: %v", err)
	}
	_, err = adminPool.Exec(ctx, `INSERT INTO memberships (id, organization_id, user_id, role, status) VALUES ($1, $2, $3, 'owner', 'active')`, uuid.New(), orgA, userA)
	if err != nil {
		t.Fatalf("seed membership: %v", err)
	}
	_, err = adminPool.Exec(ctx, `INSERT INTO projects (id, organization_id, public_id, name, slug, platform, status) VALUES ($1, $2, 5501, 'Checkout API', 'checkout-api', 'go', 'active')`, projA, orgA)
	if err != nil {
		t.Fatalf("seed project: %v", err)
	}

	// 1. CTO #61: CHECK + composite FK on alert_rules.notification_policy_id.
	t.Run("CTO #61 alert_rules policy CHECK and composite FK", func(t *testing.T) {
		_, checkErr := adminPool.Exec(ctx, `
			INSERT INTO alert_rules (id, organization_id, project_id, name, rule_type, target_kind, notification_policy_id)
			VALUES ($1, $2, $3, 'Bad policy rule', 'new_issue', 'policy', NULL)
		`, uuid.New(), orgA, projA)
		var pgErr *pgconn.PgError
		if !errors.As(checkErr, &pgErr) || pgErr.Code != "23514" {
			t.Fatalf("CTO #61: expected CHECK violation 23514 for target_kind=policy with NULL policy_id, got %v", checkErr)
		}

		polB := uuid.New()
		if _, err := adminPool.Exec(ctx, `INSERT INTO notification_policies (id, organization_id, name) VALUES ($1, $2, 'Org B Pol')`, polB, orgB); err != nil {
			t.Fatalf("seed orgB policy: %v", err)
		}
		_, fkErr := adminPool.Exec(ctx, `
			INSERT INTO alert_rules (id, organization_id, project_id, name, rule_type, target_kind, notification_policy_id)
			VALUES ($1, $2, $3, 'Cross-org policy rule', 'new_issue', 'policy', $4)
		`, uuid.New(), orgA, projA, polB)
		var pgFKErr *pgconn.PgError
		if !errors.As(fkErr, &pgFKErr) || pgFKErr.Code != "23503" {
			t.Fatalf("CTO #61: expected FK violation 23503 for cross-org policy_id, got %v", fkErr)
		}
	})

	// 2. Retries, 429 snooze, DLQ, provider persistence, and zero-duplicate idempotency.
	t.Run("retries, 429 snooze, DLQ, provider column, and idempotency", func(t *testing.T) {
		fc := clock.NewFake(time.Date(2026, 11, 28, 14, 0, 0, 0, time.UTC))
		mode := atomic.Int32{} // 0=ok, 1=500, 2=429
		fakeEmail := &fakeSender{
			channel:  port.ChannelEmail,
			provider: "fake-mail",
			fn: func(_ context.Context, _ port.Destination, _ port.OutboundMessage) (port.SendResult, error) {
				switch mode.Load() {
				case 1:
					return port.SendResult{}, &port.DeliveryError{Class: port.ErrClassRetryable, Code: "http_500"}
				case 2:
					return port.SendResult{}, &port.DeliveryError{Class: port.ErrClassRetryable, Code: "http_429", RetryAfter: 12 * time.Second}
				default:
					return port.SendResult{ProviderMessageID: "msg-ok-1"}, nil
				}
			},
		}
		disp, err := notifications.NewDispatcher(notifications.DispatcherConfig{
			Pool: pool, Senders: []port.Sender{fakeEmail}, Cipher: enc, AppURL: "https://app.vigia.ao", Clock: fc,
		})
		if err != nil {
			t.Fatalf("NewDispatcher: %v", err)
		}

		baseArgs := alerts.AlertNotificationArgs{
			DispatchID:      uuid.NewString(),
			OrganizationID:  orgA.String(),
			ProjectID:       projA.String(),
			IssueTitle:      "ZeroDivisionError",
			TriggerType:     "new_issue",
			Environment:     "production",
			Level:           "error",
			EventCount:      1,
			RecipientUserID: userA.String(),
			DestinationKey:  "user:" + userA.String() + ":email",
			TriggeredAt:     fc.Now(),
		}

		mode.Store(1)
		if err := disp.DeliverAlert(ctx, baseArgs, 1, 3); err == nil {
			t.Fatalf("expected error on 500")
		}
		mode.Store(2)
		err429 := disp.DeliverAlert(ctx, baseArgs, 2, 3)
		var snoozeErr *river.JobSnoozeError
		if !errors.As(err429, &snoozeErr) {
			t.Fatalf("expected JobSnoozeError on 429, got %v", err429)
		}
		mode.Store(1)
		_ = disp.DeliverAlert(ctx, baseArgs, 3, 3)
		var st, prov string
		if err := adminPool.QueryRow(ctx, `SELECT status, provider FROM notifications WHERE idempotency_key = $1`, "alert:"+baseArgs.DispatchID).Scan(&st, &prov); err != nil || st != "failed" || prov != "fake-mail" {
			t.Fatalf("expected status=failed provider=fake-mail on DLQ, got status=%q provider=%q err=%v", st, prov, err)
		}

		// New notification succeeds once; duplicate retry MUST NOT call provider a 2nd time.
		idempArgs := baseArgs
		idempArgs.DispatchID = uuid.NewString()
		mode.Store(0)
		beforeCalls := fakeEmail.calls.Load()
		if err := disp.DeliverAlert(ctx, idempArgs, 1, 3); err != nil {
			t.Fatalf("first send: %v", err)
		}
		if err := disp.DeliverAlert(ctx, idempArgs, 2, 3); err != nil {
			t.Fatalf("duplicate retry: %v", err)
		}
		if got := fakeEmail.calls.Load() - beforeCalls; got != 1 {
			t.Fatalf("idempotency broken: expected 1 provider call, got %d", got)
		}
	})

	// 3. Generic InboundHTTPHandler + encrypted chat_id + replay prevention + 403 disable + owner email warning.
	t.Run("InboundHTTPHandler security, encrypted chat_id, replay rejection, and 403 disable", func(t *testing.T) {
		tidA, _ := database.ParseTenantID(orgA.String())
		actorA := organizations.Actor{UserID: userA.String(), Email: "owner@vigia.ao"}
		token, linkURL, _, err := notifications.CreateTelegramLinkToken(ctx, pool, tidA, actorA, "user_chat", "", "VigiaTestBot", clock.System{})
		if err != nil || !strings.Contains(linkURL, "https://t.me/VigiaTestBot?start="+token) {
			t.Fatalf("CreateTelegramLinkToken: url=%q err=%v", linkURL, err)
		}

		wh, err := notifications.NewInboundHTTPHandler(notifications.InboundHTTPConfig{
			Handler: &fakeInbound{secret: "super-secret-token"},
			Pool:    pool,
			Cipher:  enc,
		})
		if err != nil {
			t.Fatalf("NewInboundHTTPHandler: %v", err)
		}

		payload := []byte(fmt.Sprintf(`{"token":%q,"chat_id":"987654321","chat_title":"Alice"}`, token))

		badReq := httptest.NewRequest(http.MethodPost, wh.Route(), bytes.NewReader(payload))
		badReq.Header.Set("X-Fake-Secret", "wrong-secret")
		badRec := httptest.NewRecorder()
		wh.ServeHTTP(badRec, badReq)
		if badRec.Code != http.StatusUnauthorized {
			t.Fatalf("expected 401 on invalid webhook secret, got %d", badRec.Code)
		}

		okReq := httptest.NewRequest(http.MethodPost, wh.Route(), bytes.NewReader(payload))
		okReq.Header.Set("X-Fake-Secret", "super-secret-token")
		okRec := httptest.NewRecorder()
		wh.ServeHTTP(okRec, okReq)
		if okRec.Code != http.StatusOK {
			t.Fatalf("expected 200 on valid webhook, got %d", okRec.Code)
		}

		// Replay same token -> must NOT create a 2nd destination.
		repReq := httptest.NewRequest(http.MethodPost, wh.Route(), bytes.NewReader(payload))
		repReq.Header.Set("X-Fake-Secret", "super-secret-token")
		repRec := httptest.NewRecorder()
		wh.ServeHTTP(repRec, repReq)

		var destCount int
		var destID string
		var cfgEnc []byte
		if err := adminPool.QueryRow(ctx, `SELECT count(*) FROM notification_destinations WHERE organization_id = $1 AND channel = 'telegram'`, orgA).Scan(&destCount); err != nil || destCount != 1 {
			t.Fatalf("expected 1 telegram destination (replay prevented), got %d err=%v", destCount, err)
		}
		if err := adminPool.QueryRow(ctx, `SELECT id::text, config_encrypted FROM notification_destinations WHERE organization_id = $1 AND channel = 'telegram' LIMIT 1`, orgA).Scan(&destID, &cfgEnc); err != nil {
			t.Fatalf("fetch telegram dest: %v", err)
		}
		if bytes.Contains(cfgEnc, []byte("987654321")) {
			t.Fatalf("SECURITY FAILURE: chat_id stored in plaintext!")
		}

		var gotHTML string
		tgBlocked := &fakeSender{
			channel:  port.ChannelTelegram,
			provider: "fake-tg",
			caps:     port.Capabilities{MaxBodyRunes: 4096},
			fn: func(_ context.Context, _ port.Destination, msg port.OutboundMessage) (port.SendResult, error) {
				gotHTML = msg.HTMLBody
				return port.SendResult{}, &port.DeliveryError{Class: port.ErrClassInvalidDestination, Code: "telegram_403_blocked"}
			},
		}
		warnEmailCount := atomic.Int32{}
		warnEmail := &fakeSender{
			channel:  port.ChannelEmail,
			provider: "fake-mail",
			fn: func(_ context.Context, _ port.Destination, _ port.OutboundMessage) (port.SendResult, error) {
				warnEmailCount.Add(1)
				return port.SendResult{ProviderMessageID: "warn-1"}, nil
			},
		}
		disp, _ := notifications.NewDispatcher(notifications.DispatcherConfig{
			Pool: pool, Senders: []port.Sender{tgBlocked, warnEmail}, Cipher: enc,
		})
		err403 := disp.DeliverAlert(ctx, alerts.AlertNotificationArgs{
			DispatchID:     uuid.NewString(),
			OrganizationID: orgA.String(),
			ProjectID:      projA.String(),
			IssueTitle:     "XSS <script>alert(1)</script> & error",
			TriggerType:    "new_issue",
			Environment:    "production",
			Level:          "error",
			EventCount:     1,
			DestinationKey: "dest:" + destID + ":telegram",
			TriggeredAt:    time.Now().UTC(),
		}, 1, 8)
		var cancelErr *river.JobCancelError
		if !errors.As(err403, &cancelErr) {
			t.Fatalf("expected JobCancelError on Telegram 403, got %v", err403)
		}
		if strings.Contains(gotHTML, "<script>") || !strings.Contains(gotHTML, "&lt;script&gt;") {
			t.Fatalf("Telegram message did not escape HTML: %s", gotHTML)
		}
		if warnEmailCount.Load() != 1 {
			t.Fatalf("expected owner to be emailed on Telegram 403, got %d emails", warnEmailCount.Load())
		}
		var destStatus string
		if err := adminPool.QueryRow(ctx, `SELECT status FROM notification_destinations WHERE id = $1`, destID).Scan(&destStatus); err != nil || destStatus != "disabled" {
			t.Fatalf("expected Telegram destination disabled after 403, got %q err=%v", destStatus, err)
		}
	})

	// 4. CTO #63: retention of notifications (> 90d) and telegram_link_tokens (used or expired > 7d)
	// via purge_retention_batch, plus CTO #46 guard (p_now = now() + 10y cannot delete recent rows).
	t.Run("CTO #63 retention for notifications and telegram_link_tokens", func(t *testing.T) {
		oldNotifID := uuid.New()
		freshNotifID := uuid.New()
		if _, err := adminPool.Exec(ctx, `
			INSERT INTO notifications (id, organization_id, idempotency_key, channel, provider, destination_label, trigger_type, status, created_at, updated_at)
			VALUES
				($1, $2, 'ret-old', 'email', 'smtp', 'a***@x.ao', 'new_issue', 'sent', now() - INTERVAL '95 days', now() - INTERVAL '95 days'),
				($3, $2, 'ret-fresh', 'email', 'smtp', 'a***@x.ao', 'new_issue', 'sent', now() - INTERVAL '5 days', now() - INTERVAL '5 days')
		`, oldNotifID, orgA, freshNotifID); err != nil {
			t.Fatalf("seed notifications for retention: %v", err)
		}

		expiredTokID := uuid.New()
		usedTokID := uuid.New()
		freshTokID := uuid.New()
		if _, err := adminPool.Exec(ctx, `
			INSERT INTO telegram_link_tokens (id, organization_id, user_id, purpose, token_hash, expires_at, used_at, created_at)
			VALUES
				($1, $2, $3, 'user_chat', sha256('ret-expired-tok'::bytea), now() - INTERVAL '8 days', NULL, now() - INTERVAL '9 days'),
				($4, $2, $3, 'user_chat', sha256('ret-used-tok'::bytea), now() + INTERVAL '1 day', now() - INTERVAL '8 days', now() - INTERVAL '9 days'),
				($5, $2, $3, 'user_chat', sha256('ret-fresh-tok'::bytea), now() + INTERVAL '10 minutes', NULL, now())
		`, expiredTokID, orgA, userA, usedTokID, freshTokID); err != nil {
			t.Fatalf("seed telegram tokens for retention: %v", err)
		}

		// Call as vigia_app with future p_now (now() + 10 years): CTO #46 must clamp to now().
		var delNotif, delTgTok int64
		if err := pool.QueryRow(ctx, `
			SELECT deleted_notifications, deleted_telegram_tokens
			FROM purge_retention_batch(now() + INTERVAL '10 years', 5000)
		`).Scan(&delNotif, &delTgTok); err != nil {
			t.Fatalf("purge_retention_batch: %v", err)
		}
		if delNotif != 1 || delTgTok != 2 {
			t.Fatalf("expected deleted_notifications=1 deleted_telegram_tokens=2, got notif=%d tg=%d", delNotif, delTgTok)
		}

		var freshNotifExists, freshTokExists bool
		_ = adminPool.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM notifications WHERE id = $1)`, freshNotifID).Scan(&freshNotifExists)
		_ = adminPool.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM telegram_link_tokens WHERE id = $1)`, freshTokID).Scan(&freshTokExists)
		if !freshNotifExists || !freshTokExists {
			t.Fatalf("CTO #46/#63 violated: recent rows were deleted (notif=%v tok=%v)", freshNotifExists, freshTokExists)
		}
	})

	// 5. CTO #65: real inbound event effects across organizations using blind HMAC lookup:
	// opt_out (multi-org + confirmation), bounced_hard, complaint, bounced_soft (5 in 72h),
	// unsubscribed, opt_in_reply (wrong phone rejected, wrong code attempts, valid verify, replay rejected),
	// and connection_down / connection_up updating HealthMonitor.
	t.Run("CTO #65 real inbound event effects (opt-out, bounces, complaint, unsubscribe, opt-in, health)", func(t *testing.T) {
		pepper := []byte("0123456789abcdef0123456789abcdef")
		previousPepper := []byte("fedcba9876543210fedcba9876543210")
		fc := clock.NewFake(time.Now().UTC())

		waConfirmCount := atomic.Int32{}
		waSender := &fakeSender{
			channel:  port.ChannelWhatsApp,
			provider: "fake-wa",
			fn: func(_ context.Context, _ port.Destination, _ port.OutboundMessage) (port.SendResult, error) {
				waConfirmCount.Add(1)
				return port.SendResult{ProviderMessageID: "confirm-1"}, nil
			},
		}
		healthMon := notifications.NewHealthMonitor([]port.Sender{waSender}, 2*time.Minute, fc, nil)

		var currentEvents []port.InboundEvent
		dynInbound := &dynamicInboundHandler{
			channel:  port.ChannelWhatsApp,
			provider: "fake-prov",
			eventsFn: func() []port.InboundEvent { return currentEvents },
		}

		wh, err := notifications.NewInboundHTTPHandler(notifications.InboundHTTPConfig{
			Handler:       dynInbound,
			Pool:          pool,
			Cipher:        enc,
			AddressPepper: pepper,

			SecondaryAddressPepper: previousPepper,

			Health:         healthMon,
			Senders:        []port.Sender{waSender},
			VerifiedSender: "+244900000000",
			Clock:          fc,
		})
		if err != nil {
			t.Fatalf("NewInboundHTTPHandler: %v", err)
		}
		dispatchEvents := func(evs ...port.InboundEvent) {
			currentEvents = evs
			req := httptest.NewRequest(http.MethodPost, wh.Route(), bytes.NewReader([]byte(`{}`)))
			rec := httptest.NewRecorder()
			wh.ServeHTTP(rec, req)
			if rec.Code != http.StatusOK {
				t.Fatalf("webhook returned %d", rec.Code)
			}
		}

		seedDest := func(orgID uuid.UUID, ch port.Channel, addr, status string) uuid.UUID {
			id := uuid.New()
			hmacIdx := notifications.ComputeAddressHMAC(pepper, ch, addr)
			if _, err := adminPool.Exec(ctx, `
				INSERT INTO notification_destinations (id, organization_id, owner_user_id, channel, name, config_encrypted, address_hmac, status)
				VALUES ($1, $2, $3, $4, $5, '\x01', $6, $7)
			`, id, orgID, userA, string(ch), "dest-"+string(ch), hmacIdx, status); err != nil {
				t.Fatalf("seed dest: %v", err)
			}
			return id
		}
		getDestStatus := func(id uuid.UUID) (string, string) {
			var st string
			var reason *string
			if err := adminPool.QueryRow(ctx, `SELECT status, disabled_reason FROM notification_destinations WHERE id = $1`, id).Scan(&st, &reason); err != nil {
				t.Fatalf("getDestStatus: %v", err)
			}
			r := ""
			if reason != nil {
				r = *reason
			}
			return st, r
		}

		// 5a. Email hard_bounce & complaint -> disabled.
		hardID := seedDest(orgA, port.ChannelEmail, "hard@example.com", "active")
		dispatchEvents(port.InboundEvent{Type: port.EventBouncedHard, Channel: port.ChannelEmail, Provider: "brevo", Address: "HARD@EXAMPLE.COM"})
		if st, r := getDestStatus(hardID); st != "disabled" || r != "bounced_hard" {
			t.Fatalf("hard_bounce: got status=%q reason=%q", st, r)
		}

		spamID := seedDest(orgA, port.ChannelEmail, "spam@example.com", "active")
		dispatchEvents(port.InboundEvent{Type: port.EventComplaint, Channel: port.ChannelEmail, Provider: "brevo", Address: "spam@example.com"})
		if st, r := getDestStatus(spamID); st != "disabled" || r != "complaint" {
			t.Fatalf("complaint: got status=%q reason=%q", st, r)
		}

		// 5b. Email soft_bounce -> 4 stay active, 5th within 72h disables.
		softID := seedDest(orgA, port.ChannelEmail, "soft@example.com", "active")
		for i := 1; i <= 4; i++ {
			dispatchEvents(port.InboundEvent{Type: port.EventBouncedSoft, Channel: port.ChannelEmail, Provider: "brevo", Address: "soft@example.com"})
			if st, _ := getDestStatus(softID); st != "active" {
				t.Fatalf("soft_bounce #%d should keep active, got %q", i, st)
			}
		}
		dispatchEvents(port.InboundEvent{Type: port.EventBouncedSoft, Channel: port.ChannelEmail, Provider: "brevo", Address: "soft@example.com"})
		if st, r := getDestStatus(softID); st != "disabled" || r != "soft_bounce_limit" {
			t.Fatalf("soft_bounce #5 should disable, got status=%q reason=%q", st, r)
		}

		// 5c. Email unsubscribed -> disables alert subscription + destination (never deletes user).
		unsubID := seedDest(orgA, port.ChannelEmail, "unsub@example.com", "active")
		if _, err := adminPool.Exec(ctx, `INSERT INTO notification_subscriptions (id, organization_id, user_id, destination_id, enabled) VALUES ($1, $2, $3, $4, true)`, uuid.New(), orgA, userA, unsubID); err != nil {
			t.Fatalf("seed sub: %v", err)
		}
		dispatchEvents(port.InboundEvent{Type: port.EventUnsubscribed, Channel: port.ChannelEmail, Provider: "brevo", Address: "unsub@example.com"})
		var subEnabled bool
		_ = adminPool.QueryRow(ctx, `SELECT enabled FROM notification_subscriptions WHERE destination_id = $1`, unsubID).Scan(&subEnabled)
		if st, _ := getDestStatus(unsubID); st != "disabled" || subEnabled {
			t.Fatalf("unsubscribed: expected disabled & subEnabled=false, got st=%q sub=%v", st, subEnabled)
		}

		// 5d. Multi-org opt_out (WhatsApp PARAR): disables destination in BOTH orgA and orgB + sends confirmation!
		waOrgA := seedDest(orgA, port.ChannelWhatsApp, "+244923111222", "active")
		waOrgB := seedDest(orgB, port.ChannelWhatsApp, "+244923111222", "active")
		// orgB's was stored before the pepper was replaced (CTO #120).
		if _, err := adminPool.Exec(ctx, `UPDATE notification_destinations SET address_hmac = $1 WHERE id = $2`,
			notifications.ComputeAddressHMAC(previousPepper, port.ChannelWhatsApp, "+244923111222"), waOrgB); err != nil {
			t.Fatal(err)
		}
		beforeConf := waConfirmCount.Load()
		dispatchEvents(port.InboundEvent{Type: port.EventOptOut, Channel: port.ChannelWhatsApp, Provider: "electrosoftware", Address: "+244923111222", Reason: "whatsapp_opt_out"})
		if stA, _ := getDestStatus(waOrgA); stA != "disabled" {
			t.Fatalf("multi-org opt_out orgA expected disabled, got %q", stA)
		}
		if stB, _ := getDestStatus(waOrgB); stB != "disabled" {
			t.Fatalf("multi-org opt_out orgB expected disabled, got %q", stB)
		}
		if waConfirmCount.Load() != beforeConf+1 {
			t.Fatalf("expected 1 opt-out confirmation sent, got %d", waConfirmCount.Load()-beforeConf)
		}

		// 5e. WhatsApp opt_in_reply: wrong phone rejected, wrong code increments attempts, valid verifies + replay rejected.
		pendingWA := seedDest(orgA, port.ChannelWhatsApp, "+244923999888", "pending_verification")
		phoneHMAC := notifications.ComputeAddressHMAC(pepper, port.ChannelWhatsApp, "+244923999888")
		codeSum := sha256.Sum256([]byte("654321"))
		chalID := uuid.New()
		if _, err := adminPool.Exec(ctx, `
			INSERT INTO whatsapp_optin_challenges (id, organization_id, user_id, destination_id, phone_hmac, code_hash, expires_at, created_at)
			VALUES ($1, $2, $3, $4, $5, $6, $7, $8)
		`, chalID, orgA, userA, pendingWA, phoneHMAC, codeSum[:], fc.Now().Add(10*time.Minute), fc.Now()); err != nil {
			t.Fatalf("seed optin challenge: %v", err)
		}

		// Wrong phone -> stays pending_verification.
		dispatchEvents(port.InboundEvent{Type: port.EventOptInReply, Channel: port.ChannelWhatsApp, Provider: "electrosoftware", Address: "+244923000000", Token: "654321"})
		if st, _ := getDestStatus(pendingWA); st != "pending_verification" {
			t.Fatalf("opt-in with wrong phone must NOT verify, got %q", st)
		}
		// Wrong code -> increments attempts, stays pending.
		dispatchEvents(port.InboundEvent{Type: port.EventOptInReply, Channel: port.ChannelWhatsApp, Provider: "electrosoftware", Address: "+244923999888", Token: "000000"})
		var attempts int
		_ = adminPool.QueryRow(ctx, `SELECT attempts FROM whatsapp_optin_challenges WHERE id = $1`, chalID).Scan(&attempts)
		if attempts != 1 {
			t.Fatalf("expected attempts=1 after wrong code, got %d", attempts)
		}
		// Correct phone + correct code -> verified + verified_sender set + confirmation sent!
		beforeOptInConf := waConfirmCount.Load()
		dispatchEvents(port.InboundEvent{Type: port.EventOptInReply, Channel: port.ChannelWhatsApp, Provider: "electrosoftware", Address: "+244923999888", Token: "654321"})
		var vs *string
		_ = adminPool.QueryRow(ctx, `SELECT verified_sender FROM notification_destinations WHERE id = $1`, pendingWA).Scan(&vs)
		if st, _ := getDestStatus(pendingWA); st != "active" || vs == nil || *vs != "+244900000000" {
			t.Fatalf("expected active destination with verified_sender, got st=%q vs=%v", st, vs)
		}
		if waConfirmCount.Load() != beforeOptInConf+1 {
			t.Fatalf("expected 1 opt-in confirmation sent")
		}
		// Replay same code -> zero additional confirmations!
		dispatchEvents(port.InboundEvent{Type: port.EventOptInReply, Channel: port.ChannelWhatsApp, Provider: "electrosoftware", Address: "+244923999888", Token: "654321"})
		if waConfirmCount.Load() != beforeOptInConf+1 {
			t.Fatalf("replay of opt-in code must have no effect")
		}

		// 5f. connection_down & connection_up update HealthMonitor immediately.
		dispatchEvents(port.InboundEvent{Type: port.EventConnectionDown, Channel: port.ChannelWhatsApp, Provider: "electrosoftware", Reason: "instance_closed"})
		if !healthMon.IsDegraded(port.ChannelWhatsApp) {
			t.Fatal("expected HealthMonitor degraded after connection_down")
		}
		dispatchEvents(port.InboundEvent{Type: port.EventConnectionUp, Channel: port.ChannelWhatsApp, Provider: "electrosoftware"})
		if healthMon.IsDegraded(port.ChannelWhatsApp) {
			t.Fatal("expected HealthMonitor healthy after connection_up")
		}
	})

	t.Run("6. CTO #66 HTTP API handler (destinations, telegram, whatsapp opt-in, subscriptions, history, isolation)", func(t *testing.T) {
		fc := clock.NewFake(time.Now().UTC().Add(48 * time.Hour))
		pepper := bytes.Repeat([]byte{0x44}, 32)
		orgSvc, err := organizations.NewService(organizations.ServiceConfig{
			Pool:  pool,
			Clock: fc,
		})
		if err != nil {
			t.Fatalf("organizations.NewService: %v", err)
		}

		// Create a second user in orgA to test owner-only isolation.
		userB := uuid.New()
		if _, err := adminPool.Exec(ctx, `
			INSERT INTO users (id, email, name, password_hash, status, email_verified_at)
			VALUES ($1, 'other@example.com', 'Other User', 'hash', 'active', now())
		`, userB); err != nil {
			t.Fatalf("seed userB: %v", err)
		}
		if _, err := adminPool.Exec(ctx, `
			INSERT INTO memberships (id, organization_id, user_id, role, status)
			VALUES ($1, $2, $3, 'member', 'active')
		`, uuid.New(), orgA, userB); err != nil {
			t.Fatalf("seed userB membership: %v", err)
		}

		h, err := notifications.NewHandler(notifications.HandlerConfig{
			Pool:          pool,
			Authorizer:    orgSvc,
			Cipher:        enc,
			AddressPepper: pepper,
			DeliveryReceipts: map[port.Channel]bool{
				port.ChannelEmail:    false,
				port.ChannelWhatsApp: false,
			},
			BotUsername:          "vigia_test_bot",
			WhatsAppSenderNumber: "+244900000000",
			Clock:                fc,
		})
		if err != nil {
			t.Fatalf("NewHandler: %v", err)
		}

		ctxUserA := identity.WithActiveSession(ctx, identity.ActiveSession{
			ID:     uuid.NewString(),
			UserID: userA.String(),
		})
		ctxUserB := identity.WithActiveSession(ctx, identity.ActiveSession{
			ID:     uuid.NewString(),
			UserID: userB.String(),
		})

		// 6a. Create email destination.
		createBody := `{"name":"Alerta Email","email":"oncall@vigia.ao"}`
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodPost, "/api/v1/organizations/"+orgA.String()+"/notification-destinations/email", strings.NewReader(createBody)).WithContext(ctxUserA)
		h.CreateEmailNotificationDestination(rec, req, orgA.String(), api.CreateEmailNotificationDestinationParams{})
		if rec.Code != http.StatusCreated {
			t.Fatalf("create email dest: expected 201, got %d (%s)", rec.Code, rec.Body.String())
		}
		var createdDest api.NotificationDestinationResponse
		if err := json.Unmarshal(rec.Body.Bytes(), &createdDest); err != nil {
			t.Fatalf("decode created dest: %v", err)
		}
		if createdDest.Channel != api.NotificationDestinationResponseChannelEmail || createdDest.Status != api.NotificationDestinationResponseStatusActive {
			t.Fatalf("unexpected created dest: %+v", createdDest)
		}

		// 6a-bis. With the plan limit reached, none of the three ways to add a
		// destination works, and nothing is written.
		full, err := notifications.NewHandler(notifications.HandlerConfig{
			Pool: pool, Authorizer: orgSvc, Limiter: fullLimiter{}, Cipher: enc, AddressPepper: pepper,
			BotUsername: "vigia_test_bot", WhatsAppSenderNumber: "+244900000000", Clock: fc,
		})
		if err != nil {
			t.Fatalf("NewHandler: %v", err)
		}
		rowsBefore, rowsAfter := 0, 0
		countRows := `SELECT (SELECT count(*) FROM notification_destinations) + (SELECT count(*) FROM telegram_link_tokens)`
		if err := adminPool.QueryRow(ctx, countRows).Scan(&rowsBefore); err != nil {
			t.Fatal(err)
		}
		for name, call := range map[string]func(http.ResponseWriter, *http.Request){
			`{"email":"extra@vigia.ao"}`: func(w http.ResponseWriter, r *http.Request) {
				full.CreateEmailNotificationDestination(w, r, orgA.String(), api.CreateEmailNotificationDestinationParams{})
			},
			`{"purpose":"user_chat"}`: func(w http.ResponseWriter, r *http.Request) {
				full.CreateTelegramNotificationLink(w, r, orgA.String(), api.CreateTelegramNotificationLinkParams{})
			},
			`{"phone":"+244923000111"}`: func(w http.ResponseWriter, r *http.Request) {
				full.StartWhatsAppOptIn(w, r, orgA.String(), api.StartWhatsAppOptInParams{})
			},
		} {
			rec = httptest.NewRecorder()
			call(rec, httptest.NewRequest(http.MethodPost, "/", strings.NewReader(name)).WithContext(ctxUserA))
			if rec.Code != http.StatusTooManyRequests || !strings.Contains(rec.Body.String(), "QUOTA_EXCEEDED") {
				t.Fatalf("%s over the plan limit: got %d %s", name, rec.Code, rec.Body.String())
			}
		}
		if err := adminPool.QueryRow(ctx, countRows).Scan(&rowsAfter); err != nil || rowsAfter != rowsBefore {
			t.Fatalf("rows changed from %d to %d (err=%v)", rowsBefore, rowsAfter, err)
		}

		// 6b. Cross-tenant isolation: userB (only member of orgA) requesting orgB -> 404.
		rec = httptest.NewRecorder()
		req = httptest.NewRequest(http.MethodGet, "/api/v1/organizations/"+orgB.String()+"/notification-destinations", nil).WithContext(ctxUserB)
		h.ListNotificationDestinations(rec, req, orgB.String())
		if rec.Code != http.StatusNotFound {
			t.Fatalf("cross-tenant list destinations: expected 404, got %d", rec.Code)
		}

		// 6c. Non-owner isolation: userB in orgA cannot upsert subscription or delete userA's destination -> 404.
		rec = httptest.NewRecorder()
		req = httptest.NewRequest(http.MethodPut, "/api/v1/organizations/"+orgA.String()+"/notification-subscriptions/"+createdDest.Id, strings.NewReader(`{"enabled":true}`)).WithContext(ctxUserB)
		h.UpsertNotificationSubscription(rec, req, orgA.String(), createdDest.Id, api.UpsertNotificationSubscriptionParams{})
		if rec.Code != http.StatusNotFound {
			t.Fatalf("non-owner upsert subscription: expected 404, got %d", rec.Code)
		}

		rec = httptest.NewRecorder()
		req = httptest.NewRequest(http.MethodDelete, "/api/v1/organizations/"+orgA.String()+"/notification-destinations/"+createdDest.Id, nil).WithContext(ctxUserB)
		h.DeleteNotificationDestination(rec, req, orgA.String(), createdDest.Id, api.DeleteNotificationDestinationParams{})
		if rec.Code != http.StatusNotFound {
			t.Fatalf("non-owner delete destination: expected 404, got %d", rec.Code)
		}

		// 6d. Owner upserts subscription and lists subscriptions.
		rec = httptest.NewRecorder()
		req = httptest.NewRequest(http.MethodPut, "/api/v1/organizations/"+orgA.String()+"/notification-subscriptions/"+createdDest.Id, strings.NewReader(`{"enabled":true}`)).WithContext(ctxUserA)
		h.UpsertNotificationSubscription(rec, req, orgA.String(), createdDest.Id, api.UpsertNotificationSubscriptionParams{})
		if rec.Code != http.StatusOK {
			t.Fatalf("owner upsert subscription: expected 200, got %d (%s)", rec.Code, rec.Body.String())
		}
		rec = httptest.NewRecorder()
		req = httptest.NewRequest(http.MethodGet, "/api/v1/organizations/"+orgA.String()+"/notification-subscriptions", nil).WithContext(ctxUserA)
		h.ListNotificationSubscriptions(rec, req, orgA.String())
		if rec.Code != http.StatusOK {
			t.Fatalf("list subscriptions: expected 200, got %d", rec.Code)
		}
		var subList api.NotificationSubscriptionListResponse
		if err := json.Unmarshal(rec.Body.Bytes(), &subList); err != nil || len(subList.Items) == 0 {
			t.Fatalf("expected non-empty subscriptions list, got %s", rec.Body.String())
		}

		// 6e. Telegram link generation.
		rec = httptest.NewRecorder()
		req = httptest.NewRequest(http.MethodPost, "/api/v1/organizations/"+orgA.String()+"/notifications/telegram/link", strings.NewReader(`{"purpose":"user_chat"}`)).WithContext(ctxUserA)
		h.CreateTelegramNotificationLink(rec, req, orgA.String(), api.CreateTelegramNotificationLinkParams{})
		if rec.Code != http.StatusCreated {
			t.Fatalf("telegram link: expected 201, got %d (%s)", rec.Code, rec.Body.String())
		}
		var tgResp api.CreateTelegramLinkResponse
		if err := json.Unmarshal(rec.Body.Bytes(), &tgResp); err != nil {
			t.Fatalf("decode telegram link: %v", err)
		}
		if !strings.HasPrefix(tgResp.LinkUrl, "https://t.me/vigia_test_bot?start=") {
			t.Fatalf("unexpected telegram deep link: %q", tgResp.LinkUrl)
		}

		// 6f. WhatsApp opt-in start + status + 5/day rate limit -> 429 with Retry-After.
		for i := 1; i <= 5; i++ {
			rec = httptest.NewRecorder()
			req = httptest.NewRequest(http.MethodPost, "/api/v1/organizations/"+orgA.String()+"/notifications/whatsapp/opt-in", strings.NewReader(`{"phone":"+244923555666","name":"Meu WhatsApp"}`)).WithContext(ctxUserA)
			h.StartWhatsAppOptIn(rec, req, orgA.String(), api.StartWhatsAppOptInParams{})
			if rec.Code != http.StatusCreated {
				t.Fatalf("whatsapp opt-in #%d: expected 201, got %d (%s)", i, rec.Code, rec.Body.String())
			}
			var waResp api.StartWhatsAppOptInResponse
			if err := json.Unmarshal(rec.Body.Bytes(), &waResp); err != nil {
				t.Fatalf("decode wa opt-in: %v", err)
			}
			if len(waResp.Code) != 6 || !strings.Contains(waResp.WaLink, "https://wa.me/244900000000?text=") {
				t.Fatalf("unexpected wa opt-in response: %+v", waResp)
			}
		}
		// 6th request within 24h must return 429 with Retry-After!
		rec = httptest.NewRecorder()
		req = httptest.NewRequest(http.MethodPost, "/api/v1/organizations/"+orgA.String()+"/notifications/whatsapp/opt-in", strings.NewReader(`{"phone":"+244923555666"}`)).WithContext(ctxUserA)
		h.StartWhatsAppOptIn(rec, req, orgA.String(), api.StartWhatsAppOptInParams{})
		if rec.Code != http.StatusTooManyRequests || rec.Header().Get("Retry-After") == "" {
			t.Fatalf("whatsapp opt-in #6: expected 429 with Retry-After, got %d (Retry-After=%q)", rec.Code, rec.Header().Get("Retry-After"))
		}

		// Get WhatsApp opt-in status -> pending_verification.
		rec = httptest.NewRecorder()
		req = httptest.NewRequest(http.MethodGet, "/api/v1/organizations/"+orgA.String()+"/notifications/whatsapp/opt-in", nil).WithContext(ctxUserA)
		h.GetWhatsAppOptInStatus(rec, req, orgA.String())
		if rec.Code != http.StatusOK {
			t.Fatalf("wa opt-in status: expected 200, got %d", rec.Code)
		}
		var waStatus api.WhatsAppOptInStatusResponse
		if err := json.Unmarshal(rec.Body.Bytes(), &waStatus); err != nil {
			t.Fatalf("decode wa status: %v", err)
		}
		if waStatus.Status != api.WhatsAppOptInStatusResponseStatusPendingVerification {
			t.Fatalf("expected pending_verification, got %q", waStatus.Status)
		}

		// 6g. Notification history with cursor pagination and ADR-018 displayStatus.
		limit := 1
		rec = httptest.NewRecorder()
		req = httptest.NewRequest(http.MethodGet, "/api/v1/organizations/"+orgA.String()+"/notifications?limit=1", nil).WithContext(ctxUserA)
		h.ListOrganizationNotifications(rec, req, orgA.String(), api.ListOrganizationNotificationsParams{Limit: &limit})
		if rec.Code != http.StatusOK {
			t.Fatalf("list notifications: expected 200, got %d (%s)", rec.Code, rec.Body.String())
		}
		var hist api.NotificationHistoryPageResponse
		if err := json.Unmarshal(rec.Body.Bytes(), &hist); err != nil {
			t.Fatalf("decode history: %v", err)
		}
		if len(hist.Items) != 1 {
			t.Fatalf("expected 1 item on page 1, got %d", len(hist.Items))
		}
		if hist.Items[0].DeliveryReceiptsSupported {
			t.Fatalf("expected DeliveryReceiptsSupported=false for smtp/electrosoftware")
		}
		if hist.Items[0].Status == api.Sent && hist.Items[0].DisplayStatus != "enviado" {
			t.Fatalf("expected DisplayStatus='enviado' for sent without receipts, got %q", hist.Items[0].DisplayStatus)
		}

		// 6h. Owner deletes destination.
		rec = httptest.NewRecorder()
		req = httptest.NewRequest(http.MethodDelete, "/api/v1/organizations/"+orgA.String()+"/notification-destinations/"+createdDest.Id, nil).WithContext(ctxUserA)
		h.DeleteNotificationDestination(rec, req, orgA.String(), createdDest.Id, api.DeleteNotificationDestinationParams{})
		if rec.Code != http.StatusNoContent {
			t.Fatalf("owner delete destination: expected 204, got %d (%s)", rec.Code, rec.Body.String())
		}
	})

	// 7. CTO #70: metered channels (WhatsApp) consume the monthly message quota.
	t.Run("7. CTO #70 metered WhatsApp quota: reserve, release on refusal, suppress and email fallback", func(t *testing.T) {
		// A verified WhatsApp destination owned by userA, encrypted like the API does.
		waDest := uuid.New()
		waCfg, err := enc.Encrypt(crypto.Scope{
			OwnerType: "org",
			OwnerID:   orgA.String(),
			Table:     "notification_destinations",
			Column:    "config_encrypted",
			RecordID:  waDest.String(),
		}, []byte(`{"address":"+244923000123"}`))
		if err != nil {
			t.Fatalf("encrypt destination: %v", err)
		}
		if _, err := adminPool.Exec(ctx, `INSERT INTO notification_destinations (id, organization_id, owner_user_id, channel, name, config_encrypted, status)
			VALUES ($1, $2, $3, 'whatsapp', 'WhatsApp +244 9•• ••• 123', $4, 'active')`, waDest, orgA, userA, waCfg); err != nil {
			t.Fatalf("seed whatsapp destination: %v", err)
		}

		waMode := atomic.Int32{} // 0=accepted, 1=provider refuses
		fakeWA := &fakeSender{
			channel:  port.ChannelWhatsApp,
			provider: "fake-wa",
			caps:     port.Capabilities{MaxBodyRunes: 1000, MeteredMessages: true},
			fn: func(_ context.Context, _ port.Destination, _ port.OutboundMessage) (port.SendResult, error) {
				if waMode.Load() == 1 {
					return port.SendResult{}, &port.DeliveryError{Class: port.ErrClassRetryable, Code: "http_500"}
				}
				return port.SendResult{ProviderMessageID: "wa-1"}, nil
			},
		}
		fallbackEmails := atomic.Int32{}
		fakeMail := &fakeSender{
			channel:  port.ChannelEmail,
			provider: "fake-mail",
			fn: func(_ context.Context, _ port.Destination, _ port.OutboundMessage) (port.SendResult, error) {
				fallbackEmails.Add(1)
				return port.SendResult{ProviderMessageID: "mail-1"}, nil
			},
		}
		quota := &fakeQuota{remaining: 1}
		disp, err := notifications.NewDispatcher(notifications.DispatcherConfig{
			Pool: pool, Senders: []port.Sender{fakeWA, fakeMail}, Quota: quota, Cipher: enc, Clock: clock.System{},
		})
		if err != nil {
			t.Fatalf("NewDispatcher: %v", err)
		}
		newArgs := func() alerts.AlertNotificationArgs {
			return alerts.AlertNotificationArgs{
				DispatchID:     uuid.NewString(),
				OrganizationID: orgA.String(),
				ProjectID:      projA.String(),
				IssueTitle:     "TimeoutError",
				TriggerType:    "new_issue",
				Environment:    "production",
				Level:          "error",
				EventCount:     1,
				DestinationKey: "dest:" + waDest.String() + ":whatsapp",
				TriggeredAt:    time.Now().UTC(),
			}
		}
		statusOf := func(dispatchID string) (string, string) {
			var st string
			var reason *string
			if err := adminPool.QueryRow(ctx, `SELECT status, suppression_reason FROM notifications WHERE idempotency_key = $1`, "alert:"+dispatchID).Scan(&st, &reason); err != nil {
				t.Fatalf("query notification: %v", err)
			}
			if reason == nil {
				return st, ""
			}
			return st, *reason
		}

		// 7a. The provider refuses: the reserved unit is given back.
		waMode.Store(1)
		refused := newArgs()
		_ = disp.DeliverAlert(ctx, refused, 1, 3)
		if quota.reserved.Load() != 1 || quota.released.Load() != 1 || quota.remaining != 1 {
			t.Fatalf("expected reserve+release on refusal, got reserved=%d released=%d remaining=%d", quota.reserved.Load(), quota.released.Load(), quota.remaining)
		}

		// 7b. Accepted: consumes the last unit.
		waMode.Store(0)
		ok := newArgs()
		if err := disp.DeliverAlert(ctx, ok, 1, 3); err != nil {
			t.Fatalf("accepted send: %v", err)
		}
		if st, _ := statusOf(ok.DispatchID); st != "sent" || quota.remaining != 0 {
			t.Fatalf("expected sent with quota consumed, got status=%q remaining=%d", st, quota.remaining)
		}

		// 7c. Quota exhausted: no WhatsApp call, suppressed with reason, email fallback to the owner.
		callsBefore := fakeWA.calls.Load()
		over := newArgs()
		if err := disp.DeliverAlert(ctx, over, 1, 3); err != nil {
			t.Fatalf("over-quota delivery should not error: %v", err)
		}
		if fakeWA.calls.Load() != callsBefore {
			t.Fatalf("WhatsApp must not be called once the monthly quota is exhausted")
		}
		if st, reason := statusOf(over.DispatchID); st != "suppressed" || reason != "quota_exceeded" {
			t.Fatalf("expected suppressed/quota_exceeded, got %q/%q", st, reason)
		}
		if fallbackEmails.Load() != 1 {
			t.Fatalf("expected one email fallback to the owner, got %d", fallbackEmails.Load())
		}

		// 7d. Quota backend down: fail-closed (no WhatsApp), suppressed as quota_unavailable, email fallback.
		quota.fail = true
		down := newArgs()
		if err := disp.DeliverAlert(ctx, down, 1, 3); err != nil {
			t.Fatalf("quota-down delivery should not error: %v", err)
		}
		if fakeWA.calls.Load() != callsBefore {
			t.Fatalf("WhatsApp must not be called when the quota cannot be checked")
		}
		if st, reason := statusOf(down.DispatchID); st != "suppressed" || reason != "quota_unavailable" {
			t.Fatalf("expected suppressed/quota_unavailable, got %q/%q", st, reason)
		}
		if fallbackEmails.Load() != 2 {
			t.Fatalf("expected a second email fallback, got %d", fallbackEmails.Load())
		}
	})
}

// fakeQuota is an in-memory notifications.MessageQuota for CTO #70.
type fakeQuota struct {
	mu        sync.Mutex
	remaining int
	fail      bool
	reserved  atomic.Int32
	released  atomic.Int32
}

func (q *fakeQuota) ReserveMessage(_ context.Context, _ database.TenantID, _ port.Channel) (bool, error) {
	q.mu.Lock()
	defer q.mu.Unlock()
	if q.fail {
		return false, errors.New("quota backend unavailable")
	}
	if q.remaining <= 0 {
		return false, nil
	}
	q.remaining--
	q.reserved.Add(1)
	return true, nil
}

func (q *fakeQuota) ReleaseMessage(_ context.Context, _ database.TenantID, _ port.Channel) {
	q.mu.Lock()
	defer q.mu.Unlock()
	q.remaining++
	q.released.Add(1)
}

type dynamicInboundHandler struct {
	channel  port.Channel
	provider string
	eventsFn func() []port.InboundEvent
}

func (d *dynamicInboundHandler) Channel() port.Channel                  { return d.channel }
func (d *dynamicInboundHandler) Provider() string                       { return d.provider }
func (d *dynamicInboundHandler) Route() string                          { return "/integrations/whatsapp/fake-prov/webhook" }
func (d *dynamicInboundHandler) Verify(_ *http.Request, _ []byte) error { return nil }
func (d *dynamicInboundHandler) Parse(_ []byte) ([]port.InboundEvent, error) {
	return d.eventsFn(), nil
}

type fullLimiter struct{}

func (fullLimiter) NotificationTargetLimitReachedTx(context.Context, pgx.Tx, pgtype.UUID) (bool, error) {
	return true, nil
}
