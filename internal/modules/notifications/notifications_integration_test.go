//go:build integration

package notifications_test

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/riverqueue/river"
	"github.com/testcontainers/testcontainers-go"
	"github.com/testcontainers/testcontainers-go/wait"

	"github.com/Yhanko/vigia/internal/modules/alerts"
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
			"POSTGRES_INITDB_ARGS": "--nosync",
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
}
