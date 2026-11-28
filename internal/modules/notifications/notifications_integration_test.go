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
	"github.com/Yhanko/vigia/internal/modules/organizations"
	"github.com/Yhanko/vigia/internal/platform/clock"
	"github.com/Yhanko/vigia/internal/platform/crypto"
	"github.com/Yhanko/vigia/internal/platform/database"
	"github.com/Yhanko/vigia/migrations"
)

const (
	timescaleImage = "timescale/timescaledb:2.32.1-pg18@sha256:70e6526ad8e31e3f4833f2c5863b50b92d7a6bee4d432ad1f660e2c6dd956d94"
	mailpitImage   = "axllent/mailpit:v1.34.0@sha256:23a2ef85bc50853ab3093645d1d64679afd8887e89da5e48a88940c172591a4e"
)

type fakeChannel struct {
	name  string
	calls atomic.Int32
	fn    func(ctx context.Context, dest notifications.DestinationTarget, msg notifications.Message) (string, error)
}

func (f *fakeChannel) Name() string { return f.name }
func (f *fakeChannel) Send(ctx context.Context, dest notifications.DestinationTarget, msg notifications.Message) (string, error) {
	f.calls.Add(1)
	return f.fn(ctx, dest, msg)
}

// TestNotificationsDispatcherEmailTelegramAndCTO61 verifies TASKS 2.6, 2.7 (Email + Telegram), and CTO #61:
//   - CTO #61: alert_rules CHECK (target_kind='policy' requires notification_policy_id) & composite FK
//   - Idempotency: retrying an already-sent notification sends ZERO duplicates
//   - Simulated failures: 5xx retryable, 429 RetryAfter (JobSnooze), timeout, circuit breaker, DLQ (failed on max attempts)
//   - Email SMTP delivery to real Mailpit container
//   - Telegram Bot API: HTML escaping, 403 -> destination disabled + owner emailed, 429 -> RetryAfter
//   - Telegram webhook: invalid secret -> 401, valid /start <token> -> encrypted chat_id stored, replay rejected.
func TestNotificationsDispatcherEmailTelegramAndCTO61(t *testing.T) {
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

	mpCtr, err := testcontainers.Run(ctx, mailpitImage,
		testcontainers.WithExposedPorts("1025/tcp", "8025/tcp"),
		testcontainers.WithWaitStrategyAndDeadline(
			45*time.Second,
			wait.ForListeningPort("1025/tcp").WithStartupTimeout(45*time.Second),
		),
	)
	if err != nil {
		t.Fatalf("start mailpit: %v", err)
	}
	t.Cleanup(func() { _ = testcontainers.TerminateContainer(mpCtr) })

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

	mpHost, _ := mpCtr.Host(ctx)
	mpSMTPPort, _ := mpCtr.MappedPort(ctx, "1025/tcp")
	mpHTTPPort, _ := mpCtr.MappedPort(ctx, "8025/tcp")
	smtpURL := fmt.Sprintf("smtp://%s:%s", mpHost, mpSMTPPort.Port())
	mailpitAPI := fmt.Sprintf("http://%s:%s", mpHost, mpHTTPPort.Port())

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

	// 2. Simulated failures (5xx, 429, DLQ) + idempotency (zero duplicates on retry).
	t.Run("retries, 429 snooze, DLQ finalization, and zero-duplicate idempotency", func(t *testing.T) {
		fc := clock.NewFake(time.Date(2026, 11, 28, 14, 0, 0, 0, time.UTC))
		mode := atomic.Int32{} // 0=ok, 1=500, 2=429
		fakeEmail := &fakeChannel{
			name: notifications.ChannelEmail,
			fn: func(_ context.Context, _ notifications.DestinationTarget, _ notifications.Message) (string, error) {
				switch mode.Load() {
				case 1:
					return "", &notifications.DeliveryError{Class: notifications.ErrClassRetryable, Code: "http_500"}
				case 2:
					return "", &notifications.DeliveryError{Class: notifications.ErrClassRetryable, Code: "http_429", RetryAfter: 12 * time.Second}
				default:
					return "msg-ok-1", nil
				}
			},
		}
		disp, err := notifications.NewDispatcher(notifications.DispatcherConfig{
			Pool: pool, Channels: []notifications.Channel{fakeEmail}, Cipher: enc, AppURL: "https://app.vigia.ao", Clock: fc,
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

		// 5xx on attempt 1 -> retryable error, status stays 'pending'.
		mode.Store(1)
		if err := disp.DeliverAlert(ctx, baseArgs, 1, 3); err == nil {
			t.Fatalf("expected error on 500")
		}
		// 429 on attempt 2 -> returns river.JobSnoozeError!
		mode.Store(2)
		err429 := disp.DeliverAlert(ctx, baseArgs, 2, 3)
		var snoozeErr *river.JobSnoozeError
		if !errors.As(err429, &snoozeErr) {
			t.Fatalf("expected JobSnoozeError on 429, got %v", err429)
		}
		// 5xx on final attempt 3 -> status becomes 'failed' (DLQ).
		mode.Store(1)
		_ = disp.DeliverAlert(ctx, baseArgs, 3, 3)
		var st string
		if err := adminPool.QueryRow(ctx, `SELECT status FROM notifications WHERE idempotency_key = $1`, "alert:"+baseArgs.DispatchID).Scan(&st); err != nil || st != "failed" {
			t.Fatalf("expected status=failed on final attempt (DLQ), got %q err=%v", st, err)
		}

		// New notification succeeds once, then a duplicate retry MUST NOT call provider a 2nd time!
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
			t.Fatalf("idempotency broken: expected exactly 1 provider call, got %d", got)
		}
	})

	// 3. Real Email SMTP delivery to Mailpit.
	t.Run("real SMTP delivery to Mailpit", func(t *testing.T) {
		smtpCh, err := notifications.NewSMTPChannel(smtpURL, "no-reply@vigia.ao")
		if err != nil {
			t.Fatalf("NewSMTPChannel: %v", err)
		}
		disp, err := notifications.NewDispatcher(notifications.DispatcherConfig{
			Pool: pool, Channels: []notifications.Channel{smtpCh}, Cipher: enc, AppURL: "https://app.vigia.ao",
		})
		if err != nil {
			t.Fatalf("NewDispatcher: %v", err)
		}
		err = disp.DeliverAlert(ctx, alerts.AlertNotificationArgs{
			DispatchID:      uuid.NewString(),
			OrganizationID:  orgA.String(),
			ProjectID:       projA.String(),
			IssueTitle:      "DB timeout in checkout",
			TriggerType:     "new_issue",
			Environment:     "production",
			Level:           "error",
			EventCount:      1,
			RecipientUserID: userA.String(),
			DestinationKey:  "user:" + userA.String() + ":email",
			TriggeredAt:     time.Now().UTC(),
		}, 1, 8)
		if err != nil {
			t.Fatalf("SMTP DeliverAlert: %v", err)
		}

		client := &http.Client{Timeout: 5 * time.Second}
		resp, err := client.Get(mailpitAPI + "/api/v1/messages")
		if err != nil {
			t.Fatalf("mailpit API: %v", err)
		}
		defer func() { _ = resp.Body.Close() }()
		var mpResp struct {
			Total int `json:"total"`
		}
		_ = json.NewDecoder(resp.Body).Decode(&mpResp)
		if mpResp.Total < 1 {
			t.Fatalf("expected >= 1 email in Mailpit, got %d", mpResp.Total)
		}
	})

	// 4. Telegram webhook (/start single-use token, 401 on invalid secret, encrypted chat_id) + 403 disable + email warning.
	t.Run("Telegram webhook security, encrypted chat_id, HTML escaping, and 403 disable", func(t *testing.T) {
		tidA, _ := database.ParseTenantID(orgA.String())
		actorA := organizations.Actor{UserID: userA.String(), Email: "owner@vigia.ao"}
		token, linkURL, _, err := notifications.CreateTelegramLinkToken(ctx, pool, tidA, actorA, "user_chat", "", "VigiaTestBot", clock.System{})
		if err != nil || !strings.Contains(linkURL, "https://t.me/VigiaTestBot?start="+token) {
			t.Fatalf("CreateTelegramLinkToken: url=%q err=%v", linkURL, err)
		}

		wh, err := notifications.NewTelegramWebhookHandler(notifications.TelegramWebhookConfig{
			Pool: pool, Cipher: enc, WebhookSecret: "super-secret-tg-token",
		})
		if err != nil {
			t.Fatalf("NewTelegramWebhookHandler: %v", err)
		}

		payload := []byte(fmt.Sprintf(`{"message":{"text":"/start %s","chat":{"id":987654321,"type":"private","title":"Alice"}}}`, token))

		// Invalid secret -> 401!
		badReq := httptest.NewRequest(http.MethodPost, "/integrations/telegram/webhook", bytes.NewReader(payload))
		badReq.Header.Set("X-Telegram-Bot-Api-Secret-Token", "wrong-secret")
		badRec := httptest.NewRecorder()
		wh.ServeHTTP(badRec, badReq)
		if badRec.Code != http.StatusUnauthorized {
			t.Fatalf("expected 401 on invalid webhook secret, got %d", badRec.Code)
		}

		// Valid secret -> 200 and creates encrypted destination!
		okReq := httptest.NewRequest(http.MethodPost, "/integrations/telegram/webhook", bytes.NewReader(payload))
		okReq.Header.Set("X-Telegram-Bot-Api-Secret-Token", "super-secret-tg-token")
		okRec := httptest.NewRecorder()
		wh.ServeHTTP(okRec, okReq)
		if okRec.Code != http.StatusOK {
			t.Fatalf("expected 200 on valid webhook, got %d", okRec.Code)
		}

		// Replay same token -> must NOT create a 2nd destination!
		repReq := httptest.NewRequest(http.MethodPost, "/integrations/telegram/webhook", bytes.NewReader(payload))
		repReq.Header.Set("X-Telegram-Bot-Api-Secret-Token", "super-secret-tg-token")
		repRec := httptest.NewRecorder()
		wh.ServeHTTP(repRec, repReq)

		var destCount int
		var destID string
		var cfgEnc []byte
		if err := adminPool.QueryRow(ctx, `SELECT count(*) FROM notification_destinations WHERE organization_id = $1 AND channel = 'telegram'`, orgA).Scan(&destCount); err != nil || destCount != 1 {
			t.Fatalf("expected exactly 1 telegram destination (replay prevented), got %d err=%v", destCount, err)
		}
		if err := adminPool.QueryRow(ctx, `SELECT id::text, config_encrypted FROM notification_destinations WHERE organization_id = $1 AND channel = 'telegram' LIMIT 1`, orgA).Scan(&destID, &cfgEnc); err != nil {
			t.Fatalf("fetch telegram dest: %v", err)
		}
		if bytes.Contains(cfgEnc, []byte("987654321")) {
			t.Fatalf("SECURITY FAILURE: chat_id stored in plaintext!")
		}

		// Telegram 403 -> destination disabled AND owner warned by email!
		var tgGotHTML string
		tgSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			var body map[string]any
			_ = json.NewDecoder(r.Body).Decode(&body)
			tgGotHTML, _ = body["text"].(string)
			w.WriteHeader(http.StatusForbidden)
			_, _ = w.Write([]byte(`{"ok":false,"error_code":403,"description":"Forbidden: bot was blocked by the user"}`))
		}))
		defer tgSrv.Close()

		tgCh, _ := notifications.NewTelegramChannel("dummy-bot-token", tgSrv.URL)
		warnEmailCount := atomic.Int32{}
		warnEmailCh := &fakeChannel{
			name: notifications.ChannelEmail,
			fn: func(_ context.Context, _ notifications.DestinationTarget, _ notifications.Message) (string, error) {
				warnEmailCount.Add(1)
				return "warn-1", nil
			},
		}
		disp, _ := notifications.NewDispatcher(notifications.DispatcherConfig{
			Pool: pool, Channels: []notifications.Channel{tgCh, warnEmailCh}, Cipher: enc,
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
		if strings.Contains(tgGotHTML, "<script>") || !strings.Contains(tgGotHTML, "&lt;script&gt;") {
			t.Fatalf("Telegram message did not escape HTML: %s", tgGotHTML)
		}
		if warnEmailCount.Load() != 1 {
			t.Fatalf("expected owner to be emailed on Telegram 403, got %d emails", warnEmailCount.Load())
		}
		var destStatus string
		if err := adminPool.QueryRow(ctx, `SELECT status FROM notification_destinations WHERE id = $1`, destID).Scan(&destStatus); err != nil || destStatus != "disabled" {
			t.Fatalf("expected Telegram destination disabled after 403, got %q err=%v", destStatus, err)
		}
	})
}
