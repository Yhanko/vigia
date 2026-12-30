//go:build integration

package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/testcontainers/testcontainers-go"
	"github.com/testcontainers/testcontainers-go/wait"

	"github.com/Yhanko/vigia/internal/modules/alerts"
	"github.com/Yhanko/vigia/internal/modules/notifications"
	"github.com/Yhanko/vigia/internal/modules/notifications/port"
	"github.com/Yhanko/vigia/internal/modules/organizations"
	"github.com/Yhanko/vigia/internal/platform/clock"
	"github.com/Yhanko/vigia/internal/platform/config"
	"github.com/Yhanko/vigia/internal/platform/crypto"
	"github.com/Yhanko/vigia/internal/platform/database"
	"github.com/Yhanko/vigia/migrations"
)

const (
	swapTimescaleImage = "timescale/timescaledb:2.32.1-pg18@sha256:70e6526ad8e31e3f4833f2c5863b50b92d7a6bee4d432ad1f660e2c6dd956d94"
	swapMailpitImage   = "axllent/mailpit:v1.34.0@sha256:23a2ef85bc50853ab3093645d1d64679afd8887e89da5e48a88940c172591a4e"
)

type recordingEmailSender struct {
	provider string
	calls    atomic.Int32
}

func (r *recordingEmailSender) Channel() port.Channel           { return port.ChannelEmail }
func (r *recordingEmailSender) Provider() string                { return r.provider }
func (r *recordingEmailSender) Capabilities() port.Capabilities { return port.Capabilities{} }
func (r *recordingEmailSender) Send(_ context.Context, _ port.Destination, _ port.OutboundMessage) (port.SendResult, error) {
	n := r.calls.Add(1)
	return port.SendResult{ProviderMessageID: fmt.Sprintf("fake-swap-%d", n)}, nil
}

// TestADR020ProviderSwapProof proves ADR-020's core invariant end-to-end:
// the exact same domain Dispatcher delivery & idempotency assertions pass with
//  1. EMAIL_PROVIDER=smtp (real SMTP delivery to Mailpit), AND
//  2. EMAIL_PROVIDER=fake-swap (a test-only adapter registered in ProviderRegistry)
//
// with ZERO changes to internal/modules/notifications domain code.
// It also verifies Telegram botapi InboundHandler mounted via ProviderRegistry.
func TestADR020ProviderSwapProof(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()

	pgCtr, err := testcontainers.Run(ctx, swapTimescaleImage,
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

	mpCtr, err := testcontainers.Run(ctx, swapMailpitImage,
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
	kr, _ := crypto.ParseKeyring([]byte("k1:" + hex.EncodeToString(rawKey)))
	enc, _ := crypto.NewEnvelopeEncrypter(kr)

	userA, orgA, projA := uuid.New(), uuid.New(), uuid.New()
	_, _ = adminPool.Exec(ctx, `INSERT INTO users (id, email, name, password_hash, status, email_verified_at) VALUES ($1, 'owner@vigia.ao', 'Owner A', 'h', 'active', now())`, userA)
	_, _ = adminPool.Exec(ctx, `INSERT INTO organizations (id, name, slug, status) VALUES ($1, 'Org A', 'org-a', 'active')`, orgA)
	_, _ = adminPool.Exec(ctx, `INSERT INTO memberships (id, organization_id, user_id, role, status) VALUES ($1, $2, $3, 'owner', 'active')`, uuid.New(), orgA, userA)
	_, _ = adminPool.Exec(ctx, `INSERT INTO projects (id, organization_id, public_id, name, slug, platform, status) VALUES ($1, $2, 5502, 'Billing API', 'billing-api', 'go', 'active')`, projA, orgA)

	// Shared domain verification suite run identically for EVERY email provider.
	runDomainSuite := func(t *testing.T, providerName string, senders []port.Sender) {
		t.Helper()
		disp, err := notifications.NewDispatcher(notifications.DispatcherConfig{
			Pool:    pool,
			Senders: senders,
			Cipher:  enc,
			AppURL:  "https://app.vigia.ao",
		})
		if err != nil {
			t.Fatalf("NewDispatcher(%s): %v", providerName, err)
		}
		dispatchID := uuid.NewString()
		args := alerts.AlertNotificationArgs{
			DispatchID:      dispatchID,
			OrganizationID:  orgA.String(),
			ProjectID:       projA.String(),
			IssueTitle:      "DB timeout in billing (" + providerName + ")",
			TriggerType:     "new_issue",
			Environment:     "production",
			Level:           "error",
			EventCount:      1,
			RecipientUserID: userA.String(),
			DestinationKey:  "user:" + userA.String() + ":email",
			TriggeredAt:     time.Now().UTC(),
		}
		if err := disp.DeliverAlert(ctx, args, 1, 8); err != nil {
			t.Fatalf("DeliverAlert(%s): %v", providerName, err)
		}
		// Duplicate delivery must be idempotent.
		if err := disp.DeliverAlert(ctx, args, 2, 8); err != nil {
			t.Fatalf("DeliverAlert duplicate(%s): %v", providerName, err)
		}
		var status, gotProvider, msgID string
		if err := adminPool.QueryRow(ctx,
			`SELECT status, provider, COALESCE(provider_message_id, '') FROM notifications WHERE idempotency_key = $1`,
			"alert:"+dispatchID,
		).Scan(&status, &gotProvider, &msgID); err != nil {
			t.Fatalf("query notification(%s): %v", providerName, err)
		}
		if status != "sent" || gotProvider != providerName || msgID == "" {
			t.Fatalf("unexpected notification row: status=%q provider=%q msgID=%q", status, gotProvider, msgID)
		}
	}

	reg := defaultProviderRegistry()
	fakeAdapter := &recordingEmailSender{provider: "fake-swap"}
	reg.RegisterEmailSender("fake-swap", func(_ ProviderEnv) (port.Sender, error) {
		return fakeAdapter, nil
	})

	// 1. Run with EMAIL_PROVIDER=smtp (real Mailpit).
	t.Run("EMAIL_PROVIDER=smtp", func(t *testing.T) {
		envMap := map[string]string{
			"EMAIL_PROVIDER": "smtp",
			"SMTP_URL":       smtpURL,
		}
		cfg, err := config.LoadFrom(func(k string) string { return envMap[k] })
		if err != nil {
			t.Fatalf("LoadFrom: %v", err)
		}
		senders, err := reg.BuildSenders(cfg, mapEnv(envMap, nil))
		if err != nil {
			t.Fatalf("BuildSenders(smtp): %v", err)
		}
		runDomainSuite(t, "smtp", senders)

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
		if mpResp.Total != 1 {
			t.Fatalf("expected exactly 1 email in Mailpit (idempotency), got %d", mpResp.Total)
		}
	})

	// 2. Swap ONLY config to EMAIL_PROVIDER=fake-swap — zero domain changes!
	t.Run("EMAIL_PROVIDER=fake-swap", func(t *testing.T) {
		envMap := map[string]string{"EMAIL_PROVIDER": "fake-swap"}
		cfg, err := config.LoadFrom(func(k string) string { return envMap[k] })
		if err != nil {
			t.Fatalf("LoadFrom: %v", err)
		}
		senders, err := reg.BuildSenders(cfg, mapEnv(envMap, nil))
		if err != nil {
			t.Fatalf("BuildSenders(fake-swap): %v", err)
		}
		runDomainSuite(t, "fake-swap", senders)
		if fakeAdapter.calls.Load() != 1 {
			t.Fatalf("expected exactly 1 call to fake-swap adapter, got %d", fakeAdapter.calls.Load())
		}
	})

	// 3. Telegram botapi InboundHandler wired via ProviderRegistry on /integrations/telegram/botapi/webhook.
	t.Run("TELEGRAM_PROVIDER=botapi inbound webhook via registry", func(t *testing.T) {
		cfg := config.Config{
			EmailProvider:       "none",
			EmailEventsProvider: "none",
			TelegramProvider:    "botapi",
			WhatsAppProvider:    "none",
		}
		handlers, err := reg.BuildInboundHandlers(cfg, mapEnv(nil, map[string]string{
			"TELEGRAM_WEBHOOK_SECRET_FILE": "test-tg-secret",
		}))
		if err != nil || len(handlers) != 1 {
			t.Fatalf("BuildInboundHandlers: len=%d err=%v", len(handlers), err)
		}
		if handlers[0].Route() != "/integrations/telegram/botapi/webhook" {
			t.Fatalf("unexpected route: %q", handlers[0].Route())
		}
		wh, err := notifications.NewInboundHTTPHandler(notifications.InboundHTTPConfig{
			Handler: handlers[0],
			Pool:    pool,
			Cipher:  enc,
		})
		if err != nil {
			t.Fatalf("NewInboundHTTPHandler: %v", err)
		}
		tidA, _ := database.ParseTenantID(orgA.String())
		tok, _, _, err := notifications.CreateTelegramLinkToken(ctx, pool, tidA, organizations.Actor{UserID: userA.String(), Email: "owner@vigia.ao"}, "user_chat", "", "VigiaBot", clock.System{})
		if err != nil {
			t.Fatalf("CreateTelegramLinkToken: %v", err)
		}
		body := []byte(fmt.Sprintf(`{"message":{"text":"/start %s","chat":{"id":123456,"type":"private","title":"Ops"}}}`, tok))
		req := httptest.NewRequest(http.MethodPost, wh.Route(), bytes.NewReader(body))
		req.Header.Set("X-Telegram-Bot-Api-Secret-Token", "test-tg-secret")
		rec := httptest.NewRecorder()
		wh.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("expected 200 on botapi webhook, got %d", rec.Code)
		}
	})
}
