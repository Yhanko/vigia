//go:build integration

package notifications_test

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"
	"github.com/testcontainers/testcontainers-go"
	"github.com/testcontainers/testcontainers-go/modules/postgres"
	"github.com/testcontainers/testcontainers-go/wait"

	"github.com/Yhanko/vigia/internal/modules/identity"
	"github.com/Yhanko/vigia/internal/modules/notifications"
	"github.com/Yhanko/vigia/internal/modules/notifications/port"
	"github.com/Yhanko/vigia/internal/modules/notifications/providers/webhook"
	"github.com/Yhanko/vigia/internal/platform/clock"
	"github.com/Yhanko/vigia/internal/platform/crypto"
	"github.com/Yhanko/vigia/internal/platform/database"
	"github.com/Yhanko/vigia/internal/platform/ratelimit"
	"github.com/Yhanko/vigia/internal/platform/ssrf"
	"github.com/Yhanko/vigia/migrations"
)

type testWebhookOp struct {
	s *webhook.Sender
}

func (o testWebhookOp) GenerateSecret() (string, error) { return webhook.GenerateSigningSecret() }
func (o testWebhookOp) VerifyChallenge(ctx context.Context, cfg notifications.WebhookConfig) error {
	return o.s.VerifyChallenge(ctx, webhook.DestConfig{URL: cfg.URL, SigningKey: cfg.SigningKey, PrevSigningKey: cfg.PrevSigningKey, PrevKeyExpiresAt: cfg.PrevKeyExpiresAt})
}
func (o testWebhookOp) SendTest(ctx context.Context, dest port.Destination, msg port.OutboundMessage) (port.SendResult, error) {
	return o.s.Send(ctx, dest, msg)
}

type countLimiter struct {
	counts map[string]int
}

func (l *countLimiter) Allow(_ context.Context, key string, limit int, _ time.Duration) (ratelimit.Result, error) {
	if l.counts == nil {
		l.counts = map[string]int{}
	}
	l.counts[key]++
	if l.counts[key] > limit {
		return ratelimit.Result{Allowed: false, Limit: limit, Remaining: 0, RetryAfter: 30 * time.Second}, nil
	}
	return ratelimit.Result{Allowed: true, Limit: limit, Remaining: limit - l.counts[key]}, nil
}
func (l *countLimiter) Peek(ctx context.Context, key string, limit int, w time.Duration) (ratelimit.Result, error) {
	return l.Allow(ctx, key, limit, w)
}
func (l *countLimiter) Reset(_ context.Context, _ string) error { return nil }

func TestPhase5_WebhooksAndWebPush_Integration(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()

	pgCtr, err := postgres.Run(ctx,
		"timescale/timescaledb:2.32.1-pg18@sha256:70e6526ad8e31e3f4833f2c5863b50b92d7a6bee4d432ad1f660e2c6dd956d94",
		postgres.WithDatabase("vigia_p5_test"),
		postgres.WithUsername("vigia"),
		postgres.WithPassword("vigia_test_pass"),
		testcontainers.WithEnv(map[string]string{"POSTGRES_INITDB_ARGS": "--nosync --set fsync=off"}),
		testcontainers.WithEnv(map[string]string{"TIMESCALEDB_TELEMETRY": "off"}),
		testcontainers.WithWaitStrategy(
			wait.ForLog("database system is ready to accept connections").
				WithOccurrence(2).
				WithStartupTimeout(2*time.Minute),
		),
	)
	if err != nil {
		t.Fatalf("start timescale: %v", err)
	}
	t.Cleanup(func() { _ = testcontainers.TerminateContainer(pgCtr) })

	adminDSN, _ := pgCtr.ConnectionString(ctx, "sslmode=disable")
	rawPass := make([]byte, 24)
	_, _ = rand.Read(rawPass)
	appPass := hex.EncodeToString(rawPass)
	if err := database.EnsureRoles(ctx, adminDSN, appPass); err != nil {
		t.Fatal(err)
	}
	if err := database.Migrate(ctx, adminDSN, migrations.FS, "up"); err != nil {
		t.Fatal(err)
	}

	u, _ := url.Parse(adminDSN)
	u.User = url.UserPassword("vigia_app", appPass)
	appPool, err := database.NewPool(ctx, u.String(), database.PoolOptions{MaxConns: 6, StatementTimeout: 5 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	defer appPool.Close()

	adminPool, err := database.NewPool(ctx, adminDSN, database.PoolOptions{MaxConns: 4, StatementTimeout: 10 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	defer adminPool.Close()

	// Seed User A, Org A, Org B.
	userA := uuid.NewString()
	orgA := uuid.NewString()
	orgB := uuid.NewString()
	if _, err := adminPool.Exec(ctx, `INSERT INTO users (id, email, password_hash, name, status, email_verified_at) VALUES ($1, 'p5@example.ao', 'h', 'P5', 'active', now())`, userA); err != nil {
		t.Fatal(err)
	}
	if _, err := adminPool.Exec(ctx, `INSERT INTO organizations (id, name, slug, plan) VALUES ($1, 'Org A', 'p5-a', 'beta'), ($2, 'Org B', 'p5-b', 'beta')`, orgA, orgB); err != nil {
		t.Fatal(err)
	}

	rawKey := make([]byte, 32)
	_, _ = rand.Read(rawKey)
	kr, err := crypto.ParseKeyring([]byte("k1:" + hex.EncodeToString(rawKey)))
	if err != nil {
		t.Fatal(err)
	}
	enc, err := crypto.NewEnvelopeEncrypter(kr)
	if err != nil {
		t.Fatal(err)
	}

	// Local webhook receiver server validating HMAC-SHA256 & Challenge-Echo.
	var currentSecret string
	var testDeliveries int
	hookSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		if !webhook.VerifySignature(r.Header.Get(webhook.HeaderSignature), currentSecret, r.Header.Get(webhook.HeaderTimestamp), body) {
			http.Error(w, "invalid signature", http.StatusUnauthorized)
			return
		}
		var payload map[string]any
		_ = json.Unmarshal(body, &payload)
		if payload["type"] == "vigia.challenge" {
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{"challenge": payload["challenge"]})
			return
		}
		testDeliveries++
		w.WriteHeader(http.StatusOK)
	}))
	defer hookSrv.Close()

	testSSRF, _ := ssrf.NewClientForTests(ssrf.Options{Timeout: 5 * time.Second}, ssrf.TestOptions{AllowLoopback: true, AllowAnyPort: true})
	whSender, _ := webhook.New(testSSRF, clock.System{})
	h, err := notifications.NewPhase5Handler(notifications.Phase5HandlerConfig{
		Pool:           appPool,
		Cipher:         enc,
		WebhookOp:      testWebhookOp{s: whSender},
		Limiter:        &countLimiter{},
		VAPIDPublicKey: "BTestPublicVapidKey12345",
		RequireHTTPS:   false,
		Clock:          clock.System{},
	})
	if err != nil {
		t.Fatal(err)
	}

	r := chi.NewRouter()
	r.Use(func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
			ctx := identity.WithActiveSession(req.Context(), identity.ActiveSession{
				ID:         uuid.NewString(),
				UserID:     userA,
				UserEmail:  "p5@example.ao",
				LastAuthAt: time.Now(),
			})
			next.ServeHTTP(w, req.WithContext(ctx))
		})
	})
	h.Mount(r)

	// 1. Create webhook destination -> secret shown once, encrypted in DB.
	createBody := `{"name":"Ops Hook","url":"` + hookSrv.URL + `/alerts"}`
	req := httptest.NewRequest(http.MethodPost, "/organizations/"+orgA+"/notification-destinations/webhook", strings.NewReader(createBody))
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	r.ServeHTTP(rec, req)
	if rec.Code != http.StatusCreated {
		t.Fatalf("create webhook = %d (%s), want 201", rec.Code, rec.Body.String())
	}
	var created struct {
		ID            string `json:"id"`
		Status        string `json:"status"`
		SigningSecret string `json:"signing_secret"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &created)
	if created.Status != "pending_verification" || !strings.HasPrefix(created.SigningSecret, "whsec_") {
		t.Fatalf("unexpected webhook create response: %+v", created)
	}
	currentSecret = created.SigningSecret

	// Verify ciphertext in DB NEVER contains plaintext secret or URL!
	var cipherBytes []byte
	if err := adminPool.QueryRow(ctx, `SELECT config_encrypted FROM notification_destinations WHERE id = $1`, created.ID).Scan(&cipherBytes); err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(cipherBytes, []byte(created.SigningSecret)) || bytes.Contains(cipherBytes, []byte(hookSrv.URL)) {
		t.Fatal("SECURITY FAILURE: webhook secret or URL stored in plaintext")
	}

	// 2. Verify Challenge-Echo -> activates destination!
	vReq := httptest.NewRequest(http.MethodPost, "/organizations/"+orgA+"/notification-destinations/"+created.ID+"/verify", nil)
	vRec := httptest.NewRecorder()
	r.ServeHTTP(vRec, vReq)
	if vRec.Code != http.StatusOK {
		t.Fatalf("verify webhook = %d (%s), want 200", vRec.Code, vRec.Body.String())
	}

	// 3. Cross-tenant test MUST return 404!
	ctReq := httptest.NewRequest(http.MethodPost, "/organizations/"+orgB+"/notification-destinations/"+created.ID+"/test", nil)
	ctRec := httptest.NewRecorder()
	r.ServeHTTP(ctRec, ctReq)
	if ctRec.Code != http.StatusNotFound {
		t.Fatalf("cross-tenant webhook test = %d, want 404", ctRec.Code)
	}

	// 4. Rotate secret -> old secret STILL verifies via dual signature header during rotation!
	rotReq := httptest.NewRequest(http.MethodPost, "/organizations/"+orgA+"/notification-destinations/"+created.ID+"/rotate-secret", nil)
	rotRec := httptest.NewRecorder()
	r.ServeHTTP(rotRec, rotReq)
	if rotRec.Code != http.StatusOK {
		t.Fatalf("rotate secret = %d (%s), want 200", rotRec.Code, rotRec.Body.String())
	}

	// 5. Send test webhook -> verifies with previous secret, then hits per-destination rate limit (10/min -> 11th returns 429)!
	for i := range 11 {
		tReq := httptest.NewRequest(http.MethodPost, "/organizations/"+orgA+"/notification-destinations/"+created.ID+"/test", nil)
		tRec := httptest.NewRecorder()
		r.ServeHTTP(tRec, tReq)
		if i < 10 && tRec.Code != http.StatusOK {
			t.Fatalf("test delivery #%d = %d (%s), want 200", i+1, tRec.Code, tRec.Body.String())
		}
		if i == 10 && (tRec.Code != http.StatusTooManyRequests || tRec.Header().Get("Retry-After") == "") {
			t.Fatalf("11th test delivery = %d Retry-After=%q, want 429 with Retry-After", tRec.Code, tRec.Header().Get("Retry-After"))
		}
	}
	if testDeliveries != 10 {
		t.Fatalf("testDeliveries = %d, want 10", testDeliveries)
	}

	// 6. Web Push: VAPID public key + encrypted subscription create & delete.
	kReq := httptest.NewRequest(http.MethodGet, "/webpush/vapid-public-key", nil)
	kRec := httptest.NewRecorder()
	r.ServeHTTP(kRec, kReq)
	if kRec.Code != http.StatusOK || !strings.Contains(kRec.Body.String(), "BTestPublicVapidKey12345") {
		t.Fatalf("vapid public key = %d (%s)", kRec.Code, kRec.Body.String())
	}

	subReq := httptest.NewRequest(http.MethodPost, "/organizations/"+orgA+"/webpush/subscriptions",
		strings.NewReader(`{"name":"Laptop","endpoint":"https://fcm.googleapis.com/fcm/send/abc","keys":{"p256dh":"p256key","auth":"authkey"}}`))
	subReq.Header.Set("Content-Type", "application/json")
	subRec := httptest.NewRecorder()
	r.ServeHTTP(subRec, subReq)
	if subRec.Code != http.StatusCreated {
		t.Fatalf("create webpush sub = %d (%s), want 201", subRec.Code, subRec.Body.String())
	}
	var subResp struct {
		ID string `json:"id"`
	}
	_ = json.Unmarshal(subRec.Body.Bytes(), &subResp)

	// Verify subscription encrypted at rest!
	var wpCipher []byte
	if err := adminPool.QueryRow(ctx, `SELECT config_encrypted FROM notification_destinations WHERE id = $1`, subResp.ID).Scan(&wpCipher); err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(wpCipher, []byte("fcm.googleapis.com")) || bytes.Contains(wpCipher, []byte("authkey")) {
		t.Fatal("SECURITY FAILURE: Web Push subscription stored in plaintext")
	}

	delReq := httptest.NewRequest(http.MethodDelete, "/organizations/"+orgA+"/webpush/subscriptions/"+subResp.ID, nil)
	delRec := httptest.NewRecorder()
	r.ServeHTTP(delRec, delReq)
	if delRec.Code != http.StatusNoContent {
		t.Fatalf("delete webpush sub = %d, want 204", delRec.Code)
	}

	// 7. Migration 00024 Down and Up cleanly.
	if err := database.Migrate(ctx, adminDSN, migrations.FS, "down"); err != nil {
		t.Fatalf("Migrate down (00024): %v", err)
	}
	if err := database.Migrate(ctx, adminDSN, migrations.FS, "up"); err != nil {
		t.Fatalf("Migrate up (00024): %v", err)
	}
}
