//go:build integration

package stream

import (
	"bufio"
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"
	"github.com/redis/go-redis/v9"
	"github.com/testcontainers/testcontainers-go"
	"github.com/testcontainers/testcontainers-go/wait"

	"github.com/Yhanko/vigia/internal/modules/credentials"
	"github.com/Yhanko/vigia/internal/platform/clock"
	"github.com/Yhanko/vigia/internal/platform/httpserver"
)

const redisImage = "redis:8.12.0-alpine3.23@sha256:5af80107c1eeecb484a2269b80a26d12bfa6521787da4663bd9f19f60a163483"

func startRedis(t *testing.T) *redis.Client {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	ctr, err := testcontainers.GenericContainer(ctx, testcontainers.GenericContainerRequest{
		ContainerRequest: testcontainers.ContainerRequest{
			Image:        redisImage,
			ExposedPorts: []string{"6379/tcp"},
			WaitingFor:   wait.ForLog("Ready to accept connections").WithStartupTimeout(60 * time.Second),
		},
		Started: true,
	})
	if err != nil {
		t.Fatalf("start redis: %v", err)
	}
	t.Cleanup(func() { _ = testcontainers.TerminateContainer(ctr) })
	host, _ := ctr.Host(ctx)
	port, _ := ctr.MappedPort(ctx, "6379/tcp")
	rdb := redis.NewClient(&redis.Options{Addr: fmt.Sprintf("%s:%s", host, port.Port())})
	t.Cleanup(func() { _ = rdb.Close() })
	if err := rdb.Ping(ctx).Err(); err != nil {
		t.Fatalf("ping redis: %v", err)
	}
	return rdb
}

type fakeCredAuth struct {
	creds map[string]credentials.AuthenticatedCredential
}

func (f fakeCredAuth) AuthenticateSecret(_ context.Context, rawKey, _ string) (credentials.AuthenticatedCredential, error) {
	c, ok := f.creds[rawKey]
	if !ok {
		return credentials.AuthenticatedCredential{}, fmt.Errorf("invalid key")
	}
	return c, nil
}

type toggleRevalidator struct {
	sessionValid atomic.Bool
	credValid    atomic.Bool
}

func (r *toggleRevalidator) ValidateSessionMembership(_ context.Context, _, _, _ string) bool {
	return r.sessionValid.Load()
}

func (r *toggleRevalidator) ValidateCredential(_ context.Context, _, _ string) bool {
	return r.credValid.Load()
}

// TestADR011_AllMandatoryValidations covers all 6 mandatory validation points
// in docs/adr/011-realtime-stream-sse.md §6 against a real Redis instance and
// real net/http.Server with global 15s WriteTimeout.
func TestADR011_AllMandatoryValidations(t *testing.T) {
	rdb := startRedis(t)
	ctx := context.Background()

	orgA := uuid.NewString()
	orgB := uuid.NewString()
	projA1 := uuid.NewString()
	projA2 := uuid.NewString()
	userA := uuid.NewString()
	sessA := uuid.NewString()

	t.Run("1. Single-use ticket under concurrent consumption and rejection of long-lived tokens in query", func(t *testing.T) {
		broker := NewBroker(rdb, clock.System{}, nil)
		defer broker.Shutdown()

		raw, _, err := broker.IssueTicket(ctx, TicketPayload{
			UserID:         userA,
			SessionID:      sessA,
			OrganizationID: orgA,
		})
		if err != nil {
			t.Fatalf("IssueTicket: %v", err)
		}

		// 10 concurrent consumers: EXACTLY ONE must succeed (atomic GETDEL).
		var wins atomic.Int32
		var wg sync.WaitGroup
		for range 10 {
			wg.Add(1)
			go func() {
				defer wg.Done()
				if _, cErr := broker.ConsumeTicket(ctx, raw); cErr == nil {
					wins.Add(1)
				}
			}()
		}
		wg.Wait()
		if wins.Load() != 1 {
			t.Fatalf("concurrent ticket consumption wins = %d, want exactly 1", wins.Load())
		}

		// Long-lived tokens in query MUST return 400 (ADR-011 §3.1).
		h, _ := NewHandler(HandlerConfig{Broker: broker})
		r := chi.NewRouter()
		h.MountStream(r)
		for _, path := range []string{
			"/api/v1/stream?token=vg_cli_abc_secret",
			"/api/v1/stream?ticket=vg_cli_abc_secret",
			"/api/v1/stream?api_key=anything",
		} {
			req := httptest.NewRequest(http.MethodGet, path, nil)
			rec := httptest.NewRecorder()
			r.ServeHTTP(rec, req)
			if rec.Code != http.StatusBadRequest {
				t.Fatalf("GET %s = %d, want 400", path, rec.Code)
			}
		}
	})

	t.Run("2. Cross-tenant isolation and vg_cli_ project scoping (never receives user notifications)", func(t *testing.T) {
		broker := NewBroker(rdb, clock.System{}, nil)
		defer broker.Shutdown()

		cliKeyA1 := "vg_cli_projA1_secret1234567890abcdef"
		auth := fakeCredAuth{creds: map[string]credentials.AuthenticatedCredential{
			cliKeyA1: {ID: "cred-a1", OrganizationID: orgA, ProjectID: projA1, Kind: credentials.KindClient},
		}}
		h, _ := NewHandler(HandlerConfig{
			Broker:          broker,
			CredAuth:        auth,
			HeartbeatPeriod: 200 * time.Millisecond,
			RevalidateEvery: time.Minute,
		})
		r := chi.NewRouter()
		h.MountStream(r)
		srv := httptest.NewServer(r)
		defer srv.Close()

		reqCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
		defer cancel()
		req, _ := http.NewRequestWithContext(reqCtx, http.MethodGet, srv.URL+"/api/v1/stream", nil)
		req.Header.Set("Authorization", "Bearer "+cliKeyA1)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatalf("connect stream: %v", err)
		}
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("status = %d, want 200", resp.StatusCode)
		}

		sc := bufio.NewScanner(resp.Body)
		// Wait for ": connected"
		for sc.Scan() {
			if strings.Contains(sc.Text(), "connected") {
				break
			}
		}

		// Publish: (a) Org B event (MUST NOT arrive), (b) Org A projA2 event (MUST NOT arrive),
		// (c) Org A user notification (MUST NOT arrive on vg_cli_), (d) Org A projA1 incident (MUST arrive!).
		_, _ = broker.Publish(ctx, Event{Organization: orgB, Type: "incident.created", ResourceID: "inc-orgB", ProjectID: projA1})
		_, _ = broker.Publish(ctx, Event{Organization: orgA, Type: "incident.created", ResourceID: "inc-projA2", ProjectID: projA2})
		_, _ = broker.Publish(ctx, Event{Organization: orgA, TargetUserID: userA, Type: "notification.created", ResourceID: "notif-userA", ProjectID: projA1})
		_, _ = broker.Publish(ctx, Event{Organization: orgA, Type: "incident.created", ResourceID: "inc-projA1-ok", ProjectID: projA1, Severity: "critical", Status: "open"})

		var gotData string
		for sc.Scan() {
			line := sc.Text()
			if strings.HasPrefix(line, "data: ") {
				gotData = strings.TrimPrefix(line, "data: ")
				break
			}
		}
		if !strings.Contains(gotData, "inc-projA1-ok") {
			t.Fatalf("expected inc-projA1-ok, got %q", gotData)
		}
		if strings.Contains(gotData, "inc-orgB") || strings.Contains(gotData, "inc-projA2") || strings.Contains(gotData, "notif-userA") {
			t.Fatalf("cross-tenant or scope leak: %q", gotData)
		}
	})

	t.Run("3. Revalidation cuts stream with event: unauthorized when session/membership revoked", func(t *testing.T) {
		broker := NewBroker(rdb, clock.System{}, nil)
		defer broker.Shutdown()

		reval := &toggleRevalidator{}
		reval.sessionValid.Store(true)
		h, _ := NewHandler(HandlerConfig{
			Broker:          broker,
			Revalidator:     reval,
			HeartbeatPeriod: 500 * time.Millisecond,
			RevalidateEvery: 100 * time.Millisecond,
		})
		r := chi.NewRouter()
		h.MountStream(r)
		srv := httptest.NewServer(r)
		defer srv.Close()

		raw, _, err := broker.IssueTicket(ctx, TicketPayload{UserID: userA, SessionID: sessA, OrganizationID: orgA})
		if err != nil {
			t.Fatal(err)
		}

		reqCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
		defer cancel()
		req, _ := http.NewRequestWithContext(reqCtx, http.MethodGet, srv.URL+"/api/v1/stream?ticket="+raw, nil)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()

		// Revoke session/membership while stream is open.
		reval.sessionValid.Store(false)

		sc := bufio.NewScanner(resp.Body)
		sawUnauthorized := false
		for sc.Scan() {
			if strings.TrimSpace(sc.Text()) == "event: unauthorized" {
				sawUnauthorized = true
				break
			}
		}
		if !sawUnauthorized {
			t.Fatal("expected event: unauthorized upon session/membership revocation")
		}
	})

	t.Run("4. ResponseController.SetWriteDeadline survives past short global WriteTimeout and SIGTERM shuts down cleanly", func(t *testing.T) {
		broker := NewBroker(rdb, clock.System{}, nil)
		h, _ := NewHandler(HandlerConfig{
			Broker:          broker,
			HeartbeatPeriod: 150 * time.Millisecond,
			RevalidateEvery: time.Minute,
			WriteDeadline:   2 * time.Second,
		})
		r := chi.NewRouter()
		h.MountStream(r)

		// Real net/http.Server with a tiny 400ms global WriteTimeout: without SetWriteDeadline,
		// a stream held open > 800ms would be severed by net/http!
		srv := httptest.NewUnstartedServer(r)
		srv.Config.WriteTimeout = 400 * time.Millisecond
		srv.Start()
		defer srv.Close()

		raw, _, _ := broker.IssueTicket(ctx, TicketPayload{UserID: userA, SessionID: sessA, OrganizationID: orgA})
		reqCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
		defer cancel()
		req, _ := http.NewRequestWithContext(reqCtx, http.MethodGet, srv.URL+"/api/v1/stream?ticket="+raw, nil)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()

		sc := bufio.NewScanner(resp.Body)
		pings := 0
		go func() {
			time.Sleep(850 * time.Millisecond) // > 2x global WriteTimeout!
			broker.Shutdown()                  // simulate SIGTERM graceful drain
		}()
		sawReconnect := false
		for sc.Scan() {
			line := strings.TrimSpace(sc.Text())
			if line == ": ping" {
				pings++
			}
			if line == "event: reconnect" {
				sawReconnect = true
				break
			}
		}
		if pings < 3 {
			t.Fatalf("expected >= 3 heartbeats past global WriteTimeout, got %d", pings)
		}
		if !sawReconnect {
			t.Fatal("expected event: reconnect on broker.Shutdown()")
		}
	})

	t.Run("5. Last-Event-ID resumption without loss/duplication and event: reset on expired ID", func(t *testing.T) {
		broker := NewBroker(rdb, clock.System{}, nil)
		defer broker.Shutdown()

		orgResume := uuid.NewString()
		id1, err := broker.Publish(ctx, Event{Organization: orgResume, Type: "incident.created", ResourceID: "r1"})
		if err != nil {
			t.Fatal(err)
		}
		id2, err := broker.Publish(ctx, Event{Organization: orgResume, Type: "incident.updated", ResourceID: "r2"})
		if err != nil {
			t.Fatal(err)
		}

		// Resume from id1 -> must receive ONLY r2 (no duplicate r1).
		sub, replay, resetNeeded, err := broker.Subscribe(ctx, orgResume, id1)
		if err != nil {
			t.Fatal(err)
		}
		defer broker.Unsubscribe(sub)
		if resetNeeded || len(replay) != 1 || replay[0].ID != id2 || replay[0].ResourceID != "r2" {
			t.Fatalf("resume from id1: reset=%v replay=%+v", resetNeeded, replay)
		}

		// Resume from ancient/evicted ID "0-1" -> must signal resetNeeded = true!
		sub2, _, reset2, err := broker.Subscribe(ctx, orgResume, "0-1")
		if err != nil {
			t.Fatal(err)
		}
		defer broker.Unsubscribe(sub2)
		if !reset2 {
			t.Fatal("expected resetNeeded=true for evicted/expired Last-Event-ID")
		}
	})

	t.Run("6. Two API instances fan-out via Redis Pub/Sub and ZSET 5-connection limit per user (429)", func(t *testing.T) {
		broker1 := NewBroker(rdb, clock.System{}, nil)
		broker2 := NewBroker(rdb, clock.System{}, nil)
		defer broker1.Shutdown()
		defer broker2.Shutdown()

		orgFan := uuid.NewString()
		// Client subscribes on instance 2; event published on instance 1 arrives on instance 2!
		sub2, _, _, err := broker2.Subscribe(ctx, orgFan, "")
		if err != nil {
			t.Fatal(err)
		}
		defer broker2.Unsubscribe(sub2)

		time.Sleep(50 * time.Millisecond)
		if _, err := broker1.Publish(ctx, Event{Organization: orgFan, Type: "alert.state_changed", ResourceID: "rule-fanout"}); err != nil {
			t.Fatal(err)
		}

		select {
		case del := <-sub2.Events():
			if del.Event.ResourceID != "rule-fanout" {
				t.Fatalf("unexpected fanout event: %+v", del.Event)
			}
		case <-time.After(3 * time.Second):
			t.Fatal("timed out waiting for cross-instance Pub/Sub fan-out")
		}

		// ZSET connection slot limit: 5 per user allowed, 6th returns ErrConnectionLimit (429).
		limitUser := "user:" + uuid.NewString()
		for i := range MaxConnsPerUser {
			if err := broker1.AcquireSlot(ctx, orgFan, limitUser, fmt.Sprintf("c-%d", i), MaxConnsPerUser, time.Minute); err != nil {
				t.Fatalf("slot %d failed: %v", i, err)
			}
		}
		if err := broker1.AcquireSlot(ctx, orgFan, limitUser, "c-overflow", MaxConnsPerUser, time.Minute); err != ErrConnectionLimit {
			t.Fatalf("6th slot = %v, want ErrConnectionLimit", err)
		}
		_ = httpserver.Drain{}
	})
}
