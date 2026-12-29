package gosdk_contract_test

import (
	"context"
	"encoding/hex"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"

	"github.com/Yhanko/vigia/internal/modules/credentials"
	"github.com/Yhanko/vigia/internal/modules/ingestion"
	"github.com/Yhanko/vigia/internal/modules/issues"
	"github.com/Yhanko/vigia/internal/modules/quotas"
	"github.com/Yhanko/vigia/internal/platform/clock"
	"github.com/Yhanko/vigia/internal/platform/database"
)

const (
	contractPublicKey       = "0123456789abcdef0123456789abcdef"
	contractProjectPublicID = int64(42)
)

type stubDSNAuth struct {
	auth credentials.AuthenticatedDSN
}

func (s stubDSNAuth) AuthenticateDSN(_ context.Context, publicKey string, expectedProjectPublicID int64) (credentials.AuthenticatedDSN, error) {
	if publicKey != contractPublicKey || expectedProjectPublicID != contractProjectPublicID {
		return credentials.AuthenticatedDSN{}, credentials.ErrInvalidCredential
	}
	return s.auth, nil
}

type stubQuotas struct{}

func (stubQuotas) GetPlan(_ context.Context, _ database.TenantID) (quotas.Plan, error) {
	return quotas.Plan{MaxEventsPerDay: 100_000, MaxEventsPerMonth: 1_000_000}, nil
}

func (stubQuotas) ConsumeEvents(_ context.Context, _ database.TenantID, _ int64) (quotas.QuotaDecision, error) {
	return quotas.QuotaDecision{Allowed: true}, nil
}

func (stubQuotas) RefundEvents(_ context.Context, _ database.TenantID, _ int64) {}

type memDedup struct {
	mu   sync.Mutex
	seen map[string]struct{}
}

func (d *memDedup) SetNX(_ context.Context, key string, _ time.Duration) (bool, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.seen == nil {
		d.seen = make(map[string]struct{})
	}
	if _, ok := d.seen[key]; ok {
		return false, nil
	}
	d.seen[key] = struct{}{}
	return true, nil
}

func (d *memDedup) Del(_ context.Context, key string) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	delete(d.seen, key)
	return nil
}

type capturingEnqueuer struct {
	mu     sync.Mutex
	events []ingestion.ProcessErrorEventArgs
}

func (e *capturingEnqueuer) EnqueueErrorEvent(_ context.Context, args ingestion.ProcessErrorEventArgs) error {
	e.mu.Lock()
	e.events = append(e.events, args)
	e.mu.Unlock()
	return nil
}

func (e *capturingEnqueuer) snapshot() []ingestion.ProcessErrorEventArgs {
	e.mu.Lock()
	defer e.mu.Unlock()
	cp := make([]ingestion.ProcessErrorEventArgs, len(e.events))
	copy(cp, e.events)
	return cp
}

// TestGoSDKContractAgainstRealIngestion compiles and executes the standalone
// sdks/go module against Vigia's real ingestion.Handler and issues.ComputeGrouping
// (TASKS 2.10, ADR-017, ADR-021):
//   - Two MatrixAlpha errors group into the same fingerprint with in_app frames;
//   - MatrixBeta produces a distinct fingerprint;
//   - CaptureMessage and Recover middleware events arrive cleanly;
//   - Secrets are scrubbed locally by the SDK before ever reaching Vigia.
func TestGoSDKContractAgainstRealIngestion(t *testing.T) {
	if _, err := exec.LookPath("go"); err != nil {
		t.Skip("go binary not in PATH")
	}

	orgID := uuid.NewString()
	projID := uuid.NewString()
	credID := uuid.NewString()
	enq := &capturingEnqueuer{}
	h, err := ingestion.NewHandler(ingestion.HandlerOptions{
		DSNAuth: stubDSNAuth{
			auth: credentials.AuthenticatedDSN{
				ID:              credID,
				OrganizationID:  orgID,
				ProjectID:       projID,
				ProjectPublicID: contractProjectPublicID,
			},
		},
		Quotas:   stubQuotas{},
		Dedup:    &memDedup{},
		Enqueuer: enq,
		Clock:    clock.System{},
	})
	if err != nil {
		t.Fatalf("NewHandler: %v", err)
	}

	r := chi.NewRouter()
	h.Mount(r)
	srv := httptest.NewServer(r)
	defer srv.Close()

	dsn := strings.Replace(srv.URL, "http://", "http://"+contractPublicKey+"@", 1) + "/42"

	// Run a small temporary client program in t.TempDir() referencing the
	// standalone sdks/go module via a temporary go.mod replace (works on
	// read-only source trees and keeps root go.mod free of replace directives).
	sdkDir, err := filepath.Abs(filepath.Join("..", "..", "..", "sdks", "go"))
	if err != nil {
		t.Fatalf("resolve sdks/go: %v", err)
	}
	probeDir := t.TempDir()
	probeMod := "module vigia-contract-probe\n\ngo 1.24\n\nrequire github.com/Yhanko/vigia/sdks/go v0.0.0\n\nreplace github.com/Yhanko/vigia/sdks/go => " + filepath.ToSlash(sdkDir) + "\n"
	if err := os.WriteFile(filepath.Join(probeDir, "go.mod"), []byte(probeMod), 0o600); err != nil {
		t.Fatalf("write probe go.mod: %v", err)
	}

	probeSrc := `package main

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"time"

	vigia "github.com/Yhanko/vigia/sdks/go"
)

type MatrixAlpha struct{ msg string }
func (e MatrixAlpha) Error() string { return e.msg }

type MatrixBeta struct{ msg string }
func (e MatrixBeta) Error() string { return e.msg }

func chargeCard(order int) {
	vigia.CaptureException(
		MatrixAlpha{msg: fmt.Sprintf("order %d failed Bearer rawSecretToken999", order)},
		vigia.WithTag("password", "never-send-me"),
	)
}

func loadCart() {
	vigia.CaptureException(MatrixBeta{msg: "cart service unavailable"})
}

func main() {
	if err := vigia.Init(
		os.Getenv("VIGIA_DSN"),
		vigia.WithEnvironment("production"),
		vigia.WithRelease("contract-go@1.0.0"),
		vigia.WithBatchSize(5),
		vigia.WithBatchInterval(20*time.Millisecond),
	); err != nil {
		panic(err)
	}
	chargeCard(1001)
	chargeCard(1002)
	loadCart()
	vigia.CaptureMessage("checkout started", vigia.LevelInfo)

	h := vigia.Recover(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		panic("unexpected panic in handler")
	}))
	req := httptest.NewRequest(http.MethodGet, "https://app.vigia.ao/pay?token=secret123", nil)
	req.Header.Set("Authorization", "Bearer headerSecret777")
	h.ServeHTTP(httptest.NewRecorder(), req)

	if !vigia.Close(5 * time.Second) {
		os.Exit(2)
	}
}
`
	probeFile := filepath.Join(probeDir, "main.go")
	if err := os.WriteFile(probeFile, []byte(probeSrc), 0o600); err != nil {
		t.Fatalf("write probe: %v", err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "go", "run", ".")
	cmd.Dir = probeDir
	cmd.Env = append(os.Environ(), "VIGIA_DSN="+dsn)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("go sdk probe failed: %v\noutput:\n%s", err, out)
	}

	got := enq.snapshot()
	if len(got) != 5 {
		t.Fatalf("expected 5 enqueued events (2 Alpha, 1 Beta, 1 message, 1 panic), got %d", len(got))
	}

	alphaFP := map[string]int{}
	betaFP := map[string]int{}
	var sawMessage, sawPanic bool

	for _, ev := range got {
		raw := string(ev.Payload)
		for _, secret := range []string{"rawSecretToken999", "never-send-me", "secret123", "headerSecret777"} {
			if strings.Contains(raw, secret) {
				t.Errorf("secret %q reached Vigia ingestion unredacted: %s", secret, raw)
			}
		}

		g := issues.ComputeGrouping(ev.Payload, time.Now().UTC())
		if g.Platform != "go" {
			t.Errorf("platform = %q, want go", g.Platform)
		}
		if g.Release != "contract-go@1.0.0" {
			t.Errorf("release = %q, want contract-go@1.0.0", g.Release)
		}
		fp := g.GroupingVersion + ":" + hex.EncodeToString(g.Fingerprint[:8])
		switch {
		case strings.Contains(g.Title, "MatrixAlpha"):
			alphaFP[fp]++
		case strings.Contains(g.Title, "MatrixBeta"):
			betaFP[fp]++
		case strings.Contains(g.Title, "checkout started"):
			sawMessage = true
		case strings.Contains(g.Title, "unexpected panic"):
			sawPanic = true
		default:
			t.Errorf("unexpected grouped title: %q", g.Title)
		}
	}

	if len(alphaFP) != 1 {
		t.Fatalf("MatrixAlpha events did not group into 1 fingerprint: %v", alphaFP)
	}
	for fp, count := range alphaFP {
		if count != 2 {
			t.Errorf("MatrixAlpha grouped %d events, want 2", count)
		}
		if _, clash := betaFP[fp]; clash {
			t.Errorf("MatrixAlpha and MatrixBeta collided on fingerprint %s", fp)
		}
	}
	if len(betaFP) != 1 {
		t.Fatalf("MatrixBeta expected 1 fingerprint, got %v", betaFP)
	}
	if !sawMessage || !sawPanic {
		t.Errorf("missing expected events: sawMessage=%v sawPanic=%v", sawMessage, sawPanic)
	}
}
