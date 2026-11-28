//go:build contract

package sourcemaps_contract_test

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"
	"github.com/testcontainers/testcontainers-go"
	"github.com/testcontainers/testcontainers-go/wait"

	"github.com/Yhanko/vigia/internal/modules/credentials"
	"github.com/Yhanko/vigia/internal/modules/ingestion"
	"github.com/Yhanko/vigia/internal/modules/issues"
	"github.com/Yhanko/vigia/internal/modules/sourcemaps"
	"github.com/Yhanko/vigia/internal/platform/clock"
	"github.com/Yhanko/vigia/internal/platform/crypto"
	"github.com/Yhanko/vigia/internal/platform/database"
	"github.com/Yhanko/vigia/internal/platform/objectstore/disk"
	"github.com/Yhanko/vigia/migrations"
)

const timescaleImage = "timescale/timescaledb:2.32.1-pg18@sha256:70e6526ad8e31e3f4833f2c5863b50b92d7a6bee4d432ad1f660e2c6dd956d94"

type staticAuth struct {
	cred credentials.AuthenticatedCredential
	raw  string
}

func (a staticAuth) AuthenticateSecret(_ context.Context, rawKey, _ string) (credentials.AuthenticatedCredential, error) {
	if rawKey != a.raw {
		return credentials.AuthenticatedCredential{}, credentials.ErrInvalidCredential
	}
	return a.cred, nil
}

// TestSentryCLIAndVitePluginEndToEndContract verifies CTO #69:
// 1. Pinned @sentry/vite-plugin builds a minified Vite bundle with Debug IDs and uploads it to Vigia /api/0/.
// 2. Pinned @sentry/cli uploads the dist/ source maps directly to Vigia /api/0/.
// 3. A minified error event referencing the built bundle's Debug ID is deminified on the persisted issue.
func TestSentryCLIAndVitePluginEndToEndContract(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()

	fixtureDir, err := os.Getwd()
	if err != nil {
		t.Fatalf("getwd: %v", err)
	}
	if _, err := os.Stat(filepath.Join(fixtureDir, "node_modules")); err != nil {
		t.Fatalf("node_modules not installed in %s (run pnpm install first): %v", fixtureDir, err)
	}

	adminPass := "vigia_contract_admin"
	appPass := "vigia_contract_app"
	pgCtr, err := testcontainers.GenericContainer(ctx, testcontainers.GenericContainerRequest{
		ContainerRequest: testcontainers.ContainerRequest{
			Image:        timescaleImage,
			ExposedPorts: []string{"5432/tcp"},
			Env: map[string]string{
				"POSTGRES_USER":     "vigia",
				"POSTGRES_PASSWORD": adminPass,
				"POSTGRES_DB":       "vigia",
			},
			WaitingFor: wait.ForLog("database system is ready to accept connections").WithOccurrence(2).WithStartupTimeout(90 * time.Second),
		},
		Started: true,
	})
	if err != nil {
		t.Fatalf("start timescale: %v", err)
	}
	t.Cleanup(func() { _ = pgCtr.Terminate(context.Background()) })

	host, _ := pgCtr.Host(ctx)
	port, _ := pgCtr.MappedPort(ctx, "5432/tcp")
	adminDSN := fmt.Sprintf("postgres://vigia:%s@%s:%s/vigia?sslmode=disable", url.QueryEscape(adminPass), host, port.Port())
	appDSN := fmt.Sprintf("postgres://vigia_app:%s@%s:%s/vigia?sslmode=disable", url.QueryEscape(appPass), host, port.Port())

	if err := database.EnsureRoles(ctx, adminDSN, appPass); err != nil {
		t.Fatalf("EnsureRoles: %v", err)
	}
	if err := database.Migrate(ctx, adminDSN, migrations.FS, "up"); err != nil {
		t.Fatalf("Migrate: %v", err)
	}

	adminPool, err := database.NewPool(ctx, adminDSN, database.PoolOptions{MaxConns: 4, StatementTimeout: 10 * time.Second})
	if err != nil {
		t.Fatalf("admin pool: %v", err)
	}
	t.Cleanup(adminPool.Close)

	pool, err := database.NewPool(ctx, appDSN, database.PoolOptions{MaxConns: 8, StatementTimeout: 10 * time.Second})
	if err != nil {
		t.Fatalf("app pool: %v", err)
	}
	t.Cleanup(pool.Close)

	orgID := uuid.New()
	projID := uuid.New()
	if _, err := adminPool.Exec(ctx, `INSERT INTO organizations (id, name, slug, status) VALUES ($1, 'Contract Org', 'contract-org', 'active')`, orgID); err != nil {
		t.Fatalf("seed org: %v", err)
	}
	if _, err := adminPool.Exec(ctx, `INSERT INTO projects (id, organization_id, public_id, name, slug, platform, status) VALUES ($1, $2, 9901, 'Contract Web', 'contract-web', 'javascript', 'active')`, projID, orgID); err != nil {
		t.Fatalf("seed project: %v", err)
	}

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

	artifactsDir := t.TempDir()
	store, err := disk.New(disk.Config{BaseDir: artifactsDir})
	if err != nil {
		t.Fatalf("disk.New: %v", err)
	}
	smSvc, err := sourcemaps.NewService(sourcemaps.ServiceConfig{
		Pool:   pool,
		Store:  store,
		Cipher: enc,
		Clock:  clock.System{},
	})
	if err != nil {
		t.Fatalf("sourcemaps.NewService: %v", err)
	}

	cliToken := "vg_cli_contract_test_token_0123456789abcdef"
	auth := staticAuth{
		raw: cliToken,
		cred: credentials.AuthenticatedCredential{
			ID:             uuid.NewString(),
			OrganizationID: orgID.String(),
			ProjectID:      projID.String(),
			Kind:           credentials.KindClient,
			Scopes:         []string{sourcemaps.ScopeSourcemapsWrite},
		},
	}

	var srv *httptest.Server
	smHandler, err := sourcemaps.NewHandler(sourcemaps.HandlerConfig{
		Service: smSvc,
		Auth:    auth,
	})
	if err != nil {
		t.Fatalf("sourcemaps.NewHandler: %v", err)
	}
	r := chi.NewRouter()
	smHandler.MountSentryAPI0(r)
	srv = httptest.NewServer(r)
	t.Cleanup(srv.Close)

	pnpmCmd := "pnpm"
	if runtime.GOOS == "windows" {
		pnpmCmd = "pnpm.cmd"
	}

	// 1. Run real Vite build with pinned @sentry/vite-plugin uploading to Vigia /api/0/.
	viteBuild := exec.CommandContext(ctx, pnpmCmd, "exec", "vite", "build") //nolint:gosec // controlled test fixture
	viteBuild.Dir = fixtureDir
	viteBuild.Env = append(os.Environ(),
		"VIGIA_URL="+srv.URL,
		"VIGIA_AUTH_TOKEN="+cliToken,
		"VIGIA_ORG="+orgID.String(),
		"VIGIA_PROJECT="+projID.String(),
		"SENTRY_DISABLE_TELEMETRY=1",
	)
	if out, err := viteBuild.CombinedOutput(); err != nil {
		t.Fatalf("vite build with @sentry/vite-plugin failed: %v\n%s", err, string(out))
	}

	// 2. Also run pinned @sentry/cli directly to upload ./dist sourcemaps to Vigia /api/0/.
	cliUpload := exec.CommandContext(ctx, pnpmCmd, "exec", "sentry-cli", //nolint:gosec // controlled test fixture
		"sourcemaps", "upload",
		"--release", "contract-web@1.0.0",
		"./dist",
	)
	cliUpload.Dir = fixtureDir
	// Configured through environment variables, the way a real CI pipeline does it.
	cliUpload.Env = append(os.Environ(),
		"SENTRY_URL="+srv.URL,
		"SENTRY_AUTH_TOKEN="+cliToken,
		"SENTRY_ORG="+orgID.String(),
		"SENTRY_PROJECT="+projID.String(),
		"SENTRY_DISABLE_TELEMETRY=1",
	)
	if out, err := cliUpload.CombinedOutput(); err != nil {
		t.Fatalf("@sentry/cli sourcemaps upload failed: %v\n%s", err, string(out))
	}

	// 3. Extract the real Debug ID and column offset of "Payment gateway timeout" from the minified dist JS.
	jsFiles, err := filepath.Glob(filepath.Join(fixtureDir, "dist", "assets", "*.js"))
	if err != nil || len(jsFiles) == 0 {
		t.Fatalf("expected built JS asset in dist/assets/*.js, got %v (err=%v)", jsFiles, err)
	}
	jsBytes, err := os.ReadFile(jsFiles[0])
	if err != nil {
		t.Fatalf("read built js: %v", err)
	}
	jsStr := string(jsBytes)
	// @sentry/vite-plugin 11 injects the Debug ID as a runtime snippet
	// (`sentry-dbid-<uuid>`, read by the browser SDK into debug_meta);
	// older tooling writes a `//# debugId=<uuid>` comment. Accept both.
	reDebugID := regexp.MustCompile(`(?:sentry-dbid-|//# debugId=)([0-9a-fA-F-]{36})`)
	matches := reDebugID.FindStringSubmatch(jsStr)
	if len(matches) < 2 {
		t.Fatalf("could not find a Debug ID in built JS:\n%s", jsStr)
	}
	debugID := matches[1]

	// Locate line and column of the minified throw statement inside the built JS.
	lines := strings.Split(jsStr, "\n")
	minLine, minCol := 1, 1
	for idx, l := range lines {
		if pos := strings.Index(l, "Payment gateway timeout"); pos >= 0 {
			minLine = idx + 1
			minCol = pos + 1
			break
		}
	}

	// 4. Send a minified error event referencing the built Debug ID through issues.Service.
	issueSvc, err := issues.NewService(issues.ServiceConfig{
		Pool:       pool,
		Deminifier: smSvc,
		Clock:      clock.System{},
	})
	if err != nil {
		t.Fatalf("issues.NewService: %v", err)
	}

	assetBase := filepath.Base(jsFiles[0])
	eventID := strings.ReplaceAll(uuid.NewString(), "-", "")
	minEventPayload := []byte(fmt.Sprintf(`{
		"event_id": %q,
		"level": "error",
		"platform": "javascript",
		"release": "contract-web@1.0.0",
		"debug_meta": {"images": [{"type": "sourcemap", "debug_id": %q, "code_file": "https://app.vigia.ao/assets/%s"}]},
		"exception": {"values": [{"type": "Error", "value": "Payment gateway timeout", "stacktrace": {"frames": [
			{"filename": %q, "abs_path": "https://app.vigia.ao/assets/%s", "function": "?", "lineno": %d, "colno": %d, "in_app": true}
		]}}]}
	}`, eventID, debugID, assetBase, assetBase, assetBase, minLine, minCol))

	res, err := issueSvc.ProcessErrorEvent(ctx, ingestion.ProcessErrorEventArgs{
		OrganizationID: orgID.String(),
		ProjectID:      projID.String(),
		EventID:        eventID,
		Environment:    "production",
		Payload:        minEventPayload,
		ReceivedAt:     time.Now().UTC(),
	})
	if err != nil || !res.IsNew {
		t.Fatalf("ProcessErrorEvent: res=%+v err=%v", res, err)
	}

	var culprit string
	if err := adminPool.QueryRow(ctx, `SELECT culprit FROM issues WHERE id = $1`, res.IssueID).Scan(&culprit); err != nil {
		t.Fatalf("query issue culprit: %v", err)
	}
	var storedPayload []byte
	if err := adminPool.QueryRow(ctx, `SELECT payload FROM issue_events WHERE event_id = $1`, eventID).Scan(&storedPayload); err != nil {
		t.Fatalf("query event payload: %v", err)
	}
	payloadStr := string(storedPayload)
	if !strings.Contains(culprit, "checkout.ts") {
		t.Fatalf("expected deminified culprit containing checkout.ts, got %q (payload=%s)", culprit, payloadStr)
	}
	if !strings.Contains(payloadStr, "checkout.ts") || !strings.Contains(payloadStr, `"_raw"`) {
		t.Fatalf("expected deminified frame referencing checkout.ts with _raw preserved, got: %s", payloadStr)
	}
}
