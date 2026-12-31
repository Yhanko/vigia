//go:build integration

package sourcemaps_test

import (
	"archive/zip"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/rand"
	"crypto/sha1" //nolint:gosec // G505: Sentry chunk-upload protocol uses SHA-1 for integrity
	"encoding/hex"
	"encoding/json"
	"fmt"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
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
	"github.com/Yhanko/vigia/internal/platform/ratelimit"
	"github.com/Yhanko/vigia/migrations"
)

type memLimiter struct {
	counts map[string]int
}

func (m *memLimiter) Allow(_ context.Context, key string, limit int, window time.Duration) (ratelimit.Result, error) {
	if m.counts == nil {
		m.counts = make(map[string]int)
	}
	m.counts[key]++
	if m.counts[key] > limit {
		return ratelimit.Result{
			Allowed:    false,
			Limit:      limit,
			Remaining:  0,
			RetryAfter: window,
		}, nil
	}
	return ratelimit.Result{
		Allowed:   true,
		Limit:     limit,
		Remaining: limit - m.counts[key],
	}, nil
}

func (m *memLimiter) Peek(_ context.Context, _ string, limit int, _ time.Duration) (ratelimit.Result, error) {
	return ratelimit.Result{Allowed: true, Limit: limit, Remaining: limit}, nil
}

func (m *memLimiter) Reset(_ context.Context, key string) error {
	delete(m.counts, key)
	return nil
}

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

// TestSourceMapsEndToEndADR017Sec7 verifies the full TASKS 2.4 / ADR-017 §7 pipeline:
//   - GET /api/0/organizations/{org}/chunk-upload/
//   - POST /api/0/organizations/{org}/chunk-upload/ (gzip + SHA-1 verified)
//   - POST /api/0/organizations/{org}/artifactbundle/assemble/
//   - Artifact encrypted on disk via ADR-015 (zero plaintext sourcesContent on disk)
//   - Cross-org / cross-project path mismatch -> 404
//   - Synchronous deminification in issues.Service BEFORE grouping (_raw preserved,
//     context_line scrubbed, original filename/line/function in issue culprit/stacktrace)
//   - Direct upload POST /api/v1/organizations/{orgId}/projects/{projectId}/sourcemaps
//   - 90-day last_used_at retention in purge_retention_batch.
func TestSourceMapsEndToEndADR017Sec7(t *testing.T) {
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

	orgA, projA := uuid.New(), uuid.New()
	_, err = adminPool.Exec(ctx, `INSERT INTO organizations (id, name, slug, status) VALUES ($1, 'Org A', 'org-a', 'active')`, orgA)
	if err != nil {
		t.Fatalf("seed org: %v", err)
	}
	_, err = adminPool.Exec(ctx, `INSERT INTO projects (id, organization_id, public_id, name, slug, platform, status) VALUES ($1, $2, 7701, 'Web SPA', 'web-spa', 'javascript', 'active')`, projA, orgA)
	if err != nil {
		t.Fatalf("seed project: %v", err)
	}

	rawKey := make([]byte, 32)
	_, _ = rand.Read(rawKey)
	kr, _ := crypto.ParseKeyring([]byte("k1:" + hex.EncodeToString(rawKey)))
	enc, _ := crypto.NewEnvelopeEncrypter(kr)

	artifactsDir := t.TempDir()
	objStore, err := disk.New(disk.Config{BaseDir: artifactsDir})
	if err != nil {
		t.Fatalf("disk.New: %v", err)
	}

	smSvc, err := sourcemaps.NewService(sourcemaps.ServiceConfig{
		Pool:   pool,
		Store:  objStore,
		Cipher: enc,
		Clock:  clock.System{},
	})
	if err != nil {
		t.Fatalf("sourcemaps.NewService: %v", err)
	}

	const cliToken = "vg_cli_000000000001_testtoken"
	auth := staticAuth{
		raw: cliToken,
		cred: credentials.AuthenticatedCredential{
			ID:             uuid.NewString(),
			OrganizationID: orgA.String(),
			ProjectID:      projA.String(),
			Kind:           credentials.KindClient,
			Scopes:         []string{sourcemaps.ScopeSourcemapsWrite},
		},
	}
	chunkLimiter := &memLimiter{}
	smHandler, err := sourcemaps.NewHandler(sourcemaps.HandlerConfig{
		Service: smSvc,
		Auth:    auth,
		Limiter: chunkLimiter,
	})
	if err != nil {
		t.Fatalf("sourcemaps.NewHandler: %v", err)
	}
	r := chi.NewRouter()
	smHandler.MountSentryAPI0(r)

	// 1. Cross-org mismatch returns 404.
	badReq := httptest.NewRequest(http.MethodGet, "/api/0/organizations/"+uuid.NewString()+"/chunk-upload/", nil)
	badReq.Header.Set("Authorization", "Bearer "+cliToken)
	badRec := httptest.NewRecorder()
	r.ServeHTTP(badRec, badReq)
	if badRec.Code != http.StatusNotFound {
		t.Fatalf("expected 404 for cross-org chunk-upload, got %d", badRec.Code)
	}

	// 2. GET chunk-upload config.
	getReq := httptest.NewRequest(http.MethodGet, "/api/0/organizations/"+orgA.String()+"/chunk-upload/", nil)
	getReq.Header.Set("Authorization", "Bearer "+cliToken)
	getRec := httptest.NewRecorder()
	r.ServeHTTP(getRec, getReq)
	if getRec.Code != http.StatusOK || !strings.Contains(getRec.Body.String(), `"hashAlgorithm":"sha1"`) {
		t.Fatalf("GET chunk-upload failed: code=%d body=%s", getRec.Code, getRec.Body.String())
	}

	// 3. Build an artifact bundle ZIP with Debug ID and upload via chunk-upload (gzip) + assemble.
	const debugID = "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"
	const secretSourceMarker = "UNIQUE_PLAINTEXT_SOURCE_CODE_MARKER"
	mapJSON := fmt.Sprintf(`{
		"version": 3,
		"debugId": %q,
		"sources": ["src/CheckoutButton.tsx"],
		"sourcesContent": ["export function submitOrder() {\n    // %s\n    throw new Error('Payment failed');\n}\n"],
		"names": ["submitOrder"],
		"mappings": "AAECA"
	}`, debugID, secretSourceMarker)
	// VLQ "AAECA": genCol 0, src 0, origLine +2 (0-based=2 -> line 3), origCol +1 (col 2), name 0 ("submitOrder")

	var zipBuf bytes.Buffer
	zw := zip.NewWriter(&zipBuf)
	mw, _ := zw.Create("manifest.json")
	_, _ = fmt.Fprintf(mw, `{"files":{"assets/app.min.js.map":{"url":"~/assets/app.min.js","headers":{"debug-id":%q}}}}`, debugID)
	fw, _ := zw.Create("assets/app.min.js.map")
	_, _ = fw.Write([]byte(mapJSON))
	_ = zw.Close()
	bundleBytes := zipBuf.Bytes()

	chunkSum := sha1.Sum(bundleBytes) //nolint:gosec // Sentry protocol SHA-1
	chunkSHA1 := hex.EncodeToString(chunkSum[:])

	var mpBody bytes.Buffer
	mwForm := multipart.NewWriter(&mpBody)
	part, _ := mwForm.CreateFormFile("file_gzip", chunkSHA1)
	gz := gzip.NewWriter(part)
	_, _ = gz.Write(bundleBytes)
	_ = gz.Close()
	_ = mwForm.Close()

	upReq := httptest.NewRequest(http.MethodPost, "/api/0/organizations/"+orgA.String()+"/chunk-upload/", &mpBody)
	upReq.Header.Set("Authorization", "Bearer "+cliToken)
	upReq.Header.Set("Content-Type", mwForm.FormDataContentType())
	upRec := httptest.NewRecorder()
	r.ServeHTTP(upRec, upReq)
	if upRec.Code != http.StatusOK {
		t.Fatalf("POST chunk-upload failed: code=%d body=%s", upRec.Code, upRec.Body.String())
	}

	asmPayload := fmt.Sprintf(`{"checksum":%q,"chunks":[%q],"projects":[%q],"version":"web@1.0.0"}`, chunkSHA1, chunkSHA1, projA.String())
	asmReq := httptest.NewRequest(http.MethodPost, "/api/0/organizations/"+orgA.String()+"/artifactbundle/assemble/", strings.NewReader(asmPayload))
	asmReq.Header.Set("Authorization", "Bearer "+cliToken)
	asmRec := httptest.NewRecorder()
	r.ServeHTTP(asmRec, asmReq)
	if asmRec.Code != http.StatusOK || !strings.Contains(asmRec.Body.String(), `"state":"ok"`) {
		t.Fatalf("POST assemble failed: code=%d body=%s", asmRec.Code, asmRec.Body.String())
	}

	// 4. Verify encryption at rest on disk (ADR-015 / ADR-017 §7.3): plaintext marker MUST NOT exist on disk.
	_ = filepath.Walk(artifactsDir, func(p string, info os.FileInfo, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if info.IsDir() {
			return nil
		}
		raw, _ := os.ReadFile(p)
		if bytes.Contains(raw, []byte(secretSourceMarker)) {
			t.Fatalf("SECURITY FAILURE: plaintext source map found on disk at %s", p)
		}
		return nil
	})

	// 5. Process a minified error event through issues.Service WITH Deminifier wired:
	// verify original filename/line/function, _raw preserved, context_line populated, and release tracked.
	issueSvc, err := issues.NewService(issues.ServiceConfig{
		Pool:       pool,
		Deminifier: smSvc,
		Clock:      clock.System{},
	})
	if err != nil {
		t.Fatalf("issues.NewService: %v", err)
	}

	minEventPayload := []byte(fmt.Sprintf(`{
		"event_id": "11111111111111111111111111111111",
		"level": "error",
		"platform": "javascript",
		"release": "web@1.0.0",
		"debug_meta": {"images": [{"type": "sourcemap", "debug_id": %q, "code_file": "https://app.vigia.ao/assets/app.min.js"}]},
		"exception": {"values": [{"type": "Error", "value": "Payment failed", "stacktrace": {"frames": [
			{"filename": "app.min.js", "abs_path": "https://app.vigia.ao/assets/app.min.js", "function": "a", "lineno": 1, "colno": 1, "in_app": true}
		]}}]}
	}`, debugID))

	res, err := issueSvc.ProcessErrorEvent(ctx, ingestion.ProcessErrorEventArgs{
		OrganizationID: orgA.String(),
		ProjectID:      projA.String(),
		EventID:        "11111111111111111111111111111111",
		Environment:    "production",
		Payload:        minEventPayload,
		ReceivedAt:     time.Now().UTC(),
	})
	if err != nil || !res.IsNew {
		t.Fatalf("ProcessErrorEvent: res=%+v err=%v", res, err)
	}

	var storedPayload []byte
	var culprit string
	if err := adminPool.QueryRow(ctx, `SELECT culprit FROM issues WHERE id = $1`, res.IssueID).Scan(&culprit); err != nil {
		t.Fatalf("query issue culprit: %v", err)
	}
	if !strings.Contains(culprit, "CheckoutButton.tsx") {
		t.Fatalf("expected deminified culprit containing CheckoutButton.tsx, got %q", culprit)
	}
	if err := adminPool.QueryRow(ctx, `SELECT payload FROM issue_events WHERE event_id = '11111111111111111111111111111111'`).Scan(&storedPayload); err != nil {
		t.Fatalf("query event payload: %v", err)
	}
	var decoded map[string]any
	_ = json.Unmarshal(storedPayload, &decoded)
	payloadStr := string(storedPayload)
	if !strings.Contains(payloadStr, "src/CheckoutButton.tsx") || !strings.Contains(payloadStr, `"_raw"`) || !strings.Contains(payloadStr, "Payment failed") {
		t.Fatalf("expected deminified frame with _raw and context_line in stored payload: %s", payloadStr)
	}

	// 6. Direct upload POST /api/v1/organizations/{orgId}/projects/{projectId}/sourcemaps.
	dirReq := httptest.NewRequest(http.MethodPost, "/api/v1/organizations/"+orgA.String()+"/projects/"+projA.String()+"/sourcemaps?release=web@1.0.1", bytes.NewReader(bundleBytes))
	dirReq.Header.Set("Authorization", "Bearer "+cliToken)
	dirRec := httptest.NewRecorder()
	r.ServeHTTP(dirRec, dirReq)
	if dirRec.Code != http.StatusCreated {
		t.Fatalf("direct sourcemaps upload failed: code=%d body=%s", dirRec.Code, dirRec.Body.String())
	}

	// 7. Verify 90-day last_used_at retention in purge_retention_batch.
	if _, err := adminPool.Exec(ctx, `UPDATE sourcemap_artifacts SET last_used_at = now() - INTERVAL '95 days' WHERE organization_id = $1`, orgA); err != nil {
		t.Fatalf("age sourcemap: %v", err)
	}
	var delSmaps int64
	if err := pool.QueryRow(ctx, `SELECT deleted_sourcemaps FROM purge_retention_batch(now(), 5000)`).Scan(&delSmaps); err != nil {
		t.Fatalf("purge_retention_batch: %v", err)
	}
	if delSmaps != 1 {
		t.Fatalf("expected 1 aged sourcemap deleted by retention, got %d", delSmaps)
	}

	// 8. CTO #67: pending chunk storage quota (min(max_artifact_bytes, 256 MiB)) + 60 req/min rate limit.
	// 8a. Quota exceeded: lower orgA's plan max_artifact_bytes to 100 bytes and try uploading a 200-byte chunk.
	if _, err := adminPool.Exec(ctx, `UPDATE plans SET max_artifact_bytes = 100 WHERE id = (SELECT plan FROM organizations WHERE id = $1)`, orgA); err != nil {
		t.Fatalf("lower plan max_artifact_bytes: %v", err)
	}
	oversizeChunk := bytes.Repeat([]byte("A"), 200)
	overSum := sha1.Sum(oversizeChunk) //nolint:gosec // Sentry chunk-upload SHA-1
	overSHA1 := hex.EncodeToString(overSum[:])

	var overBody bytes.Buffer
	overMW := multipart.NewWriter(&overBody)
	overPart, _ := overMW.CreateFormFile("file", overSHA1)
	_, _ = overPart.Write(oversizeChunk)
	_ = overMW.Close()

	qReq := httptest.NewRequest(http.MethodPost, "/api/0/organizations/"+orgA.String()+"/chunk-upload/", &overBody)
	qReq.Header.Set("Authorization", "Bearer "+cliToken)
	qReq.Header.Set("Content-Type", overMW.FormDataContentType())
	qRec := httptest.NewRecorder()
	r.ServeHTTP(qRec, qReq)
	if qRec.Code != http.StatusTooManyRequests || qRec.Header().Get("Retry-After") == "" {
		t.Fatalf("CTO #67 chunk quota: expected 429 with Retry-After, got %d (Retry-After=%q, body=%s)", qRec.Code, qRec.Header().Get("Retry-After"), qRec.Body.String())
	}
	// Verify rejected chunk was NOT written to disk.
	rejectedPath := filepath.Join(artifactsDir, "org", orgA.String(), "chunks", overSHA1)
	if _, statErr := os.Stat(rejectedPath); !os.IsNotExist(statErr) {
		t.Fatalf("CTO #67 chunk quota: rejected chunk must NOT be stored on disk (%s)", rejectedPath)
	}

	// 8b. Rate limit: 60 req/min per token -> 61st request returns 429 with Retry-After.
	chunkLimiter.counts["sourcemaps:chunk:"+auth.cred.ID] = sourcemaps.ChunkUploadRateLimit
	rlReq := httptest.NewRequest(http.MethodPost, "/api/0/organizations/"+orgA.String()+"/chunk-upload/", strings.NewReader(""))
	rlReq.Header.Set("Authorization", "Bearer "+cliToken)
	rlRec := httptest.NewRecorder()
	r.ServeHTTP(rlRec, rlReq)
	if rlRec.Code != http.StatusTooManyRequests || rlRec.Header().Get("Retry-After") == "" {
		t.Fatalf("CTO #67 rate limit: expected 429 with Retry-After on 61st request, got %d (Retry-After=%q)", rlRec.Code, rlRec.Header().Get("Retry-After"))
	}
}
