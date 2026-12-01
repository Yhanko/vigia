//go:build contract

// Package sentrymatrix_test is the automated compatibility matrix of the
// official Sentry SDKs against the real Vigia ingestion (TASKS 2.9,
// ADR-017 §3.10). Each SDK runs, at the minimum supported version, inside a
// minimal app in a container and sends real errors; the test checks the
// issue, the title, the stack trace and the grouping.
//
//	go test -tags=contract -timeout=40m -v ./tests/contract/sentry/...
//	VIGIA_SDK_MATRIX=node,go go test -tags=contract ...   # a subset
package sentrymatrix_test

import (
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/testcontainers/testcontainers-go"
	"github.com/testcontainers/testcontainers-go/wait"

	"github.com/Yhanko/vigia/tests/internal/platformtest"
)

// sdkCase is one row of the matrix. Images are pinned by digest; the SDK
// version is the minimum promised in ADR-017 §3.10.
type sdkCase struct {
	name     string
	image    string
	version  string
	platform string // the "platform" the SDK stamps on its events
}

var matrix = []sdkCase{
	{"node", "node:24-alpine@sha256:116b800c3754b440ee0aa3ed2f20f5bf3d99a554bfd9adeea09ea8017f6e85f5", "8.0.0", "node"},
	{"browser", "node:24-alpine@sha256:116b800c3754b440ee0aa3ed2f20f5bf3d99a554bfd9adeea09ea8017f6e85f5", "8.0.0", "javascript"},
	{"python", "python:3.12-alpine@sha256:c5ba3deef00c7758561a0f03c26f44f10589263d40e732b8748e0d1f38f6dd89", "2.0.0", "python"},
	{"php", "composer:2@sha256:5b2137f112f939a92788ceb5e55f54859d9dbf467a44037cf7760bdda949f365", "4.0.0", "php"},
	{"java", "eclipse-temurin:21-jdk-alpine@sha256:c07bb82e004a166b5d3d63b84ad70e2e822f228505e2e0c0b8dfdc2890d22f13", "7.0.0", "java"},
	{"dotnet", "mcr.microsoft.com/dotnet/sdk:8.0-alpine@sha256:4f4992f8f302150e4adb5e78c324731e968493a30c0638985ba29cb42a858cd6", "4.0.0", "csharp"},
	{"go", "golang:1.27.4-alpine3.24@sha256:70bd7ddea8b6cbe5d6943cde279d6b67feb10cc924fb9100d1d8757c1575b280", "0.27.0", "go"},
}

func selected(name string) bool {
	only := strings.TrimSpace(os.Getenv("VIGIA_SDK_MATRIX"))
	if only == "" {
		return true
	}
	for _, n := range strings.Split(only, ",") {
		if strings.TrimSpace(n) == name {
			return true
		}
	}
	return false
}

func TestSentrySDKMatrix(t *testing.T) {
	p := platformtest.Start(t, platformtest.Options{
		Plan: platformtest.PlanLimits{EventsPerDay: 10_000, OrgPerMinute: 1000, KeyPerMinute: 600, WhatsAppMonth: 10},
	})
	port, err := strconv.Atoi(p.Server.URL[strings.LastIndex(p.Server.URL, ":")+1:])
	if err != nil {
		t.Fatalf("server port: %v", err)
	}

	for _, sdk := range matrix {
		if !selected(sdk.name) {
			continue
		}
		t.Run(sdk.name, func(t *testing.T) {
			t.Parallel()
			proj, dsn := p.NewProjectDSN(t, "Matrix "+sdk.name)
			// The container reaches the test's HTTP server through the
			// testcontainers host-port tunnel (works on Linux CI and Docker Desktop).
			dsn = strings.Replace(dsn, "127.0.0.1:", testcontainers.HostInternal+":", 1)

			dir, _ := filepath.Abs(sdk.name)
			entries, err := os.ReadDir(dir)
			if err != nil {
				t.Fatalf("read %s: %v", dir, err)
			}
			var files []testcontainers.ContainerFile
			for _, e := range entries {
				files = append(files, testcontainers.ContainerFile{
					HostFilePath: filepath.Join(dir, e.Name()), ContainerFilePath: "/sdk/" + e.Name(), FileMode: 0o444,
				})
			}

			start := time.Now()
			ctr, err := testcontainers.Run(p.Ctx, sdk.image,
				testcontainers.WithHostPortAccess(port),
				testcontainers.WithFiles(files...),
				testcontainers.WithEnv(map[string]string{"SENTRY_DSN": dsn, "SDK_VERSION": sdk.version}),
				testcontainers.WithEntrypoint("sh", "/sdk/run.sh"),
				testcontainers.WithWaitStrategy(wait.ForExit().WithExitTimeout(15*time.Minute)),
			)
			if ctr != nil {
				t.Cleanup(func() { _ = testcontainers.TerminateContainer(ctr) })
			}
			if err != nil {
				t.Fatalf("run %s app: %v", sdk.name, err)
			}
			state, _ := ctr.State(p.Ctx)
			logs, _ := ctr.Logs(p.Ctx)
			out, _ := io.ReadAll(logs)
			if state == nil || state.ExitCode != 0 || !strings.Contains(string(out), "MATRIX-SENT") {
				t.Fatalf("%s app failed (exit %v):\n%s", sdk.name, state, out)
			}

			type issueRow struct {
				title  string
				events int64
				id     string
			}
			var rows []issueRow
			platformtest.Eventually(t, 60*time.Second, sdk.name+" issues", func() bool {
				rows = rows[:0]
				r, qErr := p.AdminPool.Query(p.Ctx, `SELECT id::text, title, event_count FROM issues WHERE project_id = $1 ORDER BY title`, proj.ID)
				if qErr != nil {
					t.Fatalf("query issues: %v", qErr)
				}
				defer r.Close()
				var total int64
				for r.Next() {
					var row issueRow
					if err := r.Scan(&row.id, &row.title, &row.events); err != nil {
						t.Fatalf("scan: %v", err)
					}
					total += row.events
					rows = append(rows, row)
				}
				return total >= 3
			})

			if len(rows) != 2 {
				t.Fatalf("%s: %d issues %+v, want 2 (same error grouped, different error apart)", sdk.name, len(rows), rows)
			}
			alpha, beta := rows[0], rows[1]
			if !containsFold(alpha.title, "MatrixAlpha") || alpha.events != 2 {
				t.Fatalf("%s: first issue %+v, want a MatrixAlpha title with 2 events", sdk.name, alpha)
			}
			if !containsFold(beta.title, "MatrixBeta") || beta.events != 1 {
				t.Fatalf("%s: second issue %+v, want a MatrixBeta title with 1 event", sdk.name, beta)
			}

			var frames int
			var platform string
			if err := p.AdminPool.QueryRow(p.Ctx, `
				SELECT COALESCE(jsonb_array_length(payload->'exception'->'values'->-1->'stacktrace'->'frames'), 0),
				       COALESCE(payload->>'platform', '')
				FROM issue_events WHERE issue_id = $1::uuid LIMIT 1`, alpha.id).Scan(&frames, &platform); err != nil {
				t.Fatalf("read event: %v", err)
			}
			if frames == 0 {
				t.Fatalf("%s: stored event has no stack trace frames", sdk.name)
			}
			if platform != sdk.platform {
				t.Errorf("%s: platform %q, want %q", sdk.name, platform, sdk.platform)
			}
			t.Logf("%s %s: OK in %s — issues %q (x%d) and %q (x%d), %d frames, platform %s",
				sdk.name, sdk.version, time.Since(start).Round(time.Second), alpha.title, alpha.events, beta.title, beta.events, frames, platform)
		})
	}
}

func containsFold(s, sub string) bool {
	return strings.Contains(strings.ToLower(s), strings.ToLower(sub))
}
