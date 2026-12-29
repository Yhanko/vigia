//go:build integration

package deploy_test

import (
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// TestCaddyRealDeployAndRollback_CTO90 proves CTO #90 against the real pinned
// Caddy container and real docker compose + scripts/deploy.sh + scripts/smoke-test.sh:
//  1. Deploy sha1 -> real Caddy serves CADDY_CONFIG_V1;
//  2. Deploy sha2 (new Caddyfile in releases/sha2) -> real Caddy is recreated and
//     serves CADDY_CONFIG_V2 (never stuck on the old host file inode);
//  3. Rollback -> scripts/deploy.sh restores sha1's compose & Caddyfile, recreates
//     real Caddy, and real Caddy serves CADDY_CONFIG_V1 again.
func TestCaddyRealDeployAndRollback_CTO90(t *testing.T) {
	dockerPath, err := exec.LookPath("docker")
	if err != nil {
		if os.Getenv("CI") != "" {
			t.Fatalf("docker CLI required in CI: %v", err)
		}
		t.Skip("docker CLI not available in PATH")
	}

	repoRoot, err := filepath.Abs("../..")
	if err != nil {
		t.Fatalf("resolve repo root: %v", err)
	}

	// Pick a free loopback port so parallel runs never collide.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("pick free port: %v", err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	_ = ln.Close()

	workDir := t.TempDir()
	stateDir := filepath.Join(workDir, "state")
	scriptsDir := filepath.Join(workDir, "scripts")
	if err := os.MkdirAll(scriptsDir, 0o755); err != nil {
		t.Fatalf("mkdir scripts: %v", err)
	}
	for _, name := range []string{"deploy.sh", "smoke-test.sh"} {
		raw, rErr := os.ReadFile(filepath.Join(repoRoot, "scripts", name))
		if rErr != nil {
			t.Fatalf("read scripts/%s: %v", name, rErr)
		}
		if wErr := os.WriteFile(filepath.Join(scriptsDir, name), raw, 0o755); wErr != nil {
			t.Fatalf("write scripts/%s: %v", name, wErr)
		}
	}

	projectName := fmt.Sprintf("vigia-cto90-%d", time.Now().UnixNano())
	t.Cleanup(func() {
		cmd := exec.Command(dockerPath, "compose", "-p", projectName, "-f", "compose.yaml", "-f", "compose.prod.yaml", "down", "-v", "--remove-orphans")
		cmd.Dir = workDir
		_ = cmd.Run()
	})

	// Minimal compose.yaml + compose.prod.yaml defining the real pinned Caddy container
	// mounting ./infrastructure/docker/caddy/Caddyfile read-only, exactly like prod.
	composeBase := fmt.Sprintf(`services:
  caddy:
    image: %s
    ports:
      - "127.0.0.1:%d:8080"
    volumes:
      - ./infrastructure/docker/caddy/Caddyfile:/etc/caddy/Caddyfile:ro
`, pinnedCaddyImage, port)

	composeProd := `services:
  caddy:
    labels:
      vigia.caddyfile_sha256: ${VIGIA_CADDYFILE_SHA256:-dev}
`

	makeCaddyfile := func(versionMarker string) string {
		return fmt.Sprintf(`{
	admin off
	auto_https off
}
:8080 {
	header X-Content-Type-Options "nosniff"
	@internal path /metrics /metrics/* /health /health/*
	handle @internal {
		respond 404
	}
	handle /api/v1/status {
		respond "{\"service\":\"vigia\",\"version\":\"%s\"}" 200
	}
	handle /version {
		respond "%s" 200
	}
	handle {
		respond "ok" 200
	}
}
`, versionMarker, versionMarker)
	}

	writeRelease := func(sha, marker string) {
		relDir := filepath.Join(stateDir, "releases", sha)
		caddyDir := filepath.Join(relDir, "infrastructure", "docker", "caddy")
		if mkErr := os.MkdirAll(caddyDir, 0o755); mkErr != nil {
			t.Fatalf("mkdir release %s: %v", sha, mkErr)
		}
		if wErr := os.WriteFile(filepath.Join(relDir, "compose.yaml"), []byte(composeBase), 0o644); wErr != nil {
			t.Fatalf("write compose.yaml: %v", wErr)
		}
		if wErr := os.WriteFile(filepath.Join(relDir, "compose.prod.yaml"), []byte(composeProd), 0o644); wErr != nil {
			t.Fatalf("write compose.prod.yaml: %v", wErr)
		}
		if wErr := os.WriteFile(filepath.Join(caddyDir, "Caddyfile"), []byte(makeCaddyfile(marker)), 0o644); wErr != nil {
			t.Fatalf("write Caddyfile: %v", wErr)
		}
	}

	writeRelease(sha1, "CADDY_CONFIG_V1")
	writeRelease(sha2, "CADDY_CONFIG_V2")

	// Seed workDir with sha1 files initially (simulating first boot before deploy.sh).
	if err := os.MkdirAll(filepath.Join(workDir, "infrastructure", "docker", "caddy"), 0o755); err != nil {
		t.Fatalf("mkdir workDir caddy: %v", err)
	}
	_ = os.WriteFile(filepath.Join(workDir, "compose.yaml"), []byte(composeBase), 0o644)
	_ = os.WriteFile(filepath.Join(workDir, "compose.prod.yaml"), []byte(composeProd), 0o644)
	_ = os.WriteFile(filepath.Join(workDir, "infrastructure", "docker", "caddy", "Caddyfile"), []byte(makeCaddyfile("CADDY_CONFIG_V1")), 0o644)

	baseURL := fmt.Sprintf("http://127.0.0.1:%d", port)
	runDeploy := func(args ...string) (string, error) {
		cmd := exec.Command("bash", append([]string{filepath.Join(scriptsDir, "deploy.sh")}, args...)...)
		cmd.Dir = workDir
		cmd.Env = append(os.Environ(),
			"COMPOSE_PROJECT_NAME="+projectName,
			"VIGIA_STATE_DIR="+stateDir,
			"VIGIA_DOMAIN=127.0.0.1",
			"VIGIA_SMOKE_BASE_URL="+baseURL,
			"VIGIA_CHECK_DOCKER=0",
			"VIGIA_RUN_MIGRATIONS=0",
			"VIGIA_PULL_SERVICES=caddy",
			"VIGIA_DEPLOY_SERVICES=caddy",
			fmt.Sprintf("VIGIA_WAIT_HEALTH_CMD=for i in $(seq 1 30); do curl -fsS %s/api/v1/status >/dev/null 2>&1 && exit 0; sleep 0.2; done; exit 1", baseURL),
		)
		out, runErr := cmd.CombinedOutput()
		return string(out), runErr
	}

	httpClient := &http.Client{Timeout: 3 * time.Second}
	fetchVersion := func() string {
		t.Helper()
		var lastErr error
		for i := 0; i < 20; i++ {
			resp, reqErr := httpClient.Get(baseURL + "/version")
			if reqErr == nil {
				b, _ := io.ReadAll(resp.Body)
				_ = resp.Body.Close()
				if resp.StatusCode == http.StatusOK {
					return strings.TrimSpace(string(b))
				}
				lastErr = fmt.Errorf("HTTP %d: %s", resp.StatusCode, string(b))
			} else {
				lastErr = reqErr
			}
			time.Sleep(250 * time.Millisecond)
		}
		t.Fatalf("GET %s/version failed: %v", baseURL, lastErr)
		return ""
	}

	// 1. Deploy sha1 -> Caddy serves V1.
	if out, err := runDeploy("deploy", sha1); err != nil {
		t.Fatalf("deploy sha1 failed: %v\n%s", err, out)
	}
	if got := fetchVersion(); got != "CADDY_CONFIG_V1" {
		t.Fatalf("after deploy sha1, /version = %q, want CADDY_CONFIG_V1", got)
	}

	// 2. Deploy sha2 -> Caddy MUST be recreated with sha2's Caddyfile and serve V2.
	if out, err := runDeploy("deploy", sha2); err != nil {
		t.Fatalf("deploy sha2 failed: %v\n%s", err, out)
	}
	if got := fetchVersion(); got != "CADDY_CONFIG_V2" {
		t.Fatalf("after deploy sha2, /version = %q, want CADDY_CONFIG_V2 (Caddy was NOT recreated with new Caddyfile!)", got)
	}

	// 3. Rollback -> scripts/deploy.sh MUST restore sha1's Caddyfile, recreate Caddy, and serve V1 again.
	if out, err := runDeploy("rollback"); err != nil {
		t.Fatalf("rollback failed: %v\n%s", err, out)
	}
	if got := fetchVersion(); got != "CADDY_CONFIG_V1" {
		t.Fatalf("after rollback, /version = %q, want CADDY_CONFIG_V1 (rollback did NOT restore previous Caddyfile!)", got)
	}
}
