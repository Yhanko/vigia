//go:build integration

package deploy_test

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/testcontainers/testcontainers-go"
	"github.com/testcontainers/testcontainers-go/wait"
)

const pinnedRegistryImage = "registry:2.8.3@sha256:a3d8aaa63ed8681a604f1dea0aa03f100d5895b6a58ace528858a7b332415373"

const sha3 = "3333333333333333333333333333333333333333"

// TestFullProductionDeployRehearsal_CTO92 executes the full production deploy
// lifecycle against real Docker Compose, a real local OCI registry, the real
// compose.yaml + compose.prod.yaml + scripts/deploy.sh + scripts/smoke-test.sh
// (with migrations ENABLED and ZERO fake docker binaries):
//
//   - Empty deploy directory seeded ONLY with files packed by scripts/ci/release-files.sh
//     (the single source of truth shared with deploy.yml), plus test .env and secrets/;
//   - Scenario 1: First deploy (sha1) -> migrate up + full stack healthy + status returns sha1;
//   - Scenario 2: Second deploy (sha2) -> migrate up + new Caddyfile applied + status returns sha2;
//   - Scenario 3: Failed deploy (sha3, broken api config after migrate succeeds) -> automatic
//     rollback restores sha2 images and configs, preserving previous_sha=sha1;
//   - Scenario 4: Manual rollback -> restores sha1 images and configs (including old Caddyfile).
func TestFullProductionDeployRehearsal_CTO92(t *testing.T) {
	dockerPath, err := exec.LookPath("docker")
	if err != nil {
		if os.Getenv("CI") != "" {
			t.Fatalf("docker CLI required in CI: %v", err)
		}
		t.Skip("docker CLI not available in PATH")
	}

	ctx, cancel := context.WithTimeout(context.Background(), 12*time.Minute)
	defer cancel()

	repoRoot, err := filepath.Abs("../..")
	if err != nil {
		t.Fatalf("resolve repo root: %v", err)
	}

	// 1. Start a local OCI registry on 127.0.0.1:<ephemeral-port>.
	regCtr, err := testcontainers.Run(ctx, pinnedRegistryImage,
		testcontainers.WithExposedPorts("5000/tcp"),
		testcontainers.WithWaitStrategy(wait.ForHTTP("/v2/").WithPort("5000/tcp").WithStartupTimeout(30*time.Second)),
	)
	if regCtr != nil {
		t.Cleanup(func() { _ = testcontainers.TerminateContainer(regCtr) })
	}
	if err != nil {
		t.Fatalf("start local OCI registry: %v", err)
	}
	regPort, err := regCtr.MappedPort(ctx, "5000/tcp")
	if err != nil {
		t.Fatalf("registry mapped port: %v", err)
	}
	registryPrefix := fmt.Sprintf("127.0.0.1:%s/yhanko", regPort.Port())

	// 2. Build real images (vigia with VERSION=sha1 and VERSION=sha2, vigia-web, vigia-backup)
	// and push them to the local registry under sha1, sha2 and sha3.
	runCmd := func(dir string, env []string, name string, args ...string) string {
		t.Helper()
		cmd := exec.CommandContext(ctx, name, args...)
		cmd.Dir = dir
		if env != nil {
			cmd.Env = env
		}
		out, cErr := cmd.CombinedOutput()
		if cErr != nil {
			t.Fatalf("%s %s failed: %v\n%s", name, strings.Join(args, " "), cErr, string(out))
		}
		return string(out)
	}

	// Build vigia-web and vigia-backup once and tag for sha1, sha2, sha3.
	webBase := registryPrefix + "/vigia-web:" + sha1
	backupBase := registryPrefix + "/vigia-backup:" + sha1
	runCmd(repoRoot, nil, dockerPath, "build", "--target", "runtime", "-f", "web/Dockerfile", "-t", webBase, ".")
	runCmd(repoRoot, nil, dockerPath, "build", "--target", "runtime", "-f", "infrastructure/docker/backup/Dockerfile", "-t", backupBase, ".")
	for _, sha := range []string{sha1, sha2, sha3} {
		webTag := registryPrefix + "/vigia-web:" + sha
		bkpTag := registryPrefix + "/vigia-backup:" + sha
		if sha != sha1 {
			runCmd(repoRoot, nil, dockerPath, "tag", webBase, webTag)
			runCmd(repoRoot, nil, dockerPath, "tag", backupBase, bkpTag)
		}
		runCmd(repoRoot, nil, dockerPath, "push", webTag)
		runCmd(repoRoot, nil, dockerPath, "push", bkpTag)
	}

	// Build vigia with distinct VERSION ldflags for sha1 and sha2 (and reuse sha2 binary for sha3).
	for _, sha := range []string{sha1, sha2} {
		apiTag := registryPrefix + "/vigia:" + sha
		runCmd(repoRoot, nil, dockerPath, "build", "--target", "runtime",
			"--build-arg", "VERSION="+sha,
			"--build-arg", "COMMIT="+sha,
			"-t", apiTag, ".")
		runCmd(repoRoot, nil, dockerPath, "push", apiTag)
	}
	apiSha3 := registryPrefix + "/vigia:" + sha3
	runCmd(repoRoot, nil, dockerPath, "tag", registryPrefix+"/vigia:"+sha2, apiSha3)
	runCmd(repoRoot, nil, dockerPath, "push", apiSha3)

	t.Cleanup(func() {
		for _, sha := range []string{sha1, sha2, sha3} {
			for _, img := range []string{"vigia", "vigia-web", "vigia-backup"} {
				_ = exec.Command(dockerPath, "rmi", "-f", registryPrefix+"/"+img+":"+sha).Run()
			}
		}
	})

	// 3. Prepare an EMPTY deploy directory and separate state directory,
	// containing ONLY .env, secrets/, and files delivered via scripts/ci/release-files.sh.
	deployDir := t.TempDir()
	stateDir := filepath.Join(t.TempDir(), "state")
	if err := os.MkdirAll(stateDir, 0o755); err != nil {
		t.Fatalf("mkdir stateDir: %v", err)
	}

	projectName := fmt.Sprintf("vigia-rehearsal-%d", time.Now().UnixNano())
	t.Cleanup(func() {
		// Clean up all containers, networks and volumes created by the rehearsal.
		downCmd := exec.Command(dockerPath, "compose",
			"-p", projectName,
			"--project-directory", deployDir,
			"-f", filepath.Join(deployDir, "compose.yaml"),
			"-f", filepath.Join(deployDir, "compose.prod.yaml"),
			"down", "-v", "--remove-orphans",
		)
		_ = downCmd.Run()
		// Fallback cleanup if compose.yaml was never activated (e.g. failure on scenario 1).
		downRel := exec.Command(dockerPath, "compose",
			"-p", projectName,
			"--project-directory", deployDir,
			"-f", filepath.Join(stateDir, "releases", sha1, "compose.yaml"),
			"-f", filepath.Join(stateDir, "releases", sha1, "compose.prod.yaml"),
			"down", "-v", "--remove-orphans",
		)
		_ = downRel.Run()
	})

	// Write test secrets/ in deployDir/secrets (never synced by release-files.sh).
	secretsDir := filepath.Join(deployDir, "secrets")
	if err := os.MkdirAll(secretsDir, 0o700); err != nil {
		t.Fatalf("mkdir secrets: %v", err)
	}
	testSecrets := map[string]string{
		"postgres_password":             strings.Repeat("1", 64),
		"postgres_app_password":         strings.Repeat("2", 64),
		"redis_password":                strings.Repeat("3", 64),
		"session_secret":                strings.Repeat("a", 64),
		"api_key_pepper":                strings.Repeat("b", 64),
		"encryption_key":                "k1:" + strings.Repeat("c", 64),
		"backup_age_recipient":          "age1ql3z7hjy54pw3hyww5ayyfg7zqgvc7w3j2elw8zmrj2kg5sfn9aqmcac8p",
		"smtp_password":                 strings.Repeat("d", 64),
		"brevo_webhook_token":           strings.Repeat("e", 64),
		"telegram_bot_token":            strings.Repeat("f", 64),
		"telegram_webhook_secret":       strings.Repeat("7", 64),
		"electrosoftware_api_key":       strings.Repeat("8", 64),
		"electrosoftware_webhook_token": strings.Repeat("9", 64),
	}
	for name, val := range testSecrets {
		p := filepath.Join(secretsDir, name+".txt")
		if err := os.WriteFile(p, []byte(val), 0o444); err != nil {
			t.Fatalf("write secret %s: %v", name, err)
		}
	}

	// Write .env in deployDir (exactly as on a real VPS; VIGIA_DOMAIN lives here!).
	dotEnv := strings.Join([]string{
		"COMPOSE_PROJECT_NAME=" + projectName,
		"VIGIA_IMAGE_REGISTRY=" + registryPrefix,
		"VIGIA_DOMAIN=localhost",
		"ACME_EMAIL=ops@vigia.example",
		"APP_ENV=staging",
		"EMAIL_PROVIDER=none",
		"EMAIL_EVENTS_PROVIDER=brevo",
		"TELEGRAM_PROVIDER=none",
		"WHATSAPP_PROVIDER=none",
		"BREVO_WEBHOOK_ALLOWED_IPS=127.0.0.1/32",
	}, "\n") + "\n"
	if err := os.WriteFile(filepath.Join(deployDir, ".env"), []byte(dotEnv), 0o600); err != nil {
		t.Fatalf("write .env: %v", err)
	}

	// Helper simulating deploy.yml SSH delivery using the EXACT SAME scripts/ci/release-files.sh.
	deliverRelease := func(sha string, mutate func(relDir string)) {
		t.Helper()
		relDir := filepath.Join(stateDir, "releases", sha)
		if err := os.MkdirAll(relDir, 0o755); err != nil {
			t.Fatalf("mkdir %s: %v", relDir, err)
		}
		runCmd(repoRoot, nil, "bash", "-c",
			fmt.Sprintf("bash scripts/ci/release-files.sh pack-config | tar -xzf - -C %q", relDir))
		runCmd(repoRoot, nil, "bash", "-c",
			fmt.Sprintf("bash scripts/ci/release-files.sh pack-scripts | tar -xzf - -C %q", deployDir))
		if mutate != nil {
			mutate(relDir)
		}
	}

	// Configure CURL_HOME with insecure + short retry ONLY for the local Caddy self-signed cert
	// on https://localhost, without modifying scripts/smoke-test.sh.
	curlHome := t.TempDir()
	if err := os.WriteFile(filepath.Join(curlHome, ".curlrc"), []byte("insecure\nretry = 5\nretry-delay = 1\nretry-all-errors\n"), 0o600); err != nil {
		t.Fatalf("write .curlrc: %v", err)
	}

	runDeployScript := func(args ...string) (string, error) {
		cmd := exec.CommandContext(ctx, "bash", append([]string{"scripts/deploy.sh"}, args...)...)
		cmd.Dir = deployDir
		cmd.Env = append(os.Environ(),
			"VIGIA_STATE_DIR="+stateDir,
			"VIGIA_DOMAIN=localhost",
			"CURL_HOME="+curlHome,
		)
		out, runErr := cmd.CombinedOutput()
		return string(out), runErr
	}

	httpClient := &http.Client{
		Timeout: 5 * time.Second,
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{
				ServerName:         "localhost",
				InsecureSkipVerify: true, //nolint:gosec // Caddy internal self-signed cert on localhost rehearsal
				MinVersion:         tls.VersionTLS12,
			},
		},
	}

	fetchStatus := func() (version string, rehearsalHdr string) {
		t.Helper()
		var lastErr error
		for i := 0; i < 20; i++ {
			resp, reqErr := httpClient.Get("https://localhost/api/v1/status")
			if reqErr == nil {
				body, _ := io.ReadAll(resp.Body)
				_ = resp.Body.Close()
				if resp.StatusCode == http.StatusOK {
					var payload struct {
						Version string `json:"version"`
					}
					if jErr := json.Unmarshal(body, &payload); jErr == nil {
						return payload.Version, resp.Header.Get("X-Vigia-Rehearsal")
					}
					lastErr = fmt.Errorf("unexpected JSON: %s", string(body))
				} else {
					lastErr = fmt.Errorf("HTTP %d: %s", resp.StatusCode, string(body))
				}
			} else {
				lastErr = reqErr
			}
			time.Sleep(300 * time.Millisecond)
		}
		t.Fatalf("GET https://localhost/api/v1/status failed: %v", lastErr)
		return "", ""
	}

	readState := func(name string) string {
		b, err := os.ReadFile(filepath.Join(stateDir, name))
		if err != nil {
			return ""
		}
		return strings.TrimSpace(string(b))
	}

	// ─── Scenario 1: First deploy from empty deploy directory (with real migrate up) ──
	deliverRelease(sha1, nil)
	out1, err := runDeployScript("deploy", sha1)
	if err != nil {
		t.Fatalf("Scenario 1 (first deploy %s) failed: %v\n%s", sha1, err, out1)
	}
	t.Logf("Scenario 1 (first deploy) output:\n%s", out1)
	if ver, hdr := fetchStatus(); ver != sha1 || hdr != "" {
		t.Fatalf("Scenario 1: status version=%q hdr=%q, want version=%q hdr=\"\"", ver, hdr, sha1)
	}
	if got := readState("current_sha"); got != sha1 {
		t.Fatalf("Scenario 1: current_sha=%q, want %q", got, sha1)
	}
	if got := readState("previous_sha"); got != "" {
		t.Fatalf("Scenario 1: previous_sha=%q, want empty on first deploy", got)
	}

	// ─── Scenario 2: Second deploy (sha2) with updated API version & Caddyfile ───────
	deliverRelease(sha2, func(relDir string) {
		cfPath := filepath.Join(relDir, "infrastructure", "docker", "caddy", "Caddyfile")
		raw, rErr := os.ReadFile(cfPath)
		if rErr != nil {
			t.Fatalf("read sha2 Caddyfile: %v", rErr)
		}
		updated := strings.Replace(string(raw),
			`Referrer-Policy "strict-origin-when-cross-origin"`,
			"Referrer-Policy \"strict-origin-when-cross-origin\"\n\t\tX-Vigia-Rehearsal \"v2\"", 1)
		if err := os.WriteFile(cfPath, []byte(updated), 0o644); err != nil {
			t.Fatalf("write sha2 Caddyfile: %v", err)
		}
	})
	out2, err := runDeployScript("deploy", sha2)
	if err != nil {
		t.Fatalf("Scenario 2 (second deploy %s) failed: %v\n%s", sha2, err, out2)
	}
	t.Logf("Scenario 2 (second deploy) output:\n%s", out2)
	if ver, hdr := fetchStatus(); ver != sha2 || hdr != "v2" {
		t.Fatalf("Scenario 2: status version=%q hdr=%q, want version=%q hdr=\"v2\"", ver, hdr, sha2)
	}
	if got := readState("current_sha"); got != sha2 {
		t.Fatalf("Scenario 2: current_sha=%q, want %q", got, sha2)
	}
	if got := readState("previous_sha"); got != sha1 {
		t.Fatalf("Scenario 2: previous_sha=%q, want %q", got, sha1)
	}

	// ─── Scenario 3: Failed deploy (sha3) -> automatic rollback to sha2 ──────────────
	// migrate succeeds on sha3, then api fails to start due to invalid EMAIL_PROVIDER
	// in sha3's compose.prod.yaml -> deploy.sh MUST auto-rollback to sha2 (images + configs)
	// and keep previous_sha == sha1.
	deliverRelease(sha3, func(relDir string) {
		cpPath := filepath.Join(relDir, "compose.prod.yaml")
		raw, rErr := os.ReadFile(cpPath)
		if rErr != nil {
			t.Fatalf("read sha3 compose.prod.yaml: %v", rErr)
		}
		broken := strings.Replace(string(raw),
			"EMAIL_PROVIDER: ${EMAIL_PROVIDER:-smtp}",
			"EMAIL_PROVIDER: broken_provider_rehearsal", 1)
		if err := os.WriteFile(cpPath, []byte(broken), 0o644); err != nil {
			t.Fatalf("write broken sha3 compose.prod.yaml: %v", err)
		}
	})
	out3, err := runDeployScript("deploy", sha3)
	if err == nil {
		t.Fatalf("Scenario 3 (broken deploy %s) unexpectedly succeeded!\n%s", sha3, out3)
	}
	t.Logf("Scenario 3 (failed deploy + auto-rollback) output:\n%s", out3)
	if ver, hdr := fetchStatus(); ver != sha2 || hdr != "v2" {
		t.Fatalf("Scenario 3: after auto-rollback status version=%q hdr=%q, want version=%q hdr=\"v2\"", ver, hdr, sha2)
	}
	if got := readState("current_sha"); got != sha2 {
		t.Fatalf("Scenario 3: current_sha=%q, want %q", got, sha2)
	}
	if got := readState("previous_sha"); got != sha1 {
		t.Fatalf("Scenario 3: previous_sha=%q, want %q (must NOT be overwritten by failed deploy)", got, sha1)
	}

	// ─── Scenario 4: Manual rollback -> restores sha1 images and configs ─────────────
	out4, err := runDeployScript("rollback")
	if err != nil {
		t.Fatalf("Scenario 4 (manual rollback) failed: %v\n%s", err, out4)
	}
	t.Logf("Scenario 4 (manual rollback) output:\n%s", out4)
	if ver, hdr := fetchStatus(); ver != sha1 || hdr != "" {
		t.Fatalf("Scenario 4: after manual rollback status version=%q hdr=%q, want version=%q hdr=\"\"", ver, hdr, sha1)
	}
	if got := readState("current_sha"); got != sha1 {
		t.Fatalf("Scenario 4: current_sha=%q, want %q", got, sha1)
	}
}
