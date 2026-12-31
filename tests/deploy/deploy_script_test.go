package deploy_test

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

const (
	sha0 = "0000000000000000000000000000000000000000"
	sha1 = "1111111111111111111111111111111111111111"
	sha2 = "2222222222222222222222222222222222222222"
)

type fakeDeployEnv struct {
	workDir    string
	binDir     string
	stateDir   string
	runningF   string
	logFile    string
	scriptPath string
}

func newFakeDeployEnv(t *testing.T, initialCurrent, initialPrevious string) *fakeDeployEnv {
	t.Helper()

	repoRoot, err := filepath.Abs("../..")
	if err != nil {
		t.Fatalf("resolve repo root: %v", err)
	}

	workDir := t.TempDir()
	binDir := filepath.Join(workDir, "bin")
	stateDir := filepath.Join(workDir, "state")
	scriptsDir := filepath.Join(workDir, "scripts")
	for _, d := range []string{binDir, stateDir, scriptsDir} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatalf("mkdir %s: %v", d, err)
		}
	}

	// Copy real deploy.sh, smoke-test.sh and ci/release-files.sh into workDir.
	for _, rel := range []string{"deploy.sh", "smoke-test.sh", "ci/release-files.sh"} {
		raw, err := os.ReadFile(filepath.Join(repoRoot, "scripts", rel))
		if err != nil {
			t.Fatalf("read scripts/%s: %v", rel, err)
		}
		dst := filepath.Join(scriptsDir, rel)
		if err := os.MkdirAll(filepath.Dir(dst), 0o755); err != nil {
			t.Fatalf("mkdir %s: %v", filepath.Dir(dst), err)
		}
		if err := os.WriteFile(dst, raw, 0o755); err != nil {
			t.Fatalf("write scripts/%s: %v", rel, err)
		}
	}

	runningF := filepath.Join(workDir, "running_sha")
	logFile := filepath.Join(workDir, "docker.log")
	if initialCurrent != "" {
		if err := os.WriteFile(filepath.Join(stateDir, "current_sha"), []byte(initialCurrent+"\n"), 0o644); err != nil {
			t.Fatalf("write current_sha: %v", err)
		}
		if err := os.WriteFile(runningF, []byte(initialCurrent+"\n"), 0o644); err != nil {
			t.Fatalf("write running_sha: %v", err)
		}
	}
	if initialPrevious != "" {
		if err := os.WriteFile(filepath.Join(stateDir, "previous_sha"), []byte(initialPrevious+"\n"), 0o644); err != nil {
			t.Fatalf("write previous_sha: %v", err)
		}
	}

	// Fake docker binary recording invocations and simulating pull/migrate/up/healthcheck failures.
	fakeDocker := `#!/usr/bin/env bash
set -euo pipefail
tag="${VIGIA_IMAGE_TAG:-}"
printf '%s %s\n' "$tag" "$*" >> "${FAKE_DOCKER_LOG}"

# Find compose subcommand (skip "-f <file>" and "--project-directory <dir>" pairs after "compose").
subcmd=""
skip_next=0
for arg in "$@"; do
  if [ "$skip_next" = "1" ]; then
    skip_next=0
    continue
  fi
  case "$arg" in
    compose) ;;
    -f|--project-directory) skip_next=1 ;;
    *) subcmd="$arg"; break ;;
  esac
done

case "$subcmd" in
  pull)
    if [ -n "${FAKE_FAIL_PULL_SHA:-}" ] && [ "$tag" = "$FAKE_FAIL_PULL_SHA" ]; then
      echo "fake docker: pull failed for $tag" >&2
      exit 1
    fi
    exit 0
    ;;
  run)
    if [ -n "${FAKE_FAIL_MIGRATE_SHA:-}" ] && [ "$tag" = "$FAKE_FAIL_MIGRATE_SHA" ]; then
      echo "fake docker: migrate failed for $tag" >&2
      exit 1
    fi
    exit 0
    ;;
  up)
    # Record that services started changing to $tag.
    printf '%s\n' "$tag" > "${FAKE_RUNNING_FILE}"
    if [ -n "${FAKE_FAIL_UP_SHA:-}" ] && [ "$tag" = "$FAKE_FAIL_UP_SHA" ]; then
      echo "fake docker: dependency api failed to become healthy for $tag" >&2
      exit 1
    fi
    exit 0
    ;;
  exec)
    cur="$(cat "${FAKE_RUNNING_FILE}" 2>/dev/null || true)"
    if [ -n "${FAKE_FAIL_HEALTH_SHA:-}" ] && [ "$cur" = "$FAKE_FAIL_HEALTH_SHA" ]; then
      exit 1
    fi
    # FAKE_SLOW_SERVICE is still starting on its first check.
    if [ -n "${FAKE_SLOW_SERVICE:-}" ] && [[ " $* " == *" ${FAKE_SLOW_SERVICE} /vigia healthcheck "* ]] && [ ! -f "${FAKE_RUNNING_FILE}.slow" ]; then
      touch "${FAKE_RUNNING_FILE}.slow"
      exit 1
    fi
    exit 0
    ;;
  *)
    exit 0
    ;;
esac
`
	if err := os.WriteFile(filepath.Join(binDir, "docker"), []byte(fakeDocker), 0o755); err != nil {
		t.Fatalf("write fake docker: %v", err)
	}

	// Fake curl binary used by the real scripts/smoke-test.sh.
	fakeCurl := `#!/usr/bin/env bash
set -euo pipefail
headers_out=""
body_out=""
url=""
while [ $# -gt 0 ]; do
  case "$1" in
    -D) headers_out="$2"; shift 2 ;;
    -o) body_out="$2"; shift 2 ;;
    -w|--max-time|-X|-H|--data-binary) shift 2 ;;
    -sS|-s|-S) shift ;;
    http://*|https://*) url="$1"; shift ;;
    *) shift ;;
  esac
done

cur="$(cat "${FAKE_RUNNING_FILE}" 2>/dev/null || true)"
# The edge has no certificate yet on the first request.
if [ -n "${FAKE_SLOW_EDGE:-}" ] && [ ! -f "${FAKE_RUNNING_FILE}.edge" ]; then
  touch "${FAKE_RUNNING_FILE}.edge"
  printf '000'
  exit 35
fi
if [[ "$url" == */api/v1/status ]]; then
  if [ -n "$headers_out" ]; then
    printf 'HTTP/2 200\r\nStrict-Transport-Security: max-age=63072000\r\nX-Content-Type-Options: nosniff\r\n\r\n' > "$headers_out"
  fi
  if [ -n "${FAKE_FAIL_SMOKE_SHA:-}" ] && [ "$cur" = "$FAKE_FAIL_SMOKE_SHA" ]; then
    [ -n "$body_out" ] && printf '{"error":"down"}' > "$body_out"
    printf '503'
    exit 0
  fi
  [ -n "$body_out" ] && printf '{"service":"vigia","status":"ok"}' > "$body_out"
  printf '200'
  exit 0
fi

# /metrics, /health/ready, /health/live blocked at edge -> 404.
printf '404'
`
	if err := os.WriteFile(filepath.Join(binDir, "curl"), []byte(fakeCurl), 0o755); err != nil {
		t.Fatalf("write fake curl: %v", err)
	}

	return &fakeDeployEnv{
		workDir:    workDir,
		binDir:     binDir,
		stateDir:   stateDir,
		runningF:   runningF,
		logFile:    logFile,
		scriptPath: filepath.Join(scriptsDir, "deploy.sh"),
	}
}

func (e *fakeDeployEnv) run(extraEnv map[string]string, args ...string) (string, error) {
	cmd := exec.Command("bash", append([]string{e.scriptPath}, args...)...)
	cmd.Dir = e.workDir
	env := []string{
		"PATH=" + e.binDir + ":" + os.Getenv("PATH"),
		"VIGIA_STATE_DIR=" + e.stateDir,
		"VIGIA_DOMAIN=staging.vigia.example",
		"VIGIA_HEALTH_ATTEMPTS=2",
		"VIGIA_HEALTH_INTERVAL=0",
		"FAKE_DOCKER_LOG=" + e.logFile,
		"FAKE_RUNNING_FILE=" + e.runningF,
	}
	for k, v := range extraEnv {
		env = append(env, fmt.Sprintf("%s=%s", k, v))
	}
	cmd.Env = env
	out, err := cmd.CombinedOutput()
	return string(out), err
}

func (e *fakeDeployEnv) readTrim(path string) string {
	b, err := os.ReadFile(path)
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(b))
}

func (e *fakeDeployEnv) runningSHA() string { return e.readTrim(e.runningF) }
func (e *fakeDeployEnv) currentSHA() string {
	return e.readTrim(filepath.Join(e.stateDir, "current_sha"))
}
func (e *fakeDeployEnv) previousSHA() string {
	return e.readTrim(filepath.Join(e.stateDir, "previous_sha"))
}
func (e *fakeDeployEnv) dockerLog() string { return e.readTrim(e.logFile) }

// TestDeployScriptBehavior proves CTO #80 using a fake docker & curl binary:
//   - successful deploy updates current_sha and previous_sha;
//   - failure during pull or migrate leaves running services and state untouched;
//   - failure during up -d or smoke-test automatically rolls back to the prior SHA
//     without corrupting previous_sha or re-running migrations;
//   - manual rollback restores previous_sha and updates current_sha.
func TestDeployScriptBehavior(t *testing.T) {
	t.Run("successful deploy updates current_sha and previous_sha", func(t *testing.T) {
		env := newFakeDeployEnv(t, sha1, sha0)
		out, err := env.run(nil, "deploy", sha2)
		if err != nil {
			t.Fatalf("deploy %s failed: %v\n%s", sha2, err, out)
		}
		if got := env.runningSHA(); got != sha2 {
			t.Errorf("running SHA = %q, want %q", got, sha2)
		}
		if got := env.currentSHA(); got != sha2 {
			t.Errorf("current_sha = %q, want %q", got, sha2)
		}
		if got := env.previousSHA(); got != sha1 {
			t.Errorf("previous_sha = %q, want %q", got, sha1)
		}
		if !strings.Contains(env.dockerLog(), " run --rm migrate") {
			t.Errorf("expected migrate to run for %s, docker log:\n%s", sha2, env.dockerLog())
		}
		// CTO #92: every docker compose invocation MUST include --project-directory.
		for _, line := range strings.Split(env.dockerLog(), "\n") {
			if strings.Contains(line, " compose ") && !strings.Contains(line, "--project-directory "+env.workDir) {
				t.Errorf("docker compose call missing --project-directory %s: %s", env.workDir, line)
			}
		}
	})

	t.Run("failure during pull leaves running services and state untouched", func(t *testing.T) {
		env := newFakeDeployEnv(t, sha1, sha0)
		out, err := env.run(map[string]string{"FAKE_FAIL_PULL_SHA": sha2}, "deploy", sha2)
		if err == nil {
			t.Fatalf("expected deploy to fail on pull error, output:\n%s", out)
		}
		if got := env.runningSHA(); got != sha1 {
			t.Errorf("running SHA = %q, want %q (unchanged)", got, sha1)
		}
		if got := env.currentSHA(); got != sha1 {
			t.Errorf("current_sha = %q, want %q (unchanged)", got, sha1)
		}
		if got := env.previousSHA(); got != sha0 {
			t.Errorf("previous_sha = %q, want %q (must NOT change on failed deploy)", got, sha0)
		}
		if strings.Contains(env.dockerLog(), " up ") || strings.Contains(env.dockerLog(), " run ") {
			t.Errorf("pull failure must not touch migrate or running services, docker log:\n%s", env.dockerLog())
		}
	})

	t.Run("failure during migration leaves running services and state untouched", func(t *testing.T) {
		env := newFakeDeployEnv(t, sha1, sha0)
		out, err := env.run(map[string]string{"FAKE_FAIL_MIGRATE_SHA": sha2}, "deploy", sha2)
		if err == nil {
			t.Fatalf("expected deploy to fail on migrate error, output:\n%s", out)
		}
		if got := env.runningSHA(); got != sha1 {
			t.Errorf("running SHA = %q, want %q (unchanged)", got, sha1)
		}
		if got := env.currentSHA(); got != sha1 {
			t.Errorf("current_sha = %q, want %q (unchanged)", got, sha1)
		}
		if got := env.previousSHA(); got != sha0 {
			t.Errorf("previous_sha = %q, want %q (must NOT change on failed deploy)", got, sha0)
		}
		if strings.Contains(env.dockerLog(), " up ") {
			t.Errorf("migrate failure must not run up -d, docker log:\n%s", env.dockerLog())
		}
	})

	t.Run("failure during up -d triggers automatic rollback without losing previous_sha", func(t *testing.T) {
		env := newFakeDeployEnv(t, sha1, sha0)
		out, err := env.run(map[string]string{"FAKE_FAIL_UP_SHA": sha2}, "deploy", sha2)
		if err == nil {
			t.Fatalf("expected deploy to fail on up -d error, output:\n%s", out)
		}
		if got := env.runningSHA(); got != sha1 {
			t.Errorf("running SHA after failed up = %q, want rollback to %q\noutput:\n%s\ndocker log:\n%s", got, sha1, out, env.dockerLog())
		}
		if got := env.currentSHA(); got != sha1 {
			t.Errorf("current_sha = %q, want %q", got, sha1)
		}
		if got := env.previousSHA(); got != sha0 {
			t.Errorf("previous_sha = %q, want %q (must NOT be overwritten by failed deploy)", got, sha0)
		}
		if strings.Contains(env.dockerLog(), sha1+" compose") && strings.Contains(env.dockerLog(), " run --rm migrate") {
			for _, line := range strings.Split(env.dockerLog(), "\n") {
				if strings.HasPrefix(line, sha1+" ") && strings.Contains(line, " run --rm migrate") {
					t.Errorf("automatic rollback must not run migrations for %s: %s", sha1, line)
				}
			}
		}
	})

	t.Run("failure during smoke test triggers automatic rollback without losing previous_sha", func(t *testing.T) {
		env := newFakeDeployEnv(t, sha1, sha0)
		out, err := env.run(map[string]string{"FAKE_FAIL_SMOKE_SHA": sha2}, "deploy", sha2)
		if err == nil {
			t.Fatalf("expected deploy to fail on smoke-test error, output:\n%s", out)
		}
		if got := env.runningSHA(); got != sha1 {
			t.Errorf("running SHA after failed smoke = %q, want rollback to %q", got, sha1)
		}
		if got := env.currentSHA(); got != sha1 {
			t.Errorf("current_sha = %q, want %q", got, sha1)
		}
		if got := env.previousSHA(); got != sha0 {
			t.Errorf("previous_sha = %q, want %q (must NOT be overwritten by failed deploy)", got, sha0)
		}
	})

	t.Run("waits for processes and an edge that are still starting", func(t *testing.T) {
		for _, slow := range []map[string]string{
			{"FAKE_SLOW_SERVICE": "worker"},
			{"FAKE_SLOW_SERVICE": "dispatcher"},
			{"FAKE_SLOW_SERVICE": "fetcher"},
			{"FAKE_SLOW_SERVICE": "evaluator"},
			{"FAKE_SLOW_EDGE": "1"},
		} {
			env := newFakeDeployEnv(t, sha1, sha0)
			if out, err := env.run(slow, "deploy", sha2); err != nil {
				t.Errorf("%v: deploy failed: %v\n%s", slow, err, out)
			}
			if got := env.currentSHA(); got != sha2 {
				t.Errorf("%v: current_sha = %q, want %q", slow, got, sha2)
			}
		}
	})

	t.Run("a process that never becomes healthy is named and rolled back", func(t *testing.T) {
		env := newFakeDeployEnv(t, sha1, sha0)
		out, err := env.run(map[string]string{"FAKE_FAIL_HEALTH_SHA": sha2}, "deploy", sha2)
		if err == nil || !strings.Contains(out, "api não ficou saudável") {
			t.Fatalf("deploy: err = %v, want a failure that names the api\n%s", err, out)
		}
		if got := env.runningSHA(); got != sha1 {
			t.Errorf("running SHA = %q, want rollback to %q", got, sha1)
		}
	})

	t.Run("manual rollback restores previous_sha and updates current_sha", func(t *testing.T) {
		env := newFakeDeployEnv(t, sha2, sha1)
		out, err := env.run(nil, "rollback")
		if err != nil {
			t.Fatalf("manual rollback failed: %v\n%s", err, out)
		}
		if got := env.runningSHA(); got != sha1 {
			t.Errorf("running SHA after rollback = %q, want %q", got, sha1)
		}
		if got := env.currentSHA(); got != sha1 {
			t.Errorf("current_sha after rollback = %q, want %q", got, sha1)
		}
		if strings.Contains(env.dockerLog(), " run --rm migrate") {
			t.Errorf("manual rollback must not run migrations, docker log:\n%s", env.dockerLog())
		}
	})

	t.Run("CTO #90 versions configs per SHA, recreates caddy on Caddyfile change, and restores prior config on rollback", func(t *testing.T) {
		env := newFakeDeployEnv(t, sha1, sha0)

		writeReleaseFiles := func(sha, caddyContent, composeContent string) {
			relDir := filepath.Join(env.stateDir, "releases", sha)
			caddyDir := filepath.Join(relDir, "infrastructure", "docker", "caddy")
			if err := os.MkdirAll(caddyDir, 0o755); err != nil {
				t.Fatalf("mkdir release %s: %v", sha, err)
			}
			_ = os.WriteFile(filepath.Join(relDir, "compose.yaml"), []byte(composeContent), 0o644)
			_ = os.WriteFile(filepath.Join(relDir, "compose.prod.yaml"), []byte("# prod "+sha+"\n"), 0o644)
			_ = os.WriteFile(filepath.Join(caddyDir, "Caddyfile"), []byte(caddyContent), 0o644)
		}
		writeReleaseFiles(sha1, "# caddy v1\n", "# compose v1\n")
		writeReleaseFiles(sha2, "# caddy v2\n", "# compose v2\n")

		// Active workDir starts on sha1 config.
		_ = os.MkdirAll(filepath.Join(env.workDir, "infrastructure", "docker", "caddy"), 0o755)
		_ = os.WriteFile(filepath.Join(env.workDir, "compose.yaml"), []byte("# compose v1\n"), 0o644)
		_ = os.WriteFile(filepath.Join(env.workDir, "compose.prod.yaml"), []byte("# prod "+sha1+"\n"), 0o644)
		_ = os.WriteFile(filepath.Join(env.workDir, "infrastructure", "docker", "caddy", "Caddyfile"), []byte("# caddy v1\n"), 0o644)

		// Failed smoke test on sha2 must roll back active Caddyfile & compose.yaml to sha1!
		if _, err := env.run(map[string]string{"FAKE_FAIL_SMOKE_SHA": sha2}, "deploy", sha2); err == nil {
			t.Fatal("expected deploy sha2 to fail on smoke test")
		}
		if got := env.readTrim(filepath.Join(env.workDir, "infrastructure", "docker", "caddy", "Caddyfile")); got != "# caddy v1" {
			t.Errorf("active Caddyfile after auto-rollback = %q, want %q", got, "# caddy v1")
		}
		if got := env.readTrim(filepath.Join(env.workDir, "compose.yaml")); got != "# compose v1" {
			t.Errorf("active compose.yaml after auto-rollback = %q, want %q", got, "# compose v1")
		}

		// Successful deploy of sha2 activates v2 configs and force-recreates caddy.
		if out, err := env.run(nil, "deploy", sha2); err != nil {
			t.Fatalf("deploy sha2 failed: %v\n%s", err, out)
		}
		if got := env.readTrim(filepath.Join(env.workDir, "infrastructure", "docker", "caddy", "Caddyfile")); got != "# caddy v2" {
			t.Errorf("active Caddyfile after deploy sha2 = %q, want %q", got, "# caddy v2")
		}
		if !strings.Contains(env.dockerLog(), "--force-recreate caddy") {
			t.Errorf("expected caddy force-recreate when Caddyfile changed, docker log:\n%s", env.dockerLog())
		}

		// Manual rollback restores v1 configs.
		if out, err := env.run(nil, "rollback"); err != nil {
			t.Fatalf("manual rollback failed: %v\n%s", err, out)
		}
		if got := env.readTrim(filepath.Join(env.workDir, "infrastructure", "docker", "caddy", "Caddyfile")); got != "# caddy v1" {
			t.Errorf("active Caddyfile after manual rollback = %q, want %q", got, "# caddy v1")
		}
	})
}
