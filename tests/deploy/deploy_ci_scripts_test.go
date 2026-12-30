package deploy_test

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// TestDeployCIScriptsBehavior proves CTO #91 behaviorally against the real
// scripts under scripts/ci/ using fake docker and curl binaries:
//   - wait-ci-green.sh waits across in_progress polls (default 35 min = 2100 s),
//     fails fast on failed CI, and times out when CI never completes;
//   - build-or-reuse-images.sh reuses existing tags on partial retry and builds
//     only missing images without ever overwriting an existing tag;
//   - promote-images.sh refuses any SHA not marked by mark-staging-verified.sh
//     (e.g. failed or skipped staging), promotes by digest with zero rebuilds,
//     reuses matching prod tags idempotently, and refuses digest mismatches.
func TestDeployCIScriptsBehavior(t *testing.T) {
	repoRoot, err := filepath.Abs("../..")
	if err != nil {
		t.Fatalf("resolve repo root: %v", err)
	}
	ciDir := filepath.Join(repoRoot, "scripts", "ci")

	t.Run("wait-ci-green.sh waits through in_progress until success, fails on failure and timeout", func(t *testing.T) {
		script := filepath.Join(ciDir, "wait-ci-green.sh")
		raw, err := os.ReadFile(script)
		if err != nil {
			t.Fatalf("read %s: %v", script, err)
		}
		if !strings.Contains(string(raw), "2100") {
			t.Errorf("wait-ci-green.sh default max wait should be 2100 s (35 min)")
		}

		runWait := func(t *testing.T, responses []string, maxSec string) (string, error) {
			t.Helper()
			dir := t.TempDir()
			binDir := filepath.Join(dir, "bin")
			_ = os.MkdirAll(binDir, 0o755)
			counterF := filepath.Join(dir, "count")
			respDir := filepath.Join(dir, "resps")
			_ = os.MkdirAll(respDir, 0o755)
			for i, r := range responses {
				_ = os.WriteFile(filepath.Join(respDir, fmt.Sprintf("%d.json", i+1)), []byte(r), 0o600)
			}
			fakeCurl := `#!/usr/bin/env bash
set -euo pipefail
n=0
[ -f "${FAKE_COUNT}" ] && n="$(cat "${FAKE_COUNT}")"
n=$((n + 1))
echo "$n" > "${FAKE_COUNT}"
if [ -f "${FAKE_RESPS}/${n}.json" ]; then
  cat "${FAKE_RESPS}/${n}.json"
else
  cat "${FAKE_RESPS}/1.json"
fi
`
			_ = os.WriteFile(filepath.Join(binDir, "curl"), []byte(fakeCurl), 0o755)

			cmd := exec.Command("bash", script)
			cmd.Env = []string{
				"PATH=" + binDir + ":" + os.Getenv("PATH"),
				"REPO=Yhanko/vigia",
				"TARGET_SHA=" + sha1,
				"GH_TOKEN=test-token",
				"CI_WAIT_MAX_SECONDS=" + maxSec,
				"CI_WAIT_INTERVAL=0",
				"FAKE_COUNT=" + counterF,
				"FAKE_RESPS=" + respDir,
			}
			out, runErr := cmd.CombinedOutput()
			return string(out), runErr
		}

		// 1. Two in_progress polls followed by completed/success -> exit 0.
		out, err := runWait(t, []string{
			`{"workflow_runs":[{"status":"in_progress","conclusion":null}]}`,
			`{"workflow_runs":[{"status":"in_progress","conclusion":null}]}`,
			`{"workflow_runs":[{"status":"completed","conclusion":"success"}]}`,
		}, "10")
		if err != nil {
			t.Fatalf("expected success after in_progress -> completed/success, got err=%v\n%s", err, out)
		}

		// 2. completed/failure -> fails immediately.
		if out, err := runWait(t, []string{
			`{"workflow_runs":[{"status":"completed","conclusion":"failure"}]}`,
		}, "10"); err == nil {
			t.Fatalf("expected failure on completed/failure, output:\n%s", out)
		}

		// 3. Stays in_progress past deadline -> fails with timeout.
		if out, err := runWait(t, []string{
			`{"workflow_runs":[{"status":"in_progress","conclusion":null}]}`,
		}, "1"); err == nil {
			t.Fatalf("expected timeout failure when CI stays in_progress, output:\n%s", out)
		}
	})

	t.Run("build-or-reuse-images.sh reuses existing tags and builds only missing ones", func(t *testing.T) {
		script := filepath.Join(ciDir, "build-or-reuse-images.sh")
		dir := t.TempDir()
		binDir := filepath.Join(dir, "bin")
		regDir := filepath.Join(dir, "registry")
		logFile := filepath.Join(dir, "docker.log")
		_ = os.MkdirAll(binDir, 0o755)
		_ = os.MkdirAll(regDir, 0o755)

		writeFakeRegistryDocker(t, filepath.Join(binDir, "docker"))

		// Pre-populate vigia:<sha1> as if a previous run published vigia and failed before vigia-web.
		_ = os.WriteFile(filepath.Join(regDir, "vigia_"+sha1), []byte("sha256:"+strings.Repeat("a", 64)), 0o600)

		cmd := exec.Command("bash", script)
		cmd.Env = []string{
			"PATH=" + binDir + ":" + os.Getenv("PATH"),
			"REGISTRY=ghcr.io/yhanko",
			"TARGET_SHA=" + sha1,
			"FAKE_REG_DIR=" + regDir,
			"FAKE_DOCKER_LOG=" + logFile,
		}
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("build-or-reuse-images.sh failed: %v\n%s", err, string(out))
		}

		logBytes, _ := os.ReadFile(logFile)
		logStr := string(logBytes)

		// vigia:<sha1> must NOT be rebuilt or overwritten.
		if strings.Contains(logStr, "build --push") && strings.Contains(logStr, "-t ghcr.io/yhanko/vigia:"+sha1) {
			t.Errorf("vigia:%s already existed and MUST be reused, not rebuilt!\nlog:\n%s", sha1, logStr)
		}
		// vigia-web and vigia-backup MUST be built and pushed.
		for _, img := range []string{"vigia-web", "vigia-backup"} {
			want := "-t ghcr.io/yhanko/" + img + ":" + sha1
			if !strings.Contains(logStr, want) {
				t.Errorf("expected missing image %s to be built, log:\n%s", img, logStr)
			}
		}

		// Second run: all 3 already exist -> 0 build calls.
		_ = os.WriteFile(logFile, nil, 0o600)
		cmd2 := exec.Command("bash", script)
		cmd2.Env = cmd.Env
		if out2, err := cmd2.CombinedOutput(); err != nil {
			t.Fatalf("second build-or-reuse-images.sh failed: %v\n%s", err, string(out2))
		}
		logBytes2, _ := os.ReadFile(logFile)
		if strings.Contains(string(logBytes2), "build --push") {
			t.Errorf("second run should reuse all 3 images with 0 builds, log:\n%s", string(logBytes2))
		}
	})

	t.Run("promote-images.sh requires staging-ok marker, promotes by digest with zero rebuilds and refuses digest mismatch", func(t *testing.T) {
		markScript := filepath.Join(ciDir, "mark-staging-verified.sh")
		promoteScript := filepath.Join(ciDir, "promote-images.sh")

		dir := t.TempDir()
		binDir := filepath.Join(dir, "bin")
		regDir := filepath.Join(dir, "registry")
		logFile := filepath.Join(dir, "docker.log")
		_ = os.MkdirAll(binDir, 0o755)
		_ = os.MkdirAll(regDir, 0o755)

		writeFakeRegistryDocker(t, filepath.Join(binDir, "docker"))

		// Seed built staging images for sha1 (WITHOUT staging-ok marker yet).
		digests := map[string]string{
			"vigia":        "sha256:" + strings.Repeat("1", 64),
			"vigia-web":    "sha256:" + strings.Repeat("2", 64),
			"vigia-backup": "sha256:" + strings.Repeat("3", 64),
		}
		for name, d := range digests {
			_ = os.WriteFile(filepath.Join(regDir, name+"_"+sha1), []byte(d), 0o600)
		}

		baseEnv := []string{
			"PATH=" + binDir + ":" + os.Getenv("PATH"),
			"REGISTRY=ghcr.io/yhanko",
			"TARGET_SHA=" + sha1,
			"FAKE_REG_DIR=" + regDir,
			"FAKE_DOCKER_LOG=" + logFile,
		}

		// 1. Promote BEFORE staging succeeded (no staging-ok marker) -> MUST fail.
		cmdFail := exec.Command("bash", promoteScript)
		cmdFail.Env = baseEnv
		if out, err := cmdFail.CombinedOutput(); err == nil {
			t.Fatalf("promote-images.sh MUST refuse unverified staging SHA, output:\n%s", string(out))
		}

		// 2. Mark staging verified (after successful staging deploy).
		cmdMark := exec.Command("bash", markScript)
		cmdMark.Env = baseEnv
		if out, err := cmdMark.CombinedOutput(); err != nil {
			t.Fatalf("mark-staging-verified.sh failed: %v\n%s", err, string(out))
		}

		// 3. Promote after staging verified -> succeeds by digest with ZERO builds.
		_ = os.WriteFile(logFile, nil, 0o600)
		cmdOK := exec.Command("bash", promoteScript)
		cmdOK.Env = baseEnv
		if out, err := cmdOK.CombinedOutput(); err != nil {
			t.Fatalf("promote-images.sh failed after staging verification: %v\n%s", err, string(out))
		}
		logBytes, _ := os.ReadFile(logFile)
		logStr := string(logBytes)
		if strings.Contains(logStr, "build ") {
			t.Errorf("promote-images.sh must NEVER rebuild images, log:\n%s", logStr)
		}
		for name, d := range digests {
			got, err := os.ReadFile(filepath.Join(regDir, name+"_prod-"+sha1))
			if err != nil || strings.TrimSpace(string(got)) != d {
				t.Errorf("promoted %s:prod-%s digest = %q (err=%v), want %q", name, sha1, string(got), err, d)
			}
		}

		// 4. Re-running promote with identical digests is idempotent (reuses existing prod tags).
		_ = os.WriteFile(logFile, nil, 0o600)
		cmdReuse := exec.Command("bash", promoteScript)
		cmdReuse.Env = baseEnv
		if out, err := cmdReuse.CombinedOutput(); err != nil {
			t.Fatalf("idempotent re-promote failed: %v\n%s", err, string(out))
		}
		logBytes2, _ := os.ReadFile(logFile)
		if strings.Contains(string(logBytes2), "imagetools create") {
			t.Errorf("re-running promote should reuse existing prod tags without overwriting, log:\n%s", string(logBytes2))
		}

		// 5. If prod-<sha> already exists with a DIFFERENT digest -> MUST refuse to overwrite.
		_ = os.WriteFile(filepath.Join(regDir, "vigia_prod-"+sha1), []byte("sha256:"+strings.Repeat("f", 64)), 0o600)
		cmdMismatch := exec.Command("bash", promoteScript)
		cmdMismatch.Env = baseEnv
		if out, err := cmdMismatch.CombinedOutput(); err == nil {
			t.Fatalf("promote-images.sh MUST refuse to overwrite prod tag with mismatched digest, output:\n%s", string(out))
		}
	})
}

// TestDeployCIScriptsRegistryErrors_CTO94 proves CTO #94 across all three
// registry scripts (build-or-reuse-images.sh, mark-staging-verified.sh and
// promote-images.sh):
//   - "not found" from the registry is the ONLY condition that triggers build/create;
//   - network errors ("no such host" / connection failure) stop immediately with
//     a clear diagnostic and ZERO build/create calls;
//   - auth errors ("401 Unauthorized" / denied) stop immediately with a clear
//     diagnostic and ZERO build/create calls.
func TestDeployCIScriptsRegistryErrors_CTO94(t *testing.T) {
	repoRoot, err := filepath.Abs("../..")
	if err != nil {
		t.Fatalf("resolve repo root: %v", err)
	}
	ciDir := filepath.Join(repoRoot, "scripts", "ci")

	setupEnv := func(t *testing.T) (binDir, regDir, logFile string) {
		t.Helper()
		dir := t.TempDir()
		binDir = filepath.Join(dir, "bin")
		regDir = filepath.Join(dir, "registry")
		logFile = filepath.Join(dir, "docker.log")
		_ = os.MkdirAll(binDir, 0o755)
		_ = os.MkdirAll(regDir, 0o755)
		writeFakeRegistryDocker(t, filepath.Join(binDir, "docker"))
		return binDir, regDir, logFile
	}

	seedBaseImages := func(regDir string) {
		for i, name := range []string{"vigia", "vigia-web", "vigia-backup"} {
			d := fmt.Sprintf("sha256:%064d", i+1)
			_ = os.WriteFile(filepath.Join(regDir, name+"_"+sha1), []byte(d), 0o600)
		}
	}

	seedStagingMarks := func(regDir string) {
		for i, name := range []string{"vigia", "vigia-web", "vigia-backup"} {
			d := fmt.Sprintf("sha256:%064d", i+1)
			_ = os.WriteFile(filepath.Join(regDir, name+"_staging-ok-"+sha1), []byte(d), 0o600)
		}
	}

	t.Run("build-or-reuse-images.sh", func(t *testing.T) {
		script := filepath.Join(ciDir, "build-or-reuse-images.sh")

		t.Run("not found builds missing images", func(t *testing.T) {
			binDir, regDir, logFile := setupEnv(t)
			cmd := exec.Command("bash", script)
			cmd.Env = []string{
				"PATH=" + binDir + ":" + os.Getenv("PATH"),
				"REGISTRY=ghcr.io/yhanko",
				"TARGET_SHA=" + sha1,
				"FAKE_REG_DIR=" + regDir,
				"FAKE_DOCKER_LOG=" + logFile,
			}
			out, err := cmd.CombinedOutput()
			if err != nil {
				t.Fatalf("expected build on not-found, got err=%v\n%s", err, string(out))
			}
			logBytes, _ := os.ReadFile(logFile)
			if !strings.Contains(string(logBytes), "build --push") {
				t.Fatalf("expected buildx build --push on not-found, log:\n%s", string(logBytes))
			}
		})

		for _, mode := range []string{"network", "unauthorized"} {
			t.Run(mode+" error stops without building", func(t *testing.T) {
				binDir, regDir, logFile := setupEnv(t)
				cmd := exec.Command("bash", script)
				cmd.Env = []string{
					"PATH=" + binDir + ":" + os.Getenv("PATH"),
					"REGISTRY=ghcr.io/yhanko",
					"TARGET_SHA=" + sha1,
					"FAKE_REG_DIR=" + regDir,
					"FAKE_DOCKER_LOG=" + logFile,
					"FAKE_INSPECT_ERR_MODE=" + mode,
				}
				out, err := cmd.CombinedOutput()
				if err == nil {
					t.Fatalf("expected failure on %s error, output:\n%s", mode, string(out))
				}
				logBytes, _ := os.ReadFile(logFile)
				if strings.Contains(string(logBytes), "build --push") {
					t.Fatalf("%s error MUST NOT trigger build --push (could overwrite tag!), log:\n%s", mode, string(logBytes))
				}
			})
		}
	})

	t.Run("mark-staging-verified.sh", func(t *testing.T) {
		script := filepath.Join(ciDir, "mark-staging-verified.sh")

		t.Run("not found on staging-ok creates marker", func(t *testing.T) {
			binDir, regDir, logFile := setupEnv(t)
			seedBaseImages(regDir)
			cmd := exec.Command("bash", script)
			cmd.Env = []string{
				"PATH=" + binDir + ":" + os.Getenv("PATH"),
				"REGISTRY=ghcr.io/yhanko",
				"TARGET_SHA=" + sha1,
				"FAKE_REG_DIR=" + regDir,
				"FAKE_DOCKER_LOG=" + logFile,
			}
			out, err := cmd.CombinedOutput()
			if err != nil {
				t.Fatalf("expected create on not-found, got err=%v\n%s", err, string(out))
			}
			logBytes, _ := os.ReadFile(logFile)
			if !strings.Contains(string(logBytes), "imagetools create") {
				t.Fatalf("expected imagetools create on not-found, log:\n%s", string(logBytes))
			}
		})

		for _, mode := range []string{"network", "unauthorized"} {
			t.Run(mode+" error on staging-ok stops without creating", func(t *testing.T) {
				binDir, regDir, logFile := setupEnv(t)
				seedBaseImages(regDir)
				cmd := exec.Command("bash", script)
				cmd.Env = []string{
					"PATH=" + binDir + ":" + os.Getenv("PATH"),
					"REGISTRY=ghcr.io/yhanko",
					"TARGET_SHA=" + sha1,
					"FAKE_REG_DIR=" + regDir,
					"FAKE_DOCKER_LOG=" + logFile,
					"FAKE_INSPECT_ERR_MODE=" + mode,
					"FAKE_INSPECT_ERR_MATCH=staging-ok-",
				}
				out, err := cmd.CombinedOutput()
				if err == nil {
					t.Fatalf("expected failure on %s error inspecting staging-ok, output:\n%s", mode, string(out))
				}
				logBytes, _ := os.ReadFile(logFile)
				if strings.Contains(string(logBytes), "imagetools create") {
					t.Fatalf("%s error MUST NOT trigger imagetools create, log:\n%s", mode, string(logBytes))
				}
			})
		}
	})

	t.Run("promote-images.sh", func(t *testing.T) {
		script := filepath.Join(ciDir, "promote-images.sh")

		t.Run("not found on prod tag promotes by digest", func(t *testing.T) {
			binDir, regDir, logFile := setupEnv(t)
			seedBaseImages(regDir)
			seedStagingMarks(regDir)
			cmd := exec.Command("bash", script)
			cmd.Env = []string{
				"PATH=" + binDir + ":" + os.Getenv("PATH"),
				"REGISTRY=ghcr.io/yhanko",
				"TARGET_SHA=" + sha1,
				"FAKE_REG_DIR=" + regDir,
				"FAKE_DOCKER_LOG=" + logFile,
			}
			out, err := cmd.CombinedOutput()
			if err != nil {
				t.Fatalf("expected promote on not-found, got err=%v\n%s", err, string(out))
			}
			logBytes, _ := os.ReadFile(logFile)
			if !strings.Contains(string(logBytes), "imagetools create") {
				t.Fatalf("expected imagetools create on not-found, log:\n%s", string(logBytes))
			}
		})

		for _, mode := range []string{"network", "unauthorized"} {
			t.Run(mode+" error on prod tag stops without creating", func(t *testing.T) {
				binDir, regDir, logFile := setupEnv(t)
				seedBaseImages(regDir)
				seedStagingMarks(regDir)
				cmd := exec.Command("bash", script)
				cmd.Env = []string{
					"PATH=" + binDir + ":" + os.Getenv("PATH"),
					"REGISTRY=ghcr.io/yhanko",
					"TARGET_SHA=" + sha1,
					"FAKE_REG_DIR=" + regDir,
					"FAKE_DOCKER_LOG=" + logFile,
					"FAKE_INSPECT_ERR_MODE=" + mode,
					"FAKE_INSPECT_ERR_MATCH=prod-",
				}
				out, err := cmd.CombinedOutput()
				if err == nil {
					t.Fatalf("expected failure on %s error inspecting prod tag, output:\n%s", mode, string(out))
				}
				logBytes, _ := os.ReadFile(logFile)
				if strings.Contains(string(logBytes), "imagetools create") {
					t.Fatalf("%s error MUST NOT trigger imagetools create, log:\n%s", mode, string(logBytes))
				}
			})
		}
	})
}

// TestDeployCIScriptsSHAContainingStatusCode_CTO96 proves CTO #96:
//   - a SHA containing "500" (or 401/403/502/503/504) whose registry lookup
//     returns a normal "not found" MUST be classified as not_found and proceed
//     to build / mark / promote;
//   - a real HTTP 500 Internal Server Error from the registry MUST stop
//     immediately with ZERO build / create calls.
func TestDeployCIScriptsSHAContainingStatusCode_CTO96(t *testing.T) {
	const shaWith500 = "aaaaaaaaaaaaaaaaaaaaaaaaaaaa500bbbbbbbbb" // 40 hex chars containing "500"

	repoRoot, err := filepath.Abs("../..")
	if err != nil {
		t.Fatalf("resolve repo root: %v", err)
	}
	ciDir := filepath.Join(repoRoot, "scripts", "ci")

	setupEnv := func(t *testing.T) (binDir, regDir, logFile string) {
		t.Helper()
		dir := t.TempDir()
		binDir = filepath.Join(dir, "bin")
		regDir = filepath.Join(dir, "registry")
		logFile = filepath.Join(dir, "docker.log")
		_ = os.MkdirAll(binDir, 0o755)
		_ = os.MkdirAll(regDir, 0o755)
		writeFakeRegistryDocker(t, filepath.Join(binDir, "docker"))
		return binDir, regDir, logFile
	}

	seedBaseImages := func(regDir string) {
		for i, name := range []string{"vigia", "vigia-web", "vigia-backup"} {
			d := fmt.Sprintf("sha256:%064d", i+1)
			_ = os.WriteFile(filepath.Join(regDir, name+"_"+shaWith500), []byte(d), 0o600)
		}
	}

	seedStagingMarks := func(regDir string) {
		for i, name := range []string{"vigia", "vigia-web", "vigia-backup"} {
			d := fmt.Sprintf("sha256:%064d", i+1)
			_ = os.WriteFile(filepath.Join(regDir, name+"_staging-ok-"+shaWith500), []byte(d), 0o600)
		}
	}

	t.Run("not found with SHA containing 500 builds images", func(t *testing.T) {
		binDir, regDir, logFile := setupEnv(t)
		cmd := exec.Command("bash", filepath.Join(ciDir, "build-or-reuse-images.sh"))
		cmd.Env = []string{
			"PATH=" + binDir + ":" + os.Getenv("PATH"),
			"REGISTRY=ghcr.io/yhanko",
			"TARGET_SHA=" + shaWith500,
			"FAKE_REG_DIR=" + regDir,
			"FAKE_DOCKER_LOG=" + logFile,
		}
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("expected build on not-found for SHA containing 500, got err=%v\n%s", err, string(out))
		}
		logBytes, _ := os.ReadFile(logFile)
		if !strings.Contains(string(logBytes), "build --push") {
			t.Fatalf("expected buildx build --push for SHA containing 500, log:\n%s", string(logBytes))
		}
	})

	t.Run("not found with SHA containing 500 creates staging-ok and prod tags", func(t *testing.T) {
		binDir, regDir, logFile := setupEnv(t)
		seedBaseImages(regDir)
		baseEnv := []string{
			"PATH=" + binDir + ":" + os.Getenv("PATH"),
			"REGISTRY=ghcr.io/yhanko",
			"TARGET_SHA=" + shaWith500,
			"FAKE_REG_DIR=" + regDir,
			"FAKE_DOCKER_LOG=" + logFile,
		}
		cmdMark := exec.Command("bash", filepath.Join(ciDir, "mark-staging-verified.sh"))
		cmdMark.Env = baseEnv
		if out, err := cmdMark.CombinedOutput(); err != nil {
			t.Fatalf("mark-staging-verified.sh failed on SHA containing 500: %v\n%s", err, string(out))
		}
		cmdPromo := exec.Command("bash", filepath.Join(ciDir, "promote-images.sh"))
		cmdPromo.Env = baseEnv
		if out, err := cmdPromo.CombinedOutput(); err != nil {
			t.Fatalf("promote-images.sh failed on SHA containing 500: %v\n%s", err, string(out))
		}
	})

	t.Run("real HTTP 500 stops build, mark and promote without mutating tags", func(t *testing.T) {
		cases := []struct {
			script      string
			match       string
			seedBase    bool
			seedStaging bool
			forbidden   string
		}{
			{"build-or-reuse-images.sh", "", false, false, "build --push"},
			{"mark-staging-verified.sh", "staging-ok-", true, false, "imagetools create"},
			{"promote-images.sh", "prod-", true, true, "imagetools create"},
		}
		for _, tc := range cases {
			t.Run(tc.script, func(t *testing.T) {
				binDir, regDir, logFile := setupEnv(t)
				if tc.seedBase {
					seedBaseImages(regDir)
				}
				if tc.seedStaging {
					seedStagingMarks(regDir)
				}
				cmd := exec.Command("bash", filepath.Join(ciDir, tc.script))
				cmd.Env = []string{
					"PATH=" + binDir + ":" + os.Getenv("PATH"),
					"REGISTRY=ghcr.io/yhanko",
					"TARGET_SHA=" + shaWith500,
					"FAKE_REG_DIR=" + regDir,
					"FAKE_DOCKER_LOG=" + logFile,
					"FAKE_INSPECT_ERR_MODE=http500",
					"FAKE_INSPECT_ERR_MATCH=" + tc.match,
				}
				out, err := cmd.CombinedOutput()
				if err == nil {
					t.Fatalf("expected failure on real HTTP 500 in %s, output:\n%s", tc.script, string(out))
				}
				logBytes, _ := os.ReadFile(logFile)
				if strings.Contains(string(logBytes), tc.forbidden) {
					t.Fatalf("real HTTP 500 in %s MUST NOT execute %q, log:\n%s", tc.script, tc.forbidden, string(logBytes))
				}
			})
		}
	})
}

func writeFakeRegistryDocker(t *testing.T, path string) {
	t.Helper()
	script := `#!/usr/bin/env bash
set -euo pipefail
printf '%s\n' "$*" >> "${FAKE_DOCKER_LOG}"

key_for_ref() {
  local ref="$1"
  local tail="${ref##*/}"
  local name="${tail%%:*}"
  local tag="${tail#*:}"
  printf '%s_%s' "$name" "$tag"
}

if [ "${1:-}" = "buildx" ] && [ "${2:-}" = "imagetools" ] && [ "${3:-}" = "inspect" ]; then
  ref="$4"
  if [ -n "${FAKE_INSPECT_ERR_MODE:-}" ]; then
    if [ -z "${FAKE_INSPECT_ERR_MATCH:-}" ] || [[ "$ref" == *"${FAKE_INSPECT_ERR_MATCH}"* ]]; then
      case "${FAKE_INSPECT_ERR_MODE}" in
        network)
          echo "ERROR: failed to do request: Head \"https://${ref}\": dial tcp: lookup ghcr.io: no such host" >&2
          exit 1
          ;;
        unauthorized)
          echo "ERROR: failed to authorize: failed to fetch oauth token: 401 Unauthorized (denied)" >&2
          exit 1
          ;;
        http500)
          echo "ERROR: unexpected status from HEAD request to https://${ref}: 500 Internal Server Error" >&2
          exit 1
          ;;
      esac
    fi
  fi
  key="$(key_for_ref "$ref")"
  if [ ! -f "${FAKE_REG_DIR}/${key}" ]; then
    echo "ERROR: ${ref}: not found" >&2
    exit 1
  fi
  digest="$(cat "${FAKE_REG_DIR}/${key}")"
  if [[ "$*" == *"--format"* ]]; then
    printf '"%s"\n' "$digest"
  else
    printf 'Digest: %s\n' "$digest"
  fi
  exit 0
fi

if [ "${1:-}" = "buildx" ] && [ "${2:-}" = "imagetools" ] && [ "${3:-}" = "create" ]; then
  shift 3
  target=""
  src=""
  while [ $# -gt 0 ]; do
    case "$1" in
      -t) target="$2"; shift 2 ;;
      *) src="$1"; shift ;;
    esac
  done
  digest="${src#*@}"
  key="$(key_for_ref "$target")"
  printf '%s\n' "$digest" > "${FAKE_REG_DIR}/${key}"
  exit 0
fi

if [ "${1:-}" = "buildx" ] && [ "${2:-}" = "build" ]; then
  target=""
  while [ $# -gt 0 ]; do
    case "$1" in
      -t) target="$2"; shift 2 ;;
      *) shift ;;
    esac
  done
  key="$(key_for_ref "$target")"
  # Deterministic synthetic sha256 digest per image.
  printf 'sha256:%064d\n' 1 > "${FAKE_REG_DIR}/${key}"
  exit 0
fi

exit 0
`
	if err := os.WriteFile(path, []byte(script), 0o755); err != nil {
		t.Fatalf("write fake registry docker: %v", err)
	}
}
