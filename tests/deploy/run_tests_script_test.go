package deploy_test

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// TestRunTestsScriptShowsWhyATestFailed: the summary of the CI run shows the name
// and the message of each failed test, and nothing when all pass.
func TestRunTestsScriptShowsWhyATestFailed(t *testing.T) {
	script, err := filepath.Abs("../../scripts/ci/run-tests.sh")
	if err != nil {
		t.Fatalf("resolve script: %v", err)
	}
	annotations := func(t *testing.T, output, exit string) string {
		t.Helper()
		f := filepath.Join(t.TempDir(), "output.txt")
		if err := os.WriteFile(f, []byte(output), 0o600); err != nil {
			t.Fatalf("write output: %v", err)
		}
		out, err := exec.Command("bash", script, "bash", "-c", `cat "$0"; exit "$1"`, f, exit).CombinedOutput()
		if (err != nil) != (exit != "0") {
			t.Fatalf("exit %s: err = %v\n%s", exit, err, out)
		}
		var lines []string
		for _, line := range strings.Split(string(out), "\n") {
			if strings.HasPrefix(line, "::error::") {
				lines = append(lines, line)
			}
		}
		return strings.Join(lines, "\n")
	}

	const verbose = "=== RUN   TestA\n    a_test.go:1: only a log\n--- PASS: TestA (0.00s)\n" +
		"=== RUN   TestB\n    b_test.go:9: deploy failed: exit status 1\n        pulling 100%\n        worker is not healthy\n--- FAIL: TestB (0.00s)\nFAIL\n"
	const quiet = "--- FAIL: TestB (0.00s)\n    b_test.go:9: deploy failed: exit status 1\n        pulling 100%\n        worker is not healthy\n" +
		"--- FAIL: TestC (0.00s)\n    c_test.go:3: second failure\nFAIL\n"
	docker := "#12 3.456 " + strings.ReplaceAll(strings.TrimSpace(quiet), "\n", "\n#12 3.456 ") + "\n"

	const reason = "deploy failed: exit status 1%0A        pulling 100%25%0A        worker is not healthy"
	for name, output := range map[string]string{"verbose": verbose, "quiet": quiet, "docker": docker} {
		got := annotations(t, output, "1")
		if !strings.Contains(got, "--- FAIL: TestB") || !strings.Contains(got, reason) {
			t.Errorf("%s: the reason of the failure is missing:\n%s", name, got)
		}
		if strings.Contains(got, "only a log") {
			t.Errorf("%s: shows a log of a test that passed:\n%s", name, got)
		}
		if name != "verbose" && !strings.Contains(got, "second failure") {
			t.Errorf("%s: the second failure is missing:\n%s", name, got)
		}
	}
	if got := annotations(t, verbose, "0"); got != "" {
		t.Errorf("a run that passes has annotations:\n%s", got)
	}
}
