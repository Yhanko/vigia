package deploy_test

import (
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
)

// TestThirdPartyImageScan runs the weekly scan with a fake docker: it must see
// every image of the Compose files, and tell a vulnerability from a scan that
// did not work (CTO #121).
func TestThirdPartyImageScan(t *testing.T) {
	script, err := filepath.Abs("../../scripts/ci/scan-third-party-images.sh")
	if err != nil {
		t.Fatal(err)
	}
	out, err := exec.Command("bash", script, "list").CombinedOutput()
	if err != nil {
		t.Fatalf("list: %v\n%s", err, out)
	}
	images := strings.Fields(string(out))
	for _, name := range []string{"caddy:", "redis:", "timescale/timescaledb:", "prom/prometheus:", "grafana/grafana:"} {
		if !slices.ContainsFunc(images, func(i string) bool { return strings.HasPrefix(i, name) }) {
			t.Errorf("%s is not scanned: %v", name, images)
		}
	}
	for _, i := range images {
		if strings.Contains(i, "vigia") {
			t.Errorf("%s is ours, and ci.yml scans it", i)
		}
	}

	for name, tc := range map[string]struct {
		trivy, exit int
		result      string
	}{
		"clean":      {0, 0, "clean"},
		"vulnerable": {10, 1, "has fixable vulnerabilities"},
		"broken":     {1, 2, "could not be scanned"},
	} {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			fake := "#!/bin/sh\ncase \"$*\" in *--exit-code*redis:*) exit " + strconv.Itoa(tc.trivy) + ";; esac\n"
			if err := os.WriteFile(filepath.Join(dir, "docker"), []byte(fake), 0o755); err != nil { //nolint:gosec // G306: must be executable
				t.Fatal(err)
			}
			summary := filepath.Join(dir, "summary")
			cmd := exec.Command("bash", script)
			cmd.Env = append(os.Environ(), "PATH="+dir+":"+os.Getenv("PATH"), "GITHUB_STEP_SUMMARY="+summary)
			out, _ := cmd.CombinedOutput()
			if got := cmd.ProcessState.ExitCode(); got != tc.exit {
				t.Errorf("exit = %d, want %d\n%s", got, tc.exit, out)
			}
			report, _ := os.ReadFile(summary)
			if n := strings.Count(string(report), "| `"); n != len(images) {
				t.Errorf("%d of %d images in the report", n, len(images))
			}
			if !strings.Contains(string(report), "` | "+tc.result) {
				t.Errorf("report without %q:\n%s", tc.result, report)
			}
		})
	}
}
