//go:build integration

// Package hostagent_test proves that the host agent (ADR-042), which is a module
// of its own, still speaks the language of the ingestion endpoint.
package hostagent_test

import (
	"bytes"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"syscall"
	"testing"
	"time"

	"github.com/Yhanko/vigia/tests/internal/apptest"
	"github.com/Yhanko/vigia/tests/internal/platformtest"
)

func TestAgentMetricsAreStored(t *testing.T) {
	bin := filepath.Join(t.TempDir(), "vigia-agent")
	build := exec.CommandContext(t.Context(), "go", "build", "-o", bin, "./cmd/vigia-agent")
	build.Dir = "../../../agents/host"
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("build the agent: %v\n%s", err, out)
	}

	app := apptest.Start(t)
	app.Run(t, "api")
	app.Run(t, "worker")
	org := app.NewOrg(t, "hosts")
	owner := app.NewUser(t, org, "owner")
	create := func(path string, body any, dst any) {
		t.Helper()
		status, raw := owner.Do(t, "POST", "/organizations/"+org+path, body)
		if err := json.Unmarshal(raw, dst); err != nil || status != 201 {
			t.Fatalf("%s: %d %s", path, status, raw)
		}
	}
	var project struct {
		ID string `json:"id"`
	}
	create("/projects", map[string]any{"name": "Hosts", "slug": "hosts"}, &project)
	var credential map[string]any
	create("/projects/"+project.ID+"/credentials", map[string]any{"kind": "ingest", "name": "agent"}, &credential)
	key, _ := credential["secret"].(string)
	if key == "" {
		t.Fatalf("no secret among the fields of the new credential")
	}
	keyFile := filepath.Join(t.TempDir(), "key")
	if err := os.WriteFile(keyFile, []byte(key+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	var (
		logs  bytes.Buffer
		names []string
	)
	agent := exec.CommandContext(t.Context(), bin)
	agent.Env = []string{"VIGIA_AGENT_URL=" + app.URL, "VIGIA_AGENT_INGEST_KEY_FILE=" + keyFile, "VIGIA_AGENT_HOST=web-1", "VIGIA_AGENT_INTERVAL=10s"}
	agent.Stdout, agent.Stderr = &logs, &logs
	if err := agent.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if t.Failed() {
			t.Logf("metrics: %v\noutput of the agent:\n%s", names, logs.String())
		}
	})
	// CPU and network need two samples, so this waits for the second one.
	platformtest.Eventually(t, 40*time.Second, "metrics stored", func() bool {
		if err := app.Admin.QueryRow(t.Context(), `SELECT coalesce(array_agg(DISTINCT name ORDER BY name), '{}') FROM metrics
			WHERE organization_id = $1 AND labels->>'host' = 'web-1'`, org).Scan(&names); err != nil {
			t.Fatal(err)
		}
		return slices.Contains(names, "host.cpu.utilization") && slices.Contains(names, "host.network.receive_bytes")
	})
	_ = agent.Process.Signal(syscall.SIGTERM)
	if err := agent.Wait(); err != nil {
		t.Errorf("the agent did not stop cleanly: %v", err)
	}
	t.Logf("stored: %v", names)
	if bytes.Contains(logs.Bytes(), []byte("delivery failed")) || bytes.Contains(logs.Bytes(), []byte(key)) {
		t.Errorf("output of the agent:\n%s", logs.Bytes())
	}
}
