package main

import (
	"context"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"
)

var (
	kindDecl   = regexp.MustCompile(`func \((?:\w+ )?(\w+)\) Kind\(\) string`)
	rescueOnly = regexp.MustCompile(`jobs\.AddRescueOnly\[(?:\w+\.)?(\w+)\]`)
)

// Kinds the worker works itself, with a real river.AddWorker.
var workerKinds = map[string]bool{
	"ProcessErrorEventArgs": true, "EvaluateSpikesArgs": true, "AssembleBundleArgs": true,
	"RetentionSweepArgs": true, "FlushUsageArgs": true, "ProcessRequestArgs": true, "CleanupArgs": true,
	"ScheduleArgs": true, "MonitorRetentionArgs": true, "EscalateArgs": true,
	"ProcessLogsArgs": true, "ProcessSpansArgs": true, "TelemetryRetentionArgs": true,
	"ProcessMetricBatchArgs": true, "ProcessTelemetryEventBatchArgs": true, "TelemetryRetentionSweepArgs": true,
}

// Declared, but no longer inserted by any process.
var unusedKinds = map[string]bool{"CheckProviderHealthArgs": true}

// The worker is River's leader, and a leader discards stuck jobs of kinds it
// does not know. A new job type has to be worked by the worker or registered in
// addRescueOnlyWorkers.
func TestLeaderKnowsEveryJobKind(t *testing.T) {
	src, err := os.ReadFile("leader.go")
	if err != nil {
		t.Fatal(err)
	}
	rescued := map[string]bool{}
	for _, m := range rescueOnly.FindAllStringSubmatch(string(src), -1) {
		rescued[m[1]] = true
	}
	found := 0
	for _, root := range []string{".", "../../internal"} {
		err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
			if err != nil || d.IsDir() || !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
				return err
			}
			b, err := os.ReadFile(path)
			if err != nil {
				return err
			}
			for _, m := range kindDecl.FindAllStringSubmatch(string(b), -1) {
				found++
				if !workerKinds[m[1]] && !rescued[m[1]] && !unusedKinds[m[1]] {
					t.Errorf("%s: job %s is unknown to the worker; if another process works it, add it to addRescueOnlyWorkers", path, m[1])
				}
			}
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	if found < 9 {
		t.Fatalf("found only %d job kinds; the scan is broken", found)
	}
}

func TestProbeProvidersRunsNowAndStops(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	probes, done := make(chan struct{}, 10), make(chan struct{})
	go func() {
		defer close(done)
		probeProviders(ctx, func(context.Context) { probes <- struct{}{} }, time.Millisecond)
	}()
	for range 3 {
		<-probes
	}
	cancel()
	for {
		select {
		case <-done:
			return
		case <-probes:
		}
	}
}
