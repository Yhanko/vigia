package main

import (
	"bytes"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Yhanko/vigia/internal/platform/config"
	"github.com/Yhanko/vigia/internal/platform/metrics"
)

func TestSelfObservabilityConfig(t *testing.T) {
	badDSN := filepath.Join(t.TempDir(), "dsn")
	if err := os.WriteFile(badDSN, []byte("s3cret-not-a-dsn"), 0o600); err != nil {
		t.Fatal(err)
	}
	for name, tc := range map[string]struct {
		env map[string]string
		ok  bool
	}{
		"disabled by default": {nil, true},
		"invalid endpoint":    {map[string]string{"OTEL_EXPORTER_OTLP_ENDPOINT": "nope"}, false},
		"invalid DSN":         {map[string]string{"VIGIA_SELF_DSN_FILE": badDSN}, false},
		"missing DSN file":    {map[string]string{"VIGIA_SELF_DSN_FILE": badDSN + ".missing"}, false},
	} {
		t.Run(name, func(t *testing.T) {
			logger := slog.New(slog.NewJSONHandler(&bytes.Buffer{}, nil))
			obs, _, err := newSelfObservability(func(k string) string { return tc.env[k] }, "s", config.Config{AppEnv: "test"}, metrics.NewRegistry("s", "v"), logger)
			if (err == nil) != tc.ok {
				t.Fatalf("err = %v, want ok=%v", err, tc.ok)
			}
			if err != nil && strings.Contains(err.Error(), "s3cret") {
				t.Errorf("DSN leaked: %v", err)
			}
			if obs != nil {
				obs.close(logger)
			}
		})
	}
}
