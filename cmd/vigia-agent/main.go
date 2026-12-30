// Command vigia-agent is the lightweight Go host metrics agent (Phase 10,
// README §3.3, §7.4, ADR-023 §2.3) supporting optional mTLS and bounded
// in-memory buffering.
package main

import (
	"context"
	"flag"
	"fmt"
	"log/slog"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/Yhanko/vigia/internal/agent"
)

var (
	version = "dev"
	commit  = "none"
)

func main() {
	var (
		endpoint       = flag.String("endpoint", os.Getenv("VIGIA_ENDPOINT"), "Vigia base URL (https://...)")
		ingestKeyFile  = flag.String("ingest-key-file", os.Getenv("VIGIA_INGEST_KEY_FILE"), "Path to file containing vg_ing_ key")
		ingestKey      = flag.String("ingest-key", os.Getenv("VIGIA_INGEST_KEY"), "Vigia vg_ing_ key (prefer --ingest-key-file)")
		intervalStr    = flag.String("interval", envOr("VIGIA_INTERVAL", "30s"), "Sampling interval (5s..5m)")
		hostLabel      = flag.String("host-label", os.Getenv("VIGIA_HOST_LABEL"), "Host label value (defaults to hostname)")
		diskPath       = flag.String("disk-path", envOr("VIGIA_DISK_PATH", "/"), "Mount point for disk utilization")
		caFile         = flag.String("ca-file", os.Getenv("VIGIA_CA_FILE"), "Optional custom CA PEM file")
		clientCertFile = flag.String("client-cert", os.Getenv("VIGIA_CLIENT_CERT"), "Optional mTLS client certificate PEM")
		clientKeyFile  = flag.String("client-key", os.Getenv("VIGIA_CLIENT_KEY"), "Optional mTLS client private key PEM")
		queueSize      = flag.Int("queue-size", agent.DefaultQueueSize, "Maximum buffered metric batches in memory")
		showVersion    = flag.Bool("version", false, "Print version and exit")
	)
	flag.Parse()

	if *showVersion {
		fmt.Printf("vigia-agent %s (commit %s)\n", version, commit)
		return
	}

	logger := slog.New(slog.NewJSONHandler(os.Stdout, &slog.HandlerOptions{Level: slog.LevelInfo}))
	slog.SetDefault(logger)

	key := strings.TrimSpace(*ingestKey)
	if *ingestKeyFile != "" {
		raw, err := os.ReadFile(filepath.Clean(*ingestKeyFile)) //nolint:gosec // G703: operator-configured CLI path to ingest key file
		if err != nil {
			logger.Error("failed to read ingest key file", "error", err)
			os.Exit(1)
		}
		key = strings.TrimSpace(string(raw))
	}

	interval, err := time.ParseDuration(*intervalStr)
	if err != nil {
		logger.Error("invalid interval duration", "error", err)
		os.Exit(1)
	}

	ag, err := agent.New(agent.Config{
		Endpoint:       *endpoint,
		IngestKey:      key,
		Interval:       interval,
		HostLabel:      *hostLabel,
		DiskPath:       *diskPath,
		CAFile:         *caFile,
		ClientCertFile: *clientCertFile,
		ClientKeyFile:  *clientKeyFile,
		QueueSize:      *queueSize,
		Logger:         logger,
	}, nil)
	if err != nil {
		logger.Error("invalid vigia-agent configuration", "error", err)
		os.Exit(1)
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	logger.Info("vigia-agent started", "version", version, "interval", interval.String(), "mtls", *clientCertFile != "")
	ag.Run(ctx)
	logger.Info("vigia-agent stopped cleanly", "sent_batches", ag.SentBatches.Load(), "dropped_batches", ag.DroppedBatches.Load())
}

func envOr(k, fallback string) string {
	if v := strings.TrimSpace(os.Getenv(k)); v != "" {
		return v
	}
	return fallback
}
