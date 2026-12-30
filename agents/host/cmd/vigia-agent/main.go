// Command vigia-agent sends host metrics to Vigia (ADR-042). It only reads /proc
// and filesystem usage, and it never listens on a port.
package main

import (
	"context"
	"fmt"
	"log/slog"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/Yhanko/vigia/agents/host/internal/collect"
	"github.com/Yhanko/vigia/agents/host/internal/config"
	"github.com/Yhanko/vigia/agents/host/internal/queue"
	"github.com/Yhanko/vigia/agents/host/internal/sender"
)

const (
	queueSize    = 10_000
	maxPointAge  = 24*time.Hour - 5*time.Minute // ADR-007 window, minus delivery margin
	flushOnStop  = 5 * time.Second
	procFilesDir = "/proc"
)

// version is injected with -ldflags "-X main.version=...".
var version = "dev"

func main() {
	if len(os.Args) == 2 && os.Args[1] == "version" {
		_, _ = fmt.Fprintln(os.Stdout, version)
		return
	}
	logger := slog.New(slog.NewJSONHandler(os.Stderr, nil))
	if len(os.Args) > 1 {
		logger.Error("unknown argument; the agent is configured with VIGIA_AGENT_* variables")
		os.Exit(2)
	}
	cfg, err := config.Load(os.Getenv)
	if err != nil {
		logger.Error("invalid configuration", "error", err)
		os.Exit(2)
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	logger.Info("vigia-agent started", "version", version, "host", cfg.Host, "interval", cfg.Interval.String())
	run(ctx, logger, cfg)
}

func run(ctx context.Context, logger *slog.Logger, cfg config.Config) {
	col := collect.New(procFilesDir, cfg.Host, collect.Statfs)
	q := queue.New(queueSize, maxPointAge)
	out := sender.New(cfg, version)

	ticker := time.NewTicker(cfg.Interval)
	defer ticker.Stop()
	var notBefore time.Time

	for {
		now := time.Now()
		points, err := col.Collect(now)
		if err != nil {
			logger.Warn("some metrics could not be read", "error", err)
		}
		if err := q.Push(points); err != nil {
			logger.Error("cannot queue samples", "error", err)
		}
		if !now.Before(notBefore) {
			wait, err := out.Flush(ctx, q, now)
			if err != nil && ctx.Err() == nil {
				queued, dropped := q.Stats()
				logger.Warn("delivery failed", "error", err, "retry_in", wait.String(), "queued", queued, "dropped_total", dropped)
			}
			notBefore = time.Now().Add(wait)
		}
		select {
		case <-ctx.Done():
			last, cancel := context.WithTimeout(context.WithoutCancel(ctx), flushOnStop)
			defer cancel()
			if _, err := out.Flush(last, q, time.Now()); err != nil {
				queued, _ := q.Stats()
				logger.Warn("stopped with undelivered samples", "queued", queued, "error", err)
			}
			return
		case <-ticker.C:
		}
	}
}
