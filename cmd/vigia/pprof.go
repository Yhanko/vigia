package main

import (
	"context"
	"errors"
	"log/slog"
	"net"
	"net/http"
	"net/http/pprof"
	"time"
)

// pprofAddr is loopback on purpose: profiles are only reachable from inside
// the container's own network namespace (docs/runbooks/desempenho.md), never
// from another container or from the internet.
const pprofAddr = "127.0.0.1:6060"

// startPprof serves the Go profiler when VIGIA_PPROF=true and returns a
// function that stops it. A failure to listen is logged, never fatal: the
// profiler must not take the process down.
func startPprof(getenv func(string) string, logger *slog.Logger) func() {
	if getenv("VIGIA_PPROF") != "true" {
		return func() {}
	}
	return servePprof(pprofAddr, logger)
}

func servePprof(addr string, logger *slog.Logger) func() {
	ln, err := (&net.ListenConfig{}).Listen(context.Background(), "tcp", addr)
	if err != nil {
		logger.Warn("pprof disabled", "error", err)
		return func() {}
	}
	srv := &http.Server{
		Handler:           pprofHandler(),
		ReadHeaderTimeout: 5 * time.Second,
		// CPU profiles and traces stream for as long as ?seconds= asks.
		WriteTimeout: 2 * time.Minute,
	}
	go func() {
		if err := srv.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
			logger.Warn("pprof stopped", "error", err)
		}
	}()
	logger.Warn("pprof enabled", "addr", ln.Addr().String())
	return func() { _ = srv.Close() }
}

func pprofHandler() http.Handler {
	mux := http.NewServeMux()
	// Index also serves the named profiles (heap, goroutine, mutex, ...).
	mux.HandleFunc("GET /debug/pprof/", pprof.Index)
	mux.HandleFunc("GET /debug/pprof/profile", pprof.Profile)
	mux.HandleFunc("GET /debug/pprof/symbol", pprof.Symbol)
	mux.HandleFunc("GET /debug/pprof/trace", pprof.Trace)
	return mux
}
