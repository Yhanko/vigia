// Example net/http server instrumented with the Vigia Go SDK (TASKS 2.10).
//
// Run:
//
//	VIGIA_DSN="https://<public_key>@<host>/<project_id>" go run ./examples/http-server
package main

import (
	"errors"
	"log/slog"
	"net/http"
	"os"
	"time"

	vigia "github.com/Yhanko/vigia/sdks/go"
)

func main() {
	logger := slog.New(slog.NewJSONHandler(os.Stdout, nil))

	dsn := os.Getenv("VIGIA_DSN")
	if dsn == "" {
		logger.Error("VIGIA_DSN is required")
		os.Exit(1)
	}

	if err := vigia.Init(
		dsn,
		vigia.WithEnvironment("production"),
		vigia.WithRelease("example-api@1.0.0"),
		vigia.WithErrorHandler(func(err error) {
			logger.Warn("vigia sdk delivery error", "error", err)
		}),
	); err != nil {
		logger.Error("failed to initialize vigia sdk", "error", err)
		os.Exit(1)
	}
	defer vigia.Close(3 * time.Second)

	mux := http.NewServeMux()
	mux.HandleFunc("/ok", func(w http.ResponseWriter, _ *http.Request) {
		vigia.CaptureMessage("health ping received", vigia.LevelInfo, vigia.WithTag("route", "/ok"))
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok\n"))
	})
	mux.HandleFunc("/error", func(w http.ResponseWriter, _ *http.Request) {
		err := errors.New("payment gateway timeout")
		vigia.CaptureException(err, vigia.WithTag("component", "checkout"))
		http.Error(w, "payment failed", http.StatusBadGateway)
	})
	mux.HandleFunc("/panic", func(_ http.ResponseWriter, _ *http.Request) {
		panic("unexpected nil order")
	})

	srv := &http.Server{
		Addr:              "127.0.0.1:8090",
		Handler:           vigia.Recover(mux),
		ReadHeaderTimeout: 5 * time.Second,
	}
	logger.Info("listening", "addr", srv.Addr)
	if err := srv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
		logger.Error("server exited", "error", err)
		os.Exit(1)
	}
}
