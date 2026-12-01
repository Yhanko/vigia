package httpserver

import (
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

// testClient bounds every request the tests make.
var testClient = &http.Client{Timeout: 10 * time.Second}

func startServer(t *testing.T, h http.Handler) (*http.Server, string) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	srv := &http.Server{Handler: h, ReadHeaderTimeout: time.Second, Addr: ln.Addr().String()}
	go func() {
		if err := srv.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
			t.Errorf("serve: %v", err)
		}
	}()
	return srv, "http://" + ln.Addr().String()
}

// TestShutdownPlanDrainsBeforeClosing proves the order the reverse proxy needs:
// readiness flips to 503 first, an in-flight request still completes, and only
// then do the listeners close (README §22).
func TestShutdownPlanDrainsBeforeClosing(t *testing.T) {
	drain := &Drain{}
	inFlight := make(chan struct{})
	release := make(chan struct{})
	public, publicURL := startServer(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		close(inFlight)
		<-release
		w.WriteHeader(http.StatusOK)
	}))
	admin, adminURL := startServer(t, NewAdminHandler(AdminOptions{Drain: drain}))

	if code := getStatus(t, adminURL+"/health/ready"); code != http.StatusOK {
		t.Fatalf("ready before shutdown = %d, want 200", code)
	}

	slowDone := make(chan int, 1)
	go func() {
		resp, err := testClient.Get(publicURL + "/slow") //nolint:noctx // test client
		if err != nil {
			slowDone <- -1
			return
		}
		_, _ = io.Copy(io.Discard, resp.Body)
		_ = resp.Body.Close()
		slowDone <- resp.StatusCode
	}()
	<-inFlight

	planDone := make(chan error, 1)
	go func() {
		planDone <- ShutdownPlan{
			Drain:      drain,
			DrainDelay: 300 * time.Millisecond,
			Timeout:    5 * time.Second,
			Public:     []*http.Server{public},
			Admin:      admin,
		}.Run(context.Background())
	}()

	// During the drain window readiness must already be failing.
	deadline := time.Now().Add(time.Second)
	for !drain.Draining() && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	if code := getStatus(t, adminURL+"/health/ready"); code != http.StatusServiceUnavailable {
		t.Fatalf("ready while draining = %d, want 503", code)
	}

	close(release)
	if code := <-slowDone; code != http.StatusOK {
		t.Fatalf("in-flight request finished with %d, want 200", code)
	}
	if err := <-planDone; err != nil {
		t.Fatalf("shutdown plan: %v", err)
	}
	if _, err := testClient.Get(publicURL + "/slow"); err == nil { //nolint:noctx,bodyclose // must fail
		t.Fatal("public listener still accepting after shutdown")
	}
}

// TestShutdownPlanTimeoutCutsStuckRequests bounds shutdown even when a
// handler never returns, so the container stops inside stop_grace_period.
func TestShutdownPlanTimeoutCutsStuckRequests(t *testing.T) {
	stuck := make(chan struct{})
	t.Cleanup(func() { close(stuck) })
	started := make(chan struct{})
	public, publicURL := startServer(t, http.HandlerFunc(func(_ http.ResponseWriter, _ *http.Request) {
		close(started)
		<-stuck
	}))
	go func() {
		resp, err := testClient.Get(publicURL) //nolint:noctx // test client
		if err == nil {
			_ = resp.Body.Close()
		}
	}()
	<-started

	start := time.Now()
	err := ShutdownPlan{Timeout: 200 * time.Millisecond, Public: []*http.Server{public}}.Run(context.Background())
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("err = %v, want deadline exceeded", err)
	}
	if elapsed := time.Since(start); elapsed > 2*time.Second {
		t.Fatalf("shutdown took %v, want about the 200ms timeout", elapsed)
	}
}

func getStatus(t *testing.T, url string) int {
	t.Helper()
	resp, err := testClient.Get(url) //nolint:noctx // test client
	if err != nil {
		t.Fatalf("GET %s: %v", url, err)
	}
	_ = resp.Body.Close()
	return resp.StatusCode
}

// TestMetricsOnlyOnAdminListener: /metrics and /health/* never reach the
// public router, even when the metrics middleware is installed there.
func TestMetricsOnlyOnAdminListener(t *testing.T) {
	metricsHandler := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte("vigia_build_info 1\n"))
	})
	passthrough := func(next http.Handler) http.Handler { return next }

	public := NewHandler(Options{Metrics: passthrough})
	admin := NewAdminHandler(AdminOptions{Metrics: metricsHandler})

	for _, path := range []string{"/metrics", "/health/live", "/health/ready"} {
		rec := httptest.NewRecorder()
		public.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, path, nil))
		if rec.Code != http.StatusNotFound {
			t.Errorf("public %s = %d, want 404", path, rec.Code)
		}
	}
	rec := httptest.NewRecorder()
	admin.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/metrics", nil))
	if rec.Code != http.StatusOK || rec.Body.String() != "vigia_build_info 1\n" {
		t.Errorf("admin /metrics = %d %q", rec.Code, rec.Body.String())
	}
}
