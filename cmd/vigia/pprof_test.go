package main

import (
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestPprofIsOffByDefaultAndLoopbackOnly(t *testing.T) {
	var out strings.Builder
	logger := slog.New(slog.NewTextHandler(&out, nil))
	for _, v := range []string{"", "false", "1", "TRUE"} {
		startPprof(func(string) string { return v }, logger)()
	}
	if out.Len() != 0 {
		t.Errorf("pprof started without VIGIA_PPROF=true: %s", out.String())
	}
	host, _, err := net.SplitHostPort(pprofAddr)
	if err != nil || !net.ParseIP(host).IsLoopback() {
		t.Errorf("pprof must listen on loopback, got %q", pprofAddr)
	}
}

func TestPprofServesProfiles(t *testing.T) {
	srv := httptest.NewServer(pprofHandler())
	defer srv.Close()
	resp, err := srv.Client().Get(srv.URL + "/debug/pprof/heap?debug=1")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(body), "heap profile") {
		t.Errorf("heap profile: status %d", resp.StatusCode)
	}
}

func TestPprofPortInUseIsNotFatal(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	var out strings.Builder
	servePprof(ln.Addr().String(), slog.New(slog.NewTextHandler(&out, nil)))()
	if !strings.Contains(out.String(), "pprof disabled") {
		t.Errorf("expected a warning, got %q", out.String())
	}
}
