//go:build integration

package deploy_test

import (
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"net/http"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/testcontainers/testcontainers-go"
	"github.com/testcontainers/testcontainers-go/network"
	"github.com/testcontainers/testcontainers-go/wait"
)

const pinnedCaddyImage = "caddy:2.11.2-alpine@sha256:834468128c7696cec0ceea6172f7d692daf645ae51983ca76e39da54a97c570d"

// TestCaddyfileRealBehavior runs the pinned Caddy image with the real,
// unmodified infrastructure/docker/caddy/Caddyfile in front of fake "api" and
// "web" upstreams to prove CTO #75 and CTO #68 behaviorally:
//   - /metrics and /health/* return 404 (never reach web or api);
//   - /integrations/email/brevo/events returns 403 outside BREVO_WEBHOOK_ALLOWED_IPS
//     and reaches api inside the allowlist;
//   - /api/* reaches api and / reaches web;
//   - /integrations/whatsapp/electrosoftware/webhook/<canary> reaches api without
//     the canary token appearing in Caddy logs.
func TestCaddyfileRealBehavior(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()

	caddyfilePath, err := filepath.Abs("../../infrastructure/docker/caddy/Caddyfile")
	if err != nil {
		t.Fatalf("resolve Caddyfile: %v", err)
	}

	net, err := network.New(ctx)
	if err != nil {
		t.Fatalf("create docker network: %v", err)
	}
	t.Cleanup(func() { _ = net.Remove(context.Background()) })

	startUpstream := func(alias, body string) {
		ctr, runErr := testcontainers.Run(ctx, pinnedCaddyImage,
			network.WithNetwork([]string{alias}, net),
			testcontainers.WithCmd("caddy", "respond", "--listen", ":8080", "--body", body),
			testcontainers.WithWaitStrategy(wait.ForLog("server running").WithStartupTimeout(30*time.Second)),
		)
		if ctr != nil {
			t.Cleanup(func() { _ = testcontainers.TerminateContainer(ctr) })
		}
		if runErr != nil {
			t.Fatalf("start fake %s upstream: %v", alias, runErr)
		}
	}
	startUpstream("api", "UPSTREAM_API")
	startUpstream("web", "UPSTREAM_WEB")

	startCaddy := func(t *testing.T, brevoAllowed string) (string, testcontainers.Container) {
		t.Helper()
		ctr, runErr := testcontainers.Run(ctx, pinnedCaddyImage,
			network.WithNetwork([]string{"caddy"}, net),
			testcontainers.WithExposedPorts("443/tcp"),
			testcontainers.WithEnv(map[string]string{
				"VIGIA_DOMAIN":              "localhost",
				"ACME_EMAIL":                "ops@vigia.example",
				"BREVO_WEBHOOK_ALLOWED_IPS": brevoAllowed,
			}),
			testcontainers.WithFiles(testcontainers.ContainerFile{
				HostFilePath:      caddyfilePath,
				ContainerFilePath: "/etc/caddy/Caddyfile",
				FileMode:          0o444,
			}),
			testcontainers.WithWaitStrategy(wait.ForAll(
				wait.ForListeningPort("443/tcp"),
				wait.ForLog("certificate obtained successfully"),
			).WithDeadline(30 * time.Second)),
		)
		if ctr != nil {
			t.Cleanup(func() { _ = testcontainers.TerminateContainer(ctr) })
		}
		if runErr != nil {
			t.Fatalf("start caddy: %v", runErr)
		}
		host, err := ctr.Host(ctx)
		if err != nil {
			t.Fatalf("caddy host: %v", err)
		}
		port, err := ctr.MappedPort(ctx, "443/tcp")
		if err != nil {
			t.Fatalf("caddy port: %v", err)
		}
		return fmt.Sprintf("https://%s:%s", host, port.Port()), ctr
	}

	httpClient := &http.Client{
		Timeout: 5 * time.Second,
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{
				ServerName:         "localhost",
				InsecureSkipVerify: true, //nolint:gosec // Caddy internal self-signed cert for localhost test only
				MinVersion:         tls.VersionTLS12,
			},
		},
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}

	doReq := func(t *testing.T, baseURL, method, path string) (int, string) {
		t.Helper()
		req, err := http.NewRequestWithContext(ctx, method, baseURL+path, nil)
		if err != nil {
			t.Fatalf("new request: %v", err)
		}
		req.Host = "localhost"
		resp, err := httpClient.Do(req)
		if err != nil {
			t.Fatalf("%s %s: %v", method, path, err)
		}
		defer func() { _ = resp.Body.Close() }()
		b, _ := io.ReadAll(resp.Body)
		return resp.StatusCode, string(b)
	}

	t.Run("blocks internal ops, rejects Brevo outside allowlist, routes api/web and skips WhatsApp logs", func(t *testing.T) {
		// 198.51.100.0/24 is TEST-NET-2 (never matches the Docker bridge client IP).
		baseURL, caddyCtr := startCaddy(t, "198.51.100.0/24")

		for _, p := range []string{"/metrics", "/metrics/prometheus", "/health", "/health/ready", "/health/live"} {
			code, body := doReq(t, baseURL, http.MethodGet, p)
			if code != http.StatusNotFound {
				t.Errorf("GET %s = HTTP %d (body=%q), want 404", p, code, body)
			}
		}

		code, body := doReq(t, baseURL, http.MethodPost, "/integrations/email/brevo/events")
		if code != http.StatusForbidden {
			t.Errorf("POST /integrations/email/brevo/events outside allowlist = HTTP %d (body=%q), want 403", code, body)
		}

		code, body = doReq(t, baseURL, http.MethodGet, "/api/v1/status")
		if code != http.StatusOK || body != "UPSTREAM_API" {
			t.Errorf("GET /api/v1/status = HTTP %d %q, want 200 UPSTREAM_API", code, body)
		}

		code, body = doReq(t, baseURL, http.MethodGet, "/")
		if code != http.StatusOK || body != "UPSTREAM_WEB" {
			t.Errorf("GET / = HTTP %d %q, want 200 UPSTREAM_WEB", code, body)
		}

		const canary = "WHATSAPP_LOG_CANARY_987654321"
		code, body = doReq(t, baseURL, http.MethodPost, "/integrations/whatsapp/electrosoftware/webhook/"+canary)
		if code != http.StatusOK || body != "UPSTREAM_API" {
			t.Errorf("POST whatsapp webhook = HTTP %d %q, want 200 UPSTREAM_API", code, body)
		}

		logsRC, err := caddyCtr.Logs(ctx)
		if err != nil {
			t.Fatalf("read caddy logs: %v", err)
		}
		defer func() { _ = logsRC.Close() }()
		logBytes, _ := io.ReadAll(logsRC)
		if strings.Contains(string(logBytes), canary) {
			t.Errorf("WhatsApp webhook token canary leaked into Caddy access logs")
		}
	})

	t.Run("allows Brevo inside allowlist", func(t *testing.T) {
		baseURL, _ := startCaddy(t, "127.0.0.1/32 10.0.0.0/8 172.16.0.0/12 192.168.0.0/16")
		code, body := doReq(t, baseURL, http.MethodPost, "/integrations/email/brevo/events")
		if code != http.StatusOK || body != "UPSTREAM_API" {
			t.Errorf("POST /integrations/email/brevo/events inside allowlist = HTTP %d %q, want 200 UPSTREAM_API", code, body)
		}
	})
}
