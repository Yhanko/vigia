//go:build integration

package deploy_test

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/moby/moby/api/types/container"
	"github.com/moby/moby/api/types/mount"
	"github.com/testcontainers/testcontainers-go"
	"github.com/testcontainers/testcontainers-go/network"
	"github.com/testcontainers/testcontainers-go/wait"
)

const (
	pinnedTimescaleImage = "timescale/timescaledb:2.32.1-pg18@sha256:70e6526ad8e31e3f4833f2c5863b50b92d7a6bee4d432ad1f660e2c6dd956d94"
	pinnedRedisImage     = "redis:8.12.0-alpine3.23@sha256:5af80107c1eeecb484a2269b80a26d12bfa6521787da4663bd9f19f60a163483"
)

// TestProdAPIBootWithComposeConfig proves CTO #78 and #79 end-to-end using the
// real runtime Dockerfile image (read_only rootfs, user 65532:65532):
//  1. With APP_ENV=production, EMAIL_EVENTS_PROVIDER=brevo + BREVO_WEBHOOK_TOKEN_FILE,
//     optional channels disabled ("none"), and a named volume mounted at
//     /var/lib/vigia/artifacts, migrate succeeds and api boots to HTTP 200 on
//     both /health/ready and /api/v1/status.
//  2. Without a writable volume at /var/lib/vigia/artifacts on a read_only
//     rootfs, api refuses to start (fail-fast outside development, CTO #79).
func TestProdAPIBootWithComposeConfig(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()

	repoRoot, err := filepath.Abs("../..")
	if err != nil {
		t.Fatalf("resolve repo root: %v", err)
	}

	dockerPath, err := exec.LookPath("docker")
	if err != nil {
		if os.Getenv("CI") != "" {
			t.Fatalf("docker CLI is required in CI: %v", err)
		}
		t.Skip("docker CLI not available in PATH")
	}

	net, err := network.New(ctx)
	if err != nil {
		t.Fatalf("create network: %v", err)
	}
	t.Cleanup(func() { _ = net.Remove(context.Background()) })

	const (
		pgSuperPass = "superpass0123456789abcdef0123456789abcdef"
		pgAppPass   = "apppass0123456789abcdef0123456789abcdef01"
		redisPass   = "redispass0123456789abcdef0123456789abcdef"
	)

	dbCtr, err := testcontainers.Run(ctx, pinnedTimescaleImage,
		network.WithNetwork([]string{"db"}, net),
		testcontainers.WithEnv(map[string]string{
			"POSTGRES_USER":         "vigia",
			"POSTGRES_DB":           "vigia",
			"POSTGRES_PASSWORD":     pgSuperPass,
			"TIMESCALEDB_TELEMETRY": "off",
		}),
		testcontainers.WithWaitStrategy(
			wait.ForLog("database system is ready to accept connections").WithOccurrence(2).WithStartupTimeout(120*time.Second),
		),
	)
	if dbCtr != nil {
		t.Cleanup(func() { _ = testcontainers.TerminateContainer(dbCtr) })
	}
	if err != nil {
		t.Fatalf("start db: %v", err)
	}

	redisCtr, err := testcontainers.Run(ctx, pinnedRedisImage,
		network.WithNetwork([]string{"redis"}, net),
		testcontainers.WithCmd("redis-server", "--requirepass", redisPass),
		testcontainers.WithWaitStrategy(wait.ForLog("Ready to accept connections").WithStartupTimeout(30*time.Second)),
	)
	if redisCtr != nil {
		t.Cleanup(func() { _ = testcontainers.TerminateContainer(redisCtr) })
	}
	if err != nil {
		t.Fatalf("start redis: %v", err)
	}

	// Populate an isolated Docker volume with test secret files so containers
	// with ReadonlyRootfs: true can mount /run/secrets read-only identically to
	// Docker Compose secrets.
	secVolName := fmt.Sprintf("vigia-test-secrets-%d", time.Now().UnixNano())
	t.Cleanup(func() {
		_ = exec.Command(dockerPath, "volume", "rm", "-f", secVolName).Run()
	})
	secretsData := map[string]string{
		"postgres_password":     pgSuperPass,
		"postgres_app_password": pgAppPass,
		"redis_password":        redisPass,
		"session_secret":        strings.Repeat("a", 64),
		"api_key_pepper":        strings.Repeat("b", 64),
		"encryption_key":        "k1:" + strings.Repeat("c", 64),
		"brevo_webhook_token":   strings.Repeat("d", 64),
	}
	var initParts []string
	for k, v := range secretsData {
		initParts = append(initParts, fmt.Sprintf("printf '%%s' '%s' > /sec/%s && chmod 0444 /sec/%s", v, k, k))
	}
	initSecretsCmd := exec.CommandContext(ctx, dockerPath, "run", "--rm",
		"-v", secVolName+":/sec",
		"alpine:3.24",
		"sh", "-c", strings.Join(initParts, " && "),
	)
	if out, sErr := initSecretsCmd.CombinedOutput(); sErr != nil {
		t.Fatalf("populate secrets volume: %v\n%s", sErr, string(out))
	}
	secretsMount := mount.Mount{
		Type:     mount.TypeVolume,
		Source:   secVolName,
		Target:   "/run/secrets",
		ReadOnly: true,
	}

	// Build the real runtime image via docker build (BuildKit supports --platform=$BUILDPLATFORM).
	imgTag := fmt.Sprintf("vigia-prod-boot-test:%d", time.Now().UnixNano())
	buildCmd := exec.CommandContext(ctx, dockerPath, "build", "--target", "runtime", "-t", imgTag, ".")
	buildCmd.Dir = repoRoot
	if out, bErr := buildCmd.CombinedOutput(); bErr != nil {
		t.Fatalf("docker build --target runtime failed: %v\n%s", bErr, string(out))
	}
	t.Cleanup(func() {
		_ = exec.Command(dockerPath, "rmi", "-f", imgTag).Run()
	})

	// Step 1: run migrate up with the real runtime image.
	migCtr, err := testcontainers.GenericContainer(ctx, testcontainers.GenericContainerRequest{
		ContainerRequest: testcontainers.ContainerRequest{
			Image:    imgTag,
			Cmd:      []string{"migrate", "up"},
			Networks: []string{net.Name},
			Env: map[string]string{
				"APP_ENV":                    "production",
				"DATABASE_URL":               "postgresql://vigia@db:5432/vigia?sslmode=disable",
				"DATABASE_PASSWORD_FILE":     "/run/secrets/postgres_password",
				"DATABASE_APP_PASSWORD_FILE": "/run/secrets/postgres_app_password",
			},
			HostConfigModifier: func(hc *container.HostConfig) {
				hc.ReadonlyRootfs = true
				hc.Mounts = []mount.Mount{secretsMount}
			},
			WaitingFor: wait.ForExit().WithExitTimeout(60 * time.Second),
		},
		Started: true,
	})
	if migCtr != nil {
		t.Cleanup(func() { _ = testcontainers.TerminateContainer(migCtr) })
	}
	if err != nil {
		t.Fatalf("run migrate container: %v", err)
	}
	migState, err := migCtr.State(ctx)
	if err != nil || migState.ExitCode != 0 {
		logs := readContainerLogs(ctx, migCtr)
		t.Fatalf("migrate failed (exit=%d err=%v):\n%s", migState.ExitCode, err, logs)
	}

	apiEnv := map[string]string{
		"APP_ENV":                  "production",
		"PORT":                     "8080",
		"ADMIN_PORT":               "9090",
		"APP_URL":                  "https://staging.vigia.example",
		"INGEST_PUBLIC_URL":        "https://staging.vigia.example",
		"CORS_ORIGINS":             "https://staging.vigia.example",
		"TRUSTED_PROXIES":          "172.16.0.0/12,10.0.0.0/8",
		"DATABASE_URL":             "postgresql://vigia_app@db:5432/vigia?sslmode=disable",
		"DATABASE_PASSWORD_FILE":   "/run/secrets/postgres_app_password",
		"REDIS_ADDR":               "redis:6379",
		"REDIS_PASSWORD_FILE":      "/run/secrets/redis_password",
		"SESSION_SECRET_FILE":      "/run/secrets/session_secret",
		"API_KEY_PEPPER_FILE":      "/run/secrets/api_key_pepper",
		"ENCRYPTION_KEY_FILE":      "/run/secrets/encryption_key",
		"EMAIL_PROVIDER":           "none",
		"EMAIL_EVENTS_PROVIDER":    "brevo",
		"BREVO_WEBHOOK_TOKEN_FILE": "/run/secrets/brevo_webhook_token",
		"TELEGRAM_PROVIDER":        "none",
		"WHATSAPP_PROVIDER":        "none",
		"ARTIFACT_STORE":           "disk",
	}

	// Step 2: boot api with read_only rootfs + anonymous volume at /var/lib/vigia/artifacts.
	// Docker copies ownership (65532:65532) from the image directory into the empty volume.
	t.Run("boots healthy with prod config, brevo token, none channels and writable artifacts volume", func(t *testing.T) {
		apiCtr, runErr := testcontainers.GenericContainer(ctx, testcontainers.GenericContainerRequest{
			ContainerRequest: testcontainers.ContainerRequest{
				Image:        imgTag,
				Cmd:          []string{"api"},
				Networks:     []string{net.Name},
				ExposedPorts: []string{"8080/tcp", "9090/tcp"},
				Env:          apiEnv,
				HostConfigModifier: func(hc *container.HostConfig) {
					hc.ReadonlyRootfs = true
					hc.Mounts = []mount.Mount{
						secretsMount,
						{
							Type:   mount.TypeVolume,
							Target: "/var/lib/vigia/artifacts",
						},
					}
				},
				WaitingFor: wait.ForHTTP("/health/ready").WithPort("9090/tcp").WithStartupTimeout(30 * time.Second),
			},
			Started: true,
		})
		if apiCtr != nil {
			t.Cleanup(func() { _ = testcontainers.TerminateContainer(apiCtr) })
		}
		if runErr != nil {
			t.Fatalf("start api container: %v\nlogs:\n%s", runErr, readContainerLogs(ctx, apiCtr))
		}

		host, err := apiCtr.Host(ctx)
		if err != nil {
			t.Fatalf("api host: %v", err)
		}
		apiPort, err := apiCtr.MappedPort(ctx, "8080/tcp")
		if err != nil {
			t.Fatalf("api port: %v", err)
		}
		httpClient := &http.Client{Timeout: 5 * time.Second}
		resp, err := httpClient.Get(fmt.Sprintf("http://%s:%s/api/v1/status", host, apiPort.Port()))
		if err != nil {
			t.Fatalf("GET /api/v1/status: %v", err)
		}
		defer func() { _ = resp.Body.Close() }()
		if resp.StatusCode != http.StatusOK {
			body, _ := io.ReadAll(resp.Body)
			t.Fatalf("GET /api/v1/status = HTTP %d (%s), want 200", resp.StatusCode, string(body))
		}
	})

	// Step 3: without a writable volume at /var/lib/vigia/artifacts on a read_only rootfs,
	// api MUST refuse to start in production (CTO #79).
	t.Run("refuses to start in production when artifacts dir is read-only", func(t *testing.T) {
		failCtr, runErr := testcontainers.GenericContainer(ctx, testcontainers.GenericContainerRequest{
			ContainerRequest: testcontainers.ContainerRequest{
				Image:    imgTag,
				Cmd:      []string{"api"},
				Networks: []string{net.Name},
				Env:      apiEnv,
				HostConfigModifier: func(hc *container.HostConfig) {
					hc.ReadonlyRootfs = true
					hc.Mounts = []mount.Mount{secretsMount}
				},
				WaitingFor: wait.ForExit().WithExitTimeout(20 * time.Second),
			},
			Started: true,
		})
		if failCtr != nil {
			t.Cleanup(func() { _ = testcontainers.TerminateContainer(failCtr) })
		}
		if runErr != nil {
			t.Fatalf("start failing api container: %v", runErr)
		}
		st, err := failCtr.State(ctx)
		if err != nil {
			t.Fatalf("inspect failing api state: %v", err)
		}
		if st.ExitCode == 0 {
			t.Fatalf("expected non-zero exit when /var/lib/vigia/artifacts is read-only, got exit 0")
		}
		logs := readContainerLogs(ctx, failCtr)
		if !strings.Contains(logs, "ARTIFACT_STORE") && !strings.Contains(logs, "disk objectstore") {
			t.Errorf("expected artifact store error in logs, got:\n%s", logs)
		}
	})
}

func readContainerLogs(ctx context.Context, ctr testcontainers.Container) string {
	if ctr == nil {
		return ""
	}
	rc, err := ctr.Logs(ctx)
	if err != nil {
		return fmt.Sprintf("<read logs error: %v>", err)
	}
	defer func() { _ = rc.Close() }()
	b, _ := io.ReadAll(rc)
	return string(b)
}
