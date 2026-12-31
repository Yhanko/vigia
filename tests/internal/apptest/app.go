//go:build integration

// Package apptest runs the real vigia binary against real PostgreSQL and Redis
// containers, for tests that must see what a customer or an outage sees.
package apptest

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/redis/go-redis/v9"
	"github.com/testcontainers/testcontainers-go"
	"github.com/testcontainers/testcontainers-go/wait"

	"github.com/Yhanko/vigia/internal/modules/identity/password"
	"github.com/Yhanko/vigia/internal/modules/identity/session"
	"github.com/Yhanko/vigia/internal/platform/database"
	"github.com/Yhanko/vigia/tests/internal/platformtest"
)

// App is one installation of Vigia. Its processes reach PostgreSQL and Redis
// through links that a test can cut.
type App struct {
	Admin    *pgxpool.Pool
	Postgres *Link
	Redis    *Link
	URL      string // public address of the API
	Secrets  string // directory of the secret files, by variable name
	Objects  string // directory of the artifact store
	bin      string
	env      []string
	adminEnv []string
	ctx      context.Context
	requests atomic.Uint32
	counters *redis.Client
}

// Start prepares the databases and the binary. No process runs yet.
func Start(t *testing.T) *App {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Minute)
	t.Cleanup(cancel)
	a := &App{ctx: ctx, bin: filepath.Join(t.TempDir(), "vigia")}

	built := make(chan error, 1)
	go func() {
		out, err := exec.CommandContext(ctx, "go", "build", "-o", a.bin, "github.com/Yhanko/vigia/cmd/vigia").CombinedOutput()
		if err != nil {
			err = fmt.Errorf("%w: %s", err, out)
		}
		built <- err
	}()

	adminPass, appPass := platformtest.RandomHex(t, 16), platformtest.RandomHex(t, 16)
	pg, err := testcontainers.Run(ctx, platformtest.TimescaleImage,
		testcontainers.WithEnv(map[string]string{
			"POSTGRES_USER": "vigia", "POSTGRES_PASSWORD": adminPass, "POSTGRES_DB": "vigia",
			"POSTGRES_INITDB_ARGS": "--nosync --set fsync=off", "NO_TS_TUNE": "true",
		}),
		testcontainers.WithExposedPorts("5432/tcp"),
		testcontainers.WithWaitStrategyAndDeadline(2*time.Minute,
			wait.ForLog("database system is ready to accept connections").WithOccurrence(2).WithStartupTimeout(2*time.Minute),
			wait.ForListeningPort("5432/tcp").WithStartupTimeout(2*time.Minute)),
	)
	if err != nil {
		t.Fatalf("start timescaledb: %v", err)
	}
	t.Cleanup(func() { _ = testcontainers.TerminateContainer(pg) })
	rds, err := testcontainers.Run(ctx, platformtest.RedisImage,
		testcontainers.WithExposedPorts("6379/tcp"),
		testcontainers.WithWaitStrategy(wait.ForLog("Ready to accept connections").WithStartupTimeout(45*time.Second)),
	)
	if err != nil {
		t.Fatalf("start redis: %v", err)
	}
	t.Cleanup(func() { _ = testcontainers.TerminateContainer(rds) })
	pgAddr, err := pg.PortEndpoint(ctx, "5432/tcp", "")
	if err != nil {
		t.Fatal(err)
	}
	redisAddr, err := rds.PortEndpoint(ctx, "6379/tcp", "")
	if err != nil {
		t.Fatal(err)
	}
	a.Postgres, a.Redis = newLink(t, pgAddr), newLink(t, redisAddr)
	a.counters = redis.NewClient(&redis.Options{Addr: redisAddr})
	t.Cleanup(func() { _ = a.counters.Close() })

	secrets := t.TempDir()
	a.Secrets, a.Objects = secrets, t.TempDir()
	secret := func(name, value string) string {
		file := filepath.Join(secrets, name)
		if err := os.WriteFile(file, []byte(value), 0o600); err != nil {
			t.Fatal(err)
		}
		return name + "_FILE=" + file
	}

	port := freePort(t)
	a.URL = "http://127.0.0.1:" + port
	a.env = append(os.Environ(),
		"APP_ENV=development", "TRUSTED_PROXIES=127.0.0.0/8", "LOG_LEVEL=warn", "PORT="+port, "APP_URL="+a.URL,
		"REDIS_ADDR="+a.Redis.Addr, "DATABASE_MAX_CONNS=8",
		"SHUTDOWN_DRAIN_DELAY=0s", "API_SHUTDOWN_TIMEOUT=2s", "WORKER_SHUTDOWN_TIMEOUT=2s",
		secret("SESSION_SECRET", platformtest.RandomHex(t, 32)), secret("API_KEY_PEPPER", platformtest.RandomHex(t, 32)),
		secret("ENCRYPTION_KEY", "k1:"+platformtest.RandomHex(t, 32)),
		"SMTP_URL=smtp://127.0.0.1:1", "ARTIFACT_DISK_DIR="+a.Objects,
		"DATABASE_URL=postgresql://vigia_app@"+a.Postgres.Addr+"/vigia?sslmode=disable",
		secret("DATABASE_PASSWORD", appPass),
	)

	if err := <-built; err != nil {
		t.Fatalf("build vigia: %v", err)
	}
	adminFile := filepath.Join(secrets, "admin")
	if err := os.WriteFile(adminFile, []byte(adminPass), 0o600); err != nil {
		t.Fatal(err)
	}
	adminSecret := "DATABASE_PASSWORD_FILE=" + adminFile
	a.adminEnv = append(append([]string{}, a.env...), "DATABASE_URL=postgresql://vigia@"+pgAddr+"/vigia?sslmode=disable",
		secret("DATABASE_APP_PASSWORD", appPass), adminSecret)
	if out, err := a.Command("migrate", "up"); err != nil {
		t.Fatalf("vigia migrate up: %v\n%s", err, out)
	}
	a.Admin, err = database.NewPool(ctx, fmt.Sprintf("postgres://vigia:%s@%s/vigia?sslmode=disable", adminPass, pgAddr),
		database.PoolOptions{MaxConns: 4, StatementTimeout: 30 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(a.Admin.Close)
	return a
}

// Command runs a maintenance command as the database owner and returns what it
// printed.
func (a *App) Command(args ...string) (string, error) {
	cmd := exec.CommandContext(a.ctx, a.bin, args...)
	cmd.Env = a.adminEnv
	out, err := cmd.CombinedOutput()
	return string(out), err
}

// Process is a running role of the binary.
type Process struct {
	Admin string // address of /health and /metrics
	cmd   *exec.Cmd
	done  chan struct{}
}

// Running tells whether the process is still alive.
func (p *Process) Running() bool {
	select {
	case <-p.done:
		return false
	default:
		return true
	}
}

// Run starts a role ("api", "worker", ...) and waits until it is ready. The
// variables in env replace those of the installation.
func (a *App) Run(t *testing.T, role string, env ...string) *Process {
	t.Helper()
	p := &Process{Admin: "http://127.0.0.1:" + freePort(t), done: make(chan struct{})}
	p.cmd = exec.CommandContext(a.ctx, a.bin, role)
	p.cmd.Env = append(append(append([]string{}, a.env...), "ADMIN_PORT="+p.Admin[len("http://127.0.0.1:"):]), env...)
	var logs bytes.Buffer
	p.cmd.Stdout, p.cmd.Stderr = &logs, &logs
	if err := p.cmd.Start(); err != nil {
		t.Fatal(err)
	}
	go func() { _ = p.cmd.Wait(); close(p.done) }()
	t.Cleanup(func() {
		p.Stop()
		if t.Failed() {
			t.Logf("last output of %s:\n%s", role, tail(logs.Bytes(), 6000))
		}
	})
	platformtest.Eventually(t, 40*time.Second, role+" ready", func() bool { return !p.Running() || Status(p.Admin+"/health/ready") == 200 })
	if !p.Running() {
		t.Fatalf("%s did not start:\n%s", role, tail(logs.Bytes(), 6000))
	}
	return p
}

// Stop ends the process as a deploy does, and waits for it.
func (p *Process) Stop() {
	_ = p.cmd.Process.Signal(syscall.SIGTERM)
	select {
	case <-p.done:
	case <-time.After(15 * time.Second):
		_ = p.cmd.Process.Kill()
		<-p.done
	}
}

// Kill ends the process without any warning, as a crash does.
func (p *Process) Kill() {
	_ = p.cmd.Process.Kill()
	<-p.done
}

func tail(b []byte, n int) []byte { return b[max(0, len(b)-n):] }

func freePort(t *testing.T) string {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = l.Close() }()
	return strconv.Itoa(l.Addr().(*net.TCPAddr).Port)
}

var probe = &http.Client{Timeout: 5 * time.Second}

// Status is the HTTP status of a GET, or 0 when there is no answer.
func Status(url string) int {
	resp, err := probe.Get(url)
	if err != nil {
		return 0
	}
	_, _ = io.Copy(io.Discard, resp.Body)
	_ = resp.Body.Close()
	return resp.StatusCode
}

// Client is a browser signed in as one user.
type Client struct {
	UserID string
	// From is the address the requests come from. When it is empty, each comes
	// from another one, and no request limit hides what a test wants to see.
	From string
	app  *App
	http *http.Client
	csrf string
}

// Anonymous returns a client without a session.
func (a *App) Anonymous() *Client {
	jar, _ := cookiejar.New(nil)
	return &Client{app: a, http: &http.Client{Jar: jar, Timeout: 30 * time.Second}}
}

// NewOrg creates an active organization, on the beta plan.
func (a *App) NewOrg(t *testing.T, slug string) string {
	t.Helper()
	id := uuid.NewString()
	if _, err := a.Admin.Exec(a.ctx, `INSERT INTO organizations (id, name, slug, status) VALUES ($1, $2, $2, 'active')`, id, slug); err != nil {
		t.Fatal(err)
	}
	return id
}

// NewUser creates a user with a role in the organization and signs in.
func (a *App) NewUser(t *testing.T, orgID, role string) *Client {
	t.Helper()
	hasher, err := password.NewHasher(password.Options{})
	if err != nil {
		t.Fatal(err)
	}
	secret := platformtest.RandomHex(t, 12)
	hash, err := hasher.Hash(a.ctx, secret)
	if err != nil {
		t.Fatal(err)
	}
	c := a.Anonymous()
	c.UserID = uuid.NewString()
	email := role + "-" + c.UserID[:8] + "@example.com"
	if _, err := a.Admin.Exec(a.ctx, `INSERT INTO users (id, email, name, password_hash, status, email_verified_at)
		VALUES ($1, $2, $3, $4, 'active', now())`, c.UserID, email, role, hash); err != nil {
		t.Fatal(err)
	}
	if _, err := a.Admin.Exec(a.ctx, `INSERT INTO memberships (id, organization_id, user_id, role, status)
		VALUES ($1, $2, $3, $4, 'active')`, uuid.New(), orgID, c.UserID, role); err != nil {
		t.Fatal(err)
	}
	status, body := c.Do(t, "POST", "/auth/login", map[string]any{"email": email, "password": secret})
	var signedIn struct {
		CSRFToken string `json:"csrfToken"`
	}
	if err := json.Unmarshal(body, &signedIn); err != nil || status != 200 || signedIn.CSRFToken == "" {
		t.Fatalf("sign in: %d %s", status, body)
	}
	c.csrf = signedIn.CSRFToken
	return c
}

// WithoutCSRF is the same session, without the token that only the page has.
func (c *Client) WithoutCSRF() *Client {
	forged := *c
	forged.csrf = ""
	return &forged
}

func (a *App) forgetSessionLimits(t *testing.T) {
	t.Helper()
	keys, err := a.counters.Keys(a.ctx, "*api:session:*").Result()
	if err == nil && len(keys) > 0 {
		err = a.counters.Del(a.ctx, keys...).Err()
	}
	if err != nil {
		t.Fatal(err)
	}
}

// Do sends a request to a path below /api/v1. A nil body sends none.
func (c *Client) Do(t *testing.T, method, path string, body any) (int, []byte) {
	t.Helper()
	var payload io.Reader
	if body != nil {
		raw, err := json.Marshal(body)
		if err != nil {
			t.Fatal(err)
		}
		payload = bytes.NewReader(raw)
	}
	req, err := http.NewRequestWithContext(c.app.ctx, method, c.app.URL+"/api/v1"+path, payload)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Origin", c.app.URL)
	from := c.From
	if from == "" {
		n := c.app.requests.Add(1)
		from = fmt.Sprintf("198.18.%d.%d", n>>8&0xff, n&0xff)
		if n%100 == 0 {
			c.app.forgetSessionLimits(t)
		}
	}
	req.Header.Set("X-Forwarded-For", from)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if c.csrf != "" {
		req.Header.Set("X-CSRF-Token", c.csrf)
	}
	resp, err := c.http.Do(req)
	if err != nil {
		t.Fatalf("%s %s: %v", method, path, err)
	}
	defer func() { _ = resp.Body.Close() }()
	raw, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("%s %s: %v", method, path, err)
	}
	return resp.StatusCode, raw
}

// UseCSRF replaces the token of the page, after the API returned another.
func (c *Client) UseCSRF(token string) { c.csrf = token }

// SetSessionCookie replaces the session by any value.
func (c *Client) SetSessionCookie(t *testing.T, value string) {
	t.Helper()
	u, err := url.Parse(c.app.URL)
	if err != nil {
		t.Fatal(err)
	}
	c.http.Jar.SetCookies(u, []*http.Cookie{{Name: session.CookieNameDev, Value: value, Path: "/"}})
}
