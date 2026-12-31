package config

import (
	"bytes"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestSecretRedaction(t *testing.T) {
	s := Secret("super-secret-value")

	if got := s.String(); got != "[REDACTED]" {
		t.Fatalf("String() = %q, want [REDACTED]", got)
	}
	if got := s.GoString(); got != `"[REDACTED]"` {
		t.Fatalf("GoString() = %q, want redacted", got)
	}

	var buf bytes.Buffer
	logger := slog.New(slog.NewJSONHandler(&buf, nil))
	logger.Info("check", "secret", s)
	if strings.Contains(buf.String(), "super-secret-value") {
		t.Fatalf("secret leaked in slog output: %s", buf.String())
	}
	if s.Value() != "super-secret-value" {
		t.Fatalf("Value() did not return underlying secret")
	}
}

func TestLoadFromDefaultsAndSecretFile(t *testing.T) {
	dir := t.TempDir()
	dbPassFile := filepath.Join(dir, "pg_pass.txt")
	if err := os.WriteFile(dbPassFile, []byte("p@ss:word/123\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	env := stagingEnv(t, dir)
	env["PORT"] = "8081"
	env["ADMIN_PORT"] = "9091"
	env["LOG_LEVEL"] = "debug"
	env["DATABASE_PASSWORD_FILE"] = dbPassFile
	env["DATABASE_APP_PASSWORD_FILE"] = writeKey(t, dir, "pg_app_pass.txt", "app-pass-secret")
	env["CORS_ORIGINS"] = "http://127.0.0.1:5173, https://vigia.example.com"

	cfg, err := LoadFrom(func(k string) string { return env[k] })
	if err != nil {
		t.Fatalf("LoadFrom() error = %v", err)
	}

	if cfg.AppEnv != "staging" || cfg.Port != 8081 || cfg.AdminPort != 9091 || cfg.LogLevel != "debug" {
		t.Fatalf("unexpected cfg basics: %+v", cfg)
	}
	if cfg.DatabaseAppPassword.Value() != "app-pass-secret" || cfg.DatabaseAppPassword.String() != "[REDACTED]" {
		t.Fatalf("DatabaseAppPassword not loaded or not redacted")
	}
	if len(cfg.CORSOrigins) != 2 || cfg.CORSOrigins[1] != "https://vigia.example.com" {
		t.Fatalf("unexpected CORSOrigins: %v", cfg.CORSOrigins)
	}

	dsn, err := cfg.DatabaseDSN()
	if err != nil {
		t.Fatalf("DatabaseDSN() error = %v", err)
	}
	if !strings.Contains(dsn, "vigia:p%40ss%3Aword%2F123@127.0.0.1:5432/vigia") {
		t.Fatalf("DatabaseDSN() = %q, expected URL-encoded password", dsn)
	}
}

func TestLoadFromValidationErrors(t *testing.T) {
	tests := []struct {
		name string
		env  map[string]string
	}{
		{"invalid port", map[string]string{"PORT": "70000"}},
		{"non-numeric port", map[string]string{"PORT": "abc"}},
		{"invalid admin port", map[string]string{"ADMIN_PORT": "70000"}},
		{"non-numeric admin port", map[string]string{"ADMIN_PORT": "abc"}},
		{"admin port equals public port", map[string]string{"PORT": "8080", "ADMIN_PORT": "8080"}},
		{"public port equals default admin port", map[string]string{"PORT": "9090"}},
		{"invalid env", map[string]string{"APP_ENV": "invalid"}},
		{"invalid log level", map[string]string{"LOG_LEVEL": "verbose"}},
		{"invalid database url", map[string]string{"DATABASE_URL": "http://localhost:5432"}},
		{"missing secret file", map[string]string{"REDIS_PASSWORD_FILE": "/does/not/exist.txt"}},
		{"wildcard cors", map[string]string{"CORS_ORIGINS": "*"}},
		{"cors origin with path", map[string]string{"CORS_ORIGINS": "https://app.example.com/login"}},
		{"cors origin with trailing slash", map[string]string{"CORS_ORIGINS": "https://app.example.com/"}},
		{"cors origin bad scheme", map[string]string{"CORS_ORIGINS": "ftp://app.example.com"}},
		{"invalid api body limit", map[string]string{"API_MAX_BODY_BYTES": "0"}},
		{"db max conns too low", map[string]string{"DATABASE_MAX_CONNS": "0"}},
		{"db max conns too high", map[string]string{"DATABASE_MAX_CONNS": "101"}},
		{"db max conns non-numeric", map[string]string{"DATABASE_MAX_CONNS": "abc"}},
		{"db statement timeout too short", map[string]string{"DATABASE_STATEMENT_TIMEOUT": "500ms"}},
		{"db statement timeout too long", map[string]string{"DATABASE_STATEMENT_TIMEOUT": "10m"}},
		{"db statement timeout invalid", map[string]string{"DATABASE_STATEMENT_TIMEOUT": "ten-seconds"}},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if _, err := LoadFrom(func(k string) string { return tt.env[k] }); err == nil {
				t.Fatalf("expected error for %s, got nil", tt.name)
			}
		})
	}
}

// writeKey writes a secret file with the given content and returns its path.
func writeKey(t *testing.T, dir, name, value string) string {
	t.Helper()
	p := filepath.Join(dir, name)
	if err := os.WriteFile(p, []byte(value), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

// stagingEnv returns a minimal valid environment for APP_ENV=staging.
func stagingEnv(t *testing.T, dir string) map[string]string {
	t.Helper()
	key := strings.Repeat("a", 64)
	return map[string]string{
		"APP_ENV":             "staging",
		"DATABASE_URL":        "postgresql://vigia@127.0.0.1:5432/vigia?sslmode=disable",
		"REDIS_ADDR":          "127.0.0.1:6379",
		"SESSION_SECRET_FILE": writeKey(t, dir, "session.txt", key),
		"API_KEY_PEPPER_FILE": writeKey(t, dir, "pepper.txt", key),
		"ENCRYPTION_KEY_FILE": writeKey(t, dir, "enc.txt", "k1:"+key),
	}
}

func TestLoadFromDevelopmentAllowsMissingDependencies(t *testing.T) {
	cfg, err := LoadFrom(func(string) string { return "" })
	if err != nil {
		t.Fatalf("development defaults should load, got %v", err)
	}
	if !cfg.IsDevelopment() || cfg.APIMaxBodyBytes != 256<<10 ||
		cfg.DatabaseMaxConns != DefaultDatabaseMaxConns ||
		cfg.DatabaseStatementTimeout != DefaultDatabaseStatementTimeout {
		t.Fatalf("unexpected defaults: %+v", cfg)
	}

	custom, err := LoadFrom(func(k string) string {
		switch k {
		case "DATABASE_MAX_CONNS":
			return "50"
		case "DATABASE_STATEMENT_TIMEOUT":
			return "45s"
		default:
			return ""
		}
	})
	if err != nil {
		t.Fatalf("custom db pool config failed: %v", err)
	}
	if custom.DatabaseMaxConns != 50 || custom.DatabaseStatementTimeout != 45*time.Second {
		t.Fatalf("unexpected custom db pool config: max=%d timeout=%s", custom.DatabaseMaxConns, custom.DatabaseStatementTimeout)
	}
}

func TestLoadFromFailFastOutsideDevelopment(t *testing.T) {
	dir := t.TempDir()

	for _, key := range []string{"DATABASE_URL", "REDIS_ADDR", "SESSION_SECRET_FILE", "API_KEY_PEPPER_FILE", "ENCRYPTION_KEY_FILE"} {
		t.Run("missing "+key, func(t *testing.T) {
			env := stagingEnv(t, dir)
			delete(env, key)
			_, err := LoadFrom(func(k string) string { return env[k] })
			if err == nil || !strings.Contains(err.Error(), key) {
				t.Fatalf("expected error naming %s, got %v", key, err)
			}
		})
	}

	t.Run("short key rejected", func(t *testing.T) {
		env := stagingEnv(t, dir)
		env["API_KEY_PEPPER_FILE"] = writeKey(t, dir, "short.txt", "too-short")
		_, err := LoadFrom(func(k string) string { return env[k] })
		if err == nil || !strings.Contains(err.Error(), "API_KEY_PEPPER_FILE") {
			t.Fatalf("expected short key error, got %v", err)
		}
		if strings.Contains(err.Error(), "too-short") {
			t.Fatalf("error leaked the secret value: %v", err)
		}
	})

	t.Run("production requires https", func(t *testing.T) {
		env := stagingEnv(t, dir)
		env["APP_ENV"] = "production"
		env["APP_URL"] = "https://vigia.example.com"
		env["CORS_ORIGINS"] = "http://vigia.example.com"
		if _, err := LoadFrom(func(k string) string { return env[k] }); err == nil {
			t.Fatal("expected error for http CORS origin in production")
		}

		env["CORS_ORIGINS"] = "https://vigia.example.com"
		env["APP_URL"] = "http://vigia.example.com"
		if _, err := LoadFrom(func(k string) string { return env[k] }); err == nil {
			t.Fatal("expected error for http APP_URL in production")
		}

		env["APP_URL"] = "https://vigia.example.com"
		if _, err := LoadFrom(func(k string) string { return env[k] }); err != nil {
			t.Fatalf("valid production config rejected: %v", err)
		}
	})
}

func TestShutdownTimings(t *testing.T) {
	env := func(m map[string]string) func(string) string {
		return func(k string) string { return m[k] }
	}

	dev, err := LoadFrom(env(map[string]string{}))
	if err != nil {
		t.Fatalf("dev defaults: %v", err)
	}
	if dev.ShutdownDrainDelay != 0 || dev.APIShutdownTimeout != 10*time.Second {
		t.Fatalf("dev drain=%s timeout=%s, want 0 and 10s", dev.ShutdownDrainDelay, dev.APIShutdownTimeout)
	}

	custom, err := LoadFrom(env(map[string]string{"SHUTDOWN_DRAIN_DELAY": "2s", "API_SHUTDOWN_TIMEOUT": "8s"}))
	if err != nil {
		t.Fatalf("custom: %v", err)
	}
	if custom.ShutdownDrainDelay != 2*time.Second || custom.APIShutdownTimeout != 8*time.Second {
		t.Fatalf("custom drain=%s timeout=%s", custom.ShutdownDrainDelay, custom.APIShutdownTimeout)
	}

	for name, m := range map[string]map[string]string{
		"negative drain":        {"SHUTDOWN_DRAIN_DELAY": "-1s"},
		"zero timeout":          {"API_SHUTDOWN_TIMEOUT": "0s"},
		"over the grace budget": {"SHUTDOWN_DRAIN_DELAY": "5s", "API_SHUTDOWN_TIMEOUT": "10s"},
	} {
		if _, err := LoadFrom(env(m)); err == nil {
			t.Errorf("%s: expected an error", name)
		}
	}
}

func TestReadPepperFile(t *testing.T) {
	a, b, c := strings.Repeat("a", 32), strings.Repeat("b", 32), strings.Repeat("c", 32)
	for name, tc := range map[string]struct {
		content, active, secondary, wantErr string
	}{
		"one":            {a + "\n", a, "", ""},
		"two":            {a + "\r\n" + b + "\n", a, b, ""},
		"blank between":  {a + "\n\n" + b, a, b, ""},
		"three":          {a + "\n" + b + "\n" + c, "", "", "at most two lines"},
		"same twice":     {a + "\n" + a, "", "", "twice"},
		"short previous": {a + "\nshort", "", "", "at least"},
		"only spaces":    {"  \n ", "", "", "empty"},
	} {
		t.Run(name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "pepper")
			if err := os.WriteFile(path, []byte(tc.content), 0o600); err != nil {
				t.Fatal(err)
			}
			active, secondary, err := ReadPepperFile(func(string) string { return path })
			if tc.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tc.wantErr) || strings.Contains(err.Error(), a) {
					t.Fatalf("err = %v, want %q and no secret", err, tc.wantErr)
				}
				return
			}
			if err != nil || active.Value() != tc.active || secondary.Value() != tc.secondary {
				t.Fatalf("got %d and %d characters, err %v", len(active.Value()), len(secondary.Value()), err)
			}
		})
	}
}
