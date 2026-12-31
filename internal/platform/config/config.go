// Package config reads and validates application configuration from environment
// variables and secret files (*_FILE). Secret values are wrapped in Secret so
// they are never accidentally printed or logged.
package config

import (
	"fmt"
	"log/slog"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/Yhanko/vigia/internal/platform/features"
)

// Database pool defaults and bounds (README §13.9, TASKS 1.1).
const (
	DefaultDatabaseMaxConns         int32 = 20
	MinDatabaseMaxConns             int32 = 1
	MaxDatabaseMaxConns             int32 = 100
	DefaultDatabaseStatementTimeout       = 10 * time.Second
	MinDatabaseStatementTimeout           = 1 * time.Second
	MaxDatabaseStatementTimeout           = 5 * time.Minute
)

// Graceful shutdown of the api (README §22). compose.yaml gives the api a
// 15 s stop_grace_period; the drain window plus the request timeout must end
// before Docker sends SIGKILL, with a 2 s margin for the admin listener.
const (
	defaultShutdownDrainDelay = 3 * time.Second
	maxAPIShutdownBudget      = 13 * time.Second
)

// Secret holds a sensitive string value that redacts itself when formatted or logged.
type Secret string

// String implements fmt.Stringer and always redacts the secret.
func (Secret) String() string { return "[REDACTED]" }

// GoString implements fmt.GoStringer and always redacts the secret.
func (Secret) GoString() string { return `"[REDACTED]"` }

// LogValue implements slog.LogValuer and always redacts the secret.
func (Secret) LogValue() slog.Value { return slog.StringValue("[REDACTED]") }

// Value returns the raw secret value. Use only at the boundary where the secret is required.
func (s Secret) Value() string { return string(s) }

// IsEmpty reports whether the secret is unset.
func (s Secret) IsEmpty() bool { return len(s) == 0 }

// Config holds the validated runtime configuration for a Vigia process.
type Config struct {
	AppEnv    string
	Port      int
	AdminPort int
	AppURL    string
	LogLevel  string

	DatabaseURL              string
	DatabasePassword         Secret
	DatabaseAppPassword      Secret
	DatabaseMaxConns         int32
	DatabaseStatementTimeout time.Duration

	RedisAddr     string
	RedisPassword Secret

	SessionSecret Secret
	// APIKeyPepper is the first line of API_KEY_PEPPER_FILE. The second, if there
	// is one, is still accepted while the pepper is being replaced (ADR-005).
	APIKeyPepper          Secret
	APIKeyPepperSecondary Secret
	EncryptionKey         Secret

	CORSOrigins    []string
	TrustedProxies []netip.Prefix

	// APIMaxBodyBytes caps request bodies on the product API. Ingestion endpoints
	// apply their own limit (IngestMaxPayloadBytes) on their route group.
	APIMaxBodyBytes       int64
	IngestMaxPayloadBytes int64
	IngestMaxBatchItems   int
	// OTLPMaxBatchItems limits the logs or spans of one OTLP request (ADR-006 §3.3).
	OTLPMaxBatchItems int
	QueryMaxRangeDays int

	EmailProvider            string
	EmailEventsProvider      string
	TelegramProvider         string
	WhatsAppProvider         string
	ArtifactStore            string
	MFARequiredForPrivileged bool
	WorkerShutdownTimeout    time.Duration
	// APIShutdownTimeout bounds in-flight HTTP requests after the listeners
	// stop accepting; ShutdownDrainDelay is the readiness-503 window before
	// that (README §22). Their sum must stay below the container's
	// stop_grace_period (15 s for the api in compose.yaml).
	APIShutdownTimeout         time.Duration
	ShutdownDrainDelay         time.Duration
	IngestPublicURL            string
	IngestAdvertiseUnsupported bool
	// Features says which risky parts are turned off (FEATURES_DISABLED).
	Features        features.Set
	VAPIDPublicKey  string
	VAPIDPrivateKey Secret
	VAPIDSubject    string
}

// Load reads configuration from environment variables (and *_FILE secret paths)
// and fails fast if any value is invalid.
func Load() (Config, error) {
	return LoadFrom(os.Getenv)
}

// LoadDatabaseOnly reads only the subset of configuration required by database
// maintenance subcommands (`migrate`, `db ensure-roles`), so least-privilege
// containers never need Redis, session, pepper or encryption secrets in
// staging/production (CTO #78).
func LoadDatabaseOnly() (Config, error) {
	return LoadDatabaseOnlyFrom(os.Getenv)
}

// LoadDatabaseOnlyFrom loads database-only configuration using getenv.
func LoadDatabaseOnlyFrom(getenv func(string) string) (Config, error) {
	cfg := Config{
		AppEnv:   "development",
		LogLevel: "info",
	}
	if v := strings.TrimSpace(getenv("APP_ENV")); v != "" {
		switch v {
		case "development", "staging", "production":
			cfg.AppEnv = v
		default:
			return Config{}, fmt.Errorf("invalid APP_ENV %q: must be development, staging, or production", v)
		}
	}
	if v := strings.ToLower(strings.TrimSpace(getenv("LOG_LEVEL"))); v != "" {
		switch v {
		case "debug", "info", "warn", "error":
			cfg.LogLevel = v
		default:
			return Config{}, fmt.Errorf("invalid LOG_LEVEL %q: must be debug, info, warn, or error", v)
		}
	}
	if v := strings.TrimSpace(getenv("DATABASE_URL")); v != "" {
		u, err := url.Parse(v)
		if err != nil || (u.Scheme != "postgres" && u.Scheme != "postgresql") || u.Host == "" {
			return Config{}, fmt.Errorf("invalid DATABASE_URL: must be a valid postgres(ql) URL")
		}
		cfg.DatabaseURL = v
	}
	var err error
	if cfg.DatabasePassword, err = readSecretFile(getenv, "DATABASE_PASSWORD_FILE"); err != nil {
		return Config{}, err
	}
	if cfg.DatabaseAppPassword, err = readSecretFile(getenv, "DATABASE_APP_PASSWORD_FILE"); err != nil {
		return Config{}, err
	}
	if !cfg.IsDevelopment() && cfg.DatabaseURL == "" {
		return Config{}, fmt.Errorf("APP_ENV=%s requires: DATABASE_URL", cfg.AppEnv)
	}
	return cfg, nil
}

// LoadFrom loads configuration using the supplied lookup function (useful for tests).
func LoadFrom(getenv func(string) string) (Config, error) {
	cfg := Config{
		AppEnv:                     "development",
		Port:                       8080,
		AdminPort:                  9090,
		AppURL:                     "http://127.0.0.1:8080",
		LogLevel:                   "info",
		DatabaseMaxConns:           DefaultDatabaseMaxConns,
		DatabaseStatementTimeout:   DefaultDatabaseStatementTimeout,
		CORSOrigins:                []string{"http://127.0.0.1:5173"},
		APIMaxBodyBytes:            256 << 10, // 256 KiB
		IngestMaxPayloadBytes:      1 << 20,   // 1 MiB
		IngestMaxBatchItems:        500,
		OTLPMaxBatchItems:          2000,
		QueryMaxRangeDays:          31,
		EmailProvider:              "smtp",
		EmailEventsProvider:        "none",
		TelegramProvider:           "none",
		WhatsAppProvider:           "none",
		ArtifactStore:              "disk",
		WorkerShutdownTimeout:      30 * time.Second,
		APIShutdownTimeout:         10 * time.Second,
		ShutdownDrainDelay:         0,
		IngestAdvertiseUnsupported: true,
	}

	if v := strings.TrimSpace(getenv("APP_ENV")); v != "" {
		switch v {
		case "development", "staging", "production":
			cfg.AppEnv = v
		default:
			return Config{}, fmt.Errorf("invalid APP_ENV %q: must be development, staging, or production", v)
		}
	}

	if v := strings.TrimSpace(getenv("PORT")); v != "" {
		p, err := strconv.Atoi(v)
		if err != nil || p < 1 || p > 65535 {
			return Config{}, fmt.Errorf("invalid PORT %q: must be an integer between 1 and 65535", v)
		}
		cfg.Port = p
	}

	if v := strings.TrimSpace(getenv("ADMIN_PORT")); v != "" {
		p, err := strconv.Atoi(v)
		if err != nil || p < 1 || p > 65535 {
			return Config{}, fmt.Errorf("invalid ADMIN_PORT %q: must be an integer between 1 and 65535", v)
		}
		cfg.AdminPort = p
	}
	if cfg.AdminPort == cfg.Port {
		return Config{}, fmt.Errorf("ADMIN_PORT (%d) must differ from PORT (%d)", cfg.AdminPort, cfg.Port)
	}

	if v := strings.TrimSpace(getenv("APP_URL")); v != "" {
		u, err := url.Parse(v)
		if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
			return Config{}, fmt.Errorf("invalid APP_URL %q: must be a valid http(s) URL", v)
		}
		cfg.AppURL = v
	}

	if v := strings.ToLower(strings.TrimSpace(getenv("LOG_LEVEL"))); v != "" {
		switch v {
		case "debug", "info", "warn", "error":
			cfg.LogLevel = v
		default:
			return Config{}, fmt.Errorf("invalid LOG_LEVEL %q: must be debug, info, warn, or error", v)
		}
	}

	if v := strings.TrimSpace(getenv("DATABASE_URL")); v != "" {
		u, err := url.Parse(v)
		if err != nil || (u.Scheme != "postgres" && u.Scheme != "postgresql") || u.Host == "" {
			return Config{}, fmt.Errorf("invalid DATABASE_URL: must be a valid postgres(ql) URL")
		}
		cfg.DatabaseURL = v
	}

	var err error
	if cfg.DatabasePassword, err = readSecretFile(getenv, "DATABASE_PASSWORD_FILE"); err != nil {
		return Config{}, err
	}
	if cfg.DatabaseAppPassword, err = readSecretFile(getenv, "DATABASE_APP_PASSWORD_FILE"); err != nil {
		return Config{}, err
	}

	if v := strings.TrimSpace(getenv("DATABASE_MAX_CONNS")); v != "" {
		n, err := strconv.ParseInt(v, 10, 32)
		if err != nil || n < int64(MinDatabaseMaxConns) || n > int64(MaxDatabaseMaxConns) {
			return Config{}, fmt.Errorf("invalid DATABASE_MAX_CONNS %q: must be between %d and %d", v, MinDatabaseMaxConns, MaxDatabaseMaxConns)
		}
		cfg.DatabaseMaxConns = int32(n)
	}

	if v := strings.TrimSpace(getenv("DATABASE_STATEMENT_TIMEOUT")); v != "" {
		d, err := time.ParseDuration(v)
		if err != nil || d < MinDatabaseStatementTimeout || d > MaxDatabaseStatementTimeout {
			return Config{}, fmt.Errorf("invalid DATABASE_STATEMENT_TIMEOUT %q: must be a duration between %s and %s", v, MinDatabaseStatementTimeout, MaxDatabaseStatementTimeout)
		}
		cfg.DatabaseStatementTimeout = d
	}

	cfg.RedisAddr = strings.TrimSpace(getenv("REDIS_ADDR"))
	if cfg.RedisPassword, err = readSecretFile(getenv, "REDIS_PASSWORD_FILE"); err != nil {
		return Config{}, err
	}

	if cfg.SessionSecret, err = readSecretFile(getenv, "SESSION_SECRET_FILE"); err != nil {
		return Config{}, err
	}
	if cfg.APIKeyPepper, cfg.APIKeyPepperSecondary, err = ReadPepperFile(getenv); err != nil {
		return Config{}, err
	}
	if cfg.EncryptionKey, err = ReadSecretFile(getenv, "ENCRYPTION_KEY_FILE"); err != nil {
		return Config{}, err
	}

	if v := strings.TrimSpace(getenv("CORS_ORIGINS")); v != "" {
		parts := strings.Split(v, ",")
		origins := make([]string, 0, len(parts))
		for _, p := range parts {
			p = strings.TrimSpace(p)
			if p != "" {
				origins = append(origins, p)
			}
		}
		cfg.CORSOrigins = origins
	}
	for _, o := range cfg.CORSOrigins {
		if err := validateOrigin(o); err != nil {
			return Config{}, err
		}
	}

	if v := strings.TrimSpace(getenv("TRUSTED_PROXIES")); v != "" {
		parts := strings.Split(v, ",")
		proxies := make([]netip.Prefix, 0, len(parts))
		for _, p := range parts {
			p = strings.TrimSpace(p)
			if p == "" {
				continue
			}
			prefix, err := netip.ParsePrefix(p)
			if err != nil {
				return Config{}, fmt.Errorf("invalid TRUSTED_PROXIES CIDR %q: %w", p, err)
			}
			proxies = append(proxies, prefix)
		}
		cfg.TrustedProxies = proxies
	}

	if v := strings.TrimSpace(getenv("API_MAX_BODY_BYTES")); v != "" {
		n, err := strconv.ParseInt(v, 10, 64)
		if err != nil || n <= 0 {
			return Config{}, fmt.Errorf("invalid API_MAX_BODY_BYTES %q: must be a positive integer", v)
		}
		cfg.APIMaxBodyBytes = n
	}

	if v := strings.TrimSpace(getenv("INGEST_MAX_PAYLOAD_BYTES")); v != "" {
		n, err := strconv.ParseInt(v, 10, 64)
		if err != nil || n <= 0 {
			return Config{}, fmt.Errorf("invalid INGEST_MAX_PAYLOAD_BYTES %q: must be a positive integer", v)
		}
		cfg.IngestMaxPayloadBytes = n
	}

	if v := strings.TrimSpace(getenv("INGEST_MAX_BATCH_ITEMS")); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n <= 0 {
			return Config{}, fmt.Errorf("invalid INGEST_MAX_BATCH_ITEMS %q: must be a positive integer", v)
		}
		cfg.IngestMaxBatchItems = n
	}

	if v := strings.TrimSpace(getenv("OTLP_MAX_BATCH_ITEMS")); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 1 || n > 10_000 {
			return Config{}, fmt.Errorf("invalid OTLP_MAX_BATCH_ITEMS %q: must be between 1 and 10000", v)
		}
		cfg.OTLPMaxBatchItems = n
	}

	if cfg.Features, err = features.Parse(getenv("FEATURES_DISABLED")); err != nil {
		return Config{}, fmt.Errorf("invalid FEATURES_DISABLED: %w", err)
	}

	if v := strings.TrimSpace(getenv("QUERY_MAX_RANGE_DAYS")); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n <= 0 || n > 366 {
			return Config{}, fmt.Errorf("invalid QUERY_MAX_RANGE_DAYS %q: must be between 1 and 366", v)
		}
		cfg.QueryMaxRangeDays = n
	}

	if v := strings.ToLower(strings.TrimSpace(getenv("EMAIL_PROVIDER"))); v != "" {
		cfg.EmailProvider = v
	}
	if v := strings.ToLower(strings.TrimSpace(getenv("EMAIL_EVENTS_PROVIDER"))); v != "" {
		cfg.EmailEventsProvider = v
	}
	if v := strings.ToLower(strings.TrimSpace(getenv("TELEGRAM_PROVIDER"))); v != "" {
		cfg.TelegramProvider = v
	}
	if v := strings.ToLower(strings.TrimSpace(getenv("WHATSAPP_PROVIDER"))); v != "" {
		cfg.WhatsAppProvider = v
	}
	if v := strings.ToLower(strings.TrimSpace(getenv("ARTIFACT_STORE"))); v != "" {
		cfg.ArtifactStore = v
	}

	cfg.MFARequiredForPrivileged = cfg.AppEnv != "development"
	if v := strings.TrimSpace(getenv("MFA_REQUIRED_FOR_PRIVILEGED")); v != "" {
		b, err := strconv.ParseBool(v)
		if err != nil {
			return Config{}, fmt.Errorf("invalid MFA_REQUIRED_FOR_PRIVILEGED %q: must be boolean", v)
		}
		cfg.MFARequiredForPrivileged = b
	}
	if v := strings.TrimSpace(getenv("WORKER_SHUTDOWN_TIMEOUT")); v != "" {
		d, err := time.ParseDuration(v)
		if err != nil || d <= 0 {
			return Config{}, fmt.Errorf("invalid WORKER_SHUTDOWN_TIMEOUT %q: must be positive duration", v)
		}
		cfg.WorkerShutdownTimeout = d
	}
	if v := strings.TrimSpace(getenv("API_SHUTDOWN_TIMEOUT")); v != "" {
		d, err := time.ParseDuration(v)
		if err != nil || d <= 0 {
			return Config{}, fmt.Errorf("invalid API_SHUTDOWN_TIMEOUT %q: must be positive duration", v)
		}
		cfg.APIShutdownTimeout = d
	}
	// Outside development a proxy health-checks /health/ready, so keep serving
	// for a few seconds after flipping it to 503.
	if cfg.AppEnv != "development" {
		cfg.ShutdownDrainDelay = defaultShutdownDrainDelay
	}
	if v := strings.TrimSpace(getenv("SHUTDOWN_DRAIN_DELAY")); v != "" {
		d, err := time.ParseDuration(v)
		if err != nil || d < 0 {
			return Config{}, fmt.Errorf("invalid SHUTDOWN_DRAIN_DELAY %q: must be a non-negative duration", v)
		}
		cfg.ShutdownDrainDelay = d
	}
	if cfg.ShutdownDrainDelay+cfg.APIShutdownTimeout > maxAPIShutdownBudget {
		return Config{}, fmt.Errorf("SHUTDOWN_DRAIN_DELAY + API_SHUTDOWN_TIMEOUT (%s) must not exceed %s (the api stop_grace_period minus a margin)",
			cfg.ShutdownDrainDelay+cfg.APIShutdownTimeout, maxAPIShutdownBudget)
	}
	if v := strings.TrimSpace(getenv("INGEST_PUBLIC_URL")); v != "" {
		cfg.IngestPublicURL = strings.TrimRight(v, "/")
	}
	if v := strings.TrimSpace(getenv("INGEST_ADVERTISE_UNSUPPORTED")); v != "" {
		b, err := strconv.ParseBool(v)
		if err != nil {
			return Config{}, fmt.Errorf("invalid INGEST_ADVERTISE_UNSUPPORTED %q: must be boolean", v)
		}
		cfg.IngestAdvertiseUnsupported = b
	}

	cfg.VAPIDPublicKey = strings.TrimSpace(getenv("VAPID_PUBLIC_KEY"))
	if cfg.VAPIDPrivateKey, err = readSecretFile(getenv, "VAPID_PRIVATE_KEY_FILE"); err != nil {
		return Config{}, err
	}
	cfg.VAPIDSubject = strings.TrimSpace(getenv("VAPID_SUBJECT"))

	if err := cfg.validateForEnv(); err != nil {
		return Config{}, err
	}
	return cfg, nil
}

// MinKeyLength is the minimum length (in characters) accepted for the session
// secret, API key pepper and encryption key. 32 characters of hex is 128 bits;
// the documented generator (openssl rand -hex 32) produces 64.
const MinKeyLength = 32

// IsDevelopment reports whether the process runs with APP_ENV=development.
func (c Config) IsDevelopment() bool { return c.AppEnv == "development" }

// validateForEnv enforces fail-fast rules outside development: every dependency
// and key the platform needs must be present, and browser-facing URLs must be
// HTTPS in production. Development keeps everything optional so the API can
// run on its own.
func (c Config) validateForEnv() error {
	if c.IsDevelopment() {
		return nil
	}

	var missing []string
	if c.DatabaseURL == "" {
		missing = append(missing, "DATABASE_URL")
	}
	if c.RedisAddr == "" {
		missing = append(missing, "REDIS_ADDR")
	}
	if c.SessionSecret.IsEmpty() {
		missing = append(missing, "SESSION_SECRET_FILE")
	}
	if c.APIKeyPepper.IsEmpty() {
		missing = append(missing, "API_KEY_PEPPER_FILE")
	}
	if c.EncryptionKey.IsEmpty() {
		missing = append(missing, "ENCRYPTION_KEY_FILE")
	}
	if len(missing) > 0 {
		return fmt.Errorf("APP_ENV=%s requires: %s", c.AppEnv, strings.Join(missing, ", "))
	}

	// ENCRYPTION_KEY_FILE format and key length are validated by crypto.ParseKeyring (ADR-015).
	for name, key := range map[string]Secret{
		"SESSION_SECRET_FILE": c.SessionSecret,
		"API_KEY_PEPPER_FILE": c.APIKeyPepper,
	} {
		if len(key.Value()) < MinKeyLength {
			return fmt.Errorf("%s must contain at least %d characters", name, MinKeyLength)
		}
	}

	if c.AppEnv == "production" {
		if !strings.HasPrefix(c.AppURL, "https://") {
			return fmt.Errorf("APP_URL must use https in production")
		}
		for _, o := range c.CORSOrigins {
			if !strings.HasPrefix(o, "https://") {
				return fmt.Errorf("CORS origin %q must use https in production", o)
			}
		}
	}
	return nil
}

// validateOrigin accepts only exact browser origins (scheme://host[:port]).
// Wildcards are rejected because the API allows credentials.
func validateOrigin(o string) error {
	if o == "*" {
		return fmt.Errorf("invalid CORS_ORIGINS: wildcard \"*\" is not allowed with credentials")
	}
	u, err := url.Parse(o)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" ||
		u.Path != "" || u.RawQuery != "" || u.Fragment != "" || u.User != nil {
		return fmt.Errorf("invalid CORS origin %q: must be scheme://host[:port]", o)
	}
	return nil
}

// DatabaseDSN returns the PostgreSQL connection string with the password from
// DATABASE_PASSWORD_FILE safely injected (if provided).
func (c Config) DatabaseDSN() (string, error) {
	if c.DatabaseURL == "" {
		return "", fmt.Errorf("DATABASE_URL is required")
	}
	if c.DatabasePassword.IsEmpty() {
		return c.DatabaseURL, nil
	}
	u, err := url.Parse(c.DatabaseURL)
	if err != nil {
		return "", fmt.Errorf("parse DATABASE_URL: %w", err)
	}
	username := ""
	if u.User != nil {
		username = u.User.Username()
	}
	u.User = url.UserPassword(username, c.DatabasePassword.Value())
	return u.String(), nil
}

// ReadSecretFile reads a trimmed secret from the file path pointed to by envKey.
// Exported so provider registries can pass a standard secret reader to adapter
// LoadConfig functions without centralizing adapter secrets in Config (CTO #64).
func ReadSecretFile(getenv func(string) string, envKey string) (Secret, error) {
	path := strings.TrimSpace(getenv(envKey))
	if path == "" {
		return "", nil
	}
	// The path comes from an operator-controlled *_FILE variable, never from a request.
	raw, err := os.ReadFile(filepath.Clean(path)) //nolint:gosec // G304: trusted, operator-supplied path
	if err != nil {
		return "", fmt.Errorf("read %s (%q): %w", envKey, path, err)
	}
	val := strings.TrimRight(string(raw), "\r\n")
	if val == "" {
		return "", fmt.Errorf("%s (%q) is empty", envKey, path)
	}
	return Secret(val), nil
}

// ReadPepperFile reads API_KEY_PEPPER_FILE: the pepper in use on the first line
// and, while it is being replaced, another accepted one on the second.
func ReadPepperFile(getenv func(string) string) (active, secondary Secret, err error) {
	const name = "API_KEY_PEPPER_FILE"
	raw, err := ReadSecretFile(getenv, name)
	if err != nil || raw.IsEmpty() {
		return "", "", err
	}
	var lines []string
	for line := range strings.Lines(raw.Value()) {
		if line = strings.TrimSpace(line); line != "" {
			lines = append(lines, line)
		}
	}
	switch {
	case len(lines) == 0:
		return "", "", fmt.Errorf("%s is empty", name)
	case len(lines) > 2:
		return "", "", fmt.Errorf("%s must have at most two lines", name)
	case len(lines) == 1:
		return Secret(lines[0]), "", nil
	case lines[0] == lines[1]:
		return "", "", fmt.Errorf("%s has the same value twice", name)
	case len(lines[1]) < MinKeyLength:
		return "", "", fmt.Errorf("%s: each line must contain at least %d characters", name, MinKeyLength)
	}
	return Secret(lines[0]), Secret(lines[1]), nil
}

func readSecretFile(getenv func(string) string, envKey string) (Secret, error) {
	return ReadSecretFile(getenv, envKey)
}
