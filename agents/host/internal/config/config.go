// Package config loads and validates the agent configuration.
package config

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net/netip"
	"net/url"
	"os"
	"regexp"
	"strings"
	"time"
)

const (
	defaultInterval = 60 * time.Second
	minInterval     = 10 * time.Second
	maxInterval     = time.Hour
	maxFileBytes    = 1 << 20
)

// ingestKey matches vg_ing_<12 hex>_<64 hex>.
var ingestKey = regexp.MustCompile(`^vg_ing_[0-9a-f]{12}_[0-9a-f]{64}$`)

// Secret is a credential that redacts itself when printed or logged.
type Secret string

// String implements fmt.Stringer.
func (Secret) String() string { return "[REDACTED]" }

// GoString implements fmt.GoStringer.
func (Secret) GoString() string { return "[REDACTED]" }

// MarshalText keeps the value out of JSON and structured logs.
func (Secret) MarshalText() ([]byte, error) { return []byte("[REDACTED]"), nil }

// Config is the validated agent configuration.
type Config struct {
	Endpoint  string // full ingestion URL
	IngestKey Secret
	Host      string
	Interval  time.Duration
	TLS       *tls.Config
}

// Load reads the VIGIA_AGENT_* variables. The ingest key only comes from a file:
// an argument or variable would be visible to other users of the host.
func Load(getenv func(string) string) (Config, error) {
	base, err := parseURL(getenv("VIGIA_AGENT_URL"))
	if err != nil {
		return Config{}, err
	}
	key, err := readKey(getenv("VIGIA_AGENT_INGEST_KEY_FILE"))
	if err != nil {
		return Config{}, err
	}
	host := strings.TrimSpace(getenv("VIGIA_AGENT_HOST"))
	if host == "" {
		if host, err = os.Hostname(); err != nil {
			return Config{}, errors.New("config: cannot read the hostname; set VIGIA_AGENT_HOST")
		}
	}
	interval := defaultInterval
	if raw := strings.TrimSpace(getenv("VIGIA_AGENT_INTERVAL")); raw != "" {
		interval, err = time.ParseDuration(raw)
		if err != nil || interval < minInterval || interval > maxInterval {
			return Config{}, fmt.Errorf("config: VIGIA_AGENT_INTERVAL must be between %s and %s", minInterval, maxInterval)
		}
	}
	tlsCfg, err := loadTLS(getenv("VIGIA_AGENT_CA_FILE"), getenv("VIGIA_AGENT_CLIENT_CERT_FILE"), getenv("VIGIA_AGENT_CLIENT_KEY_FILE"))
	if err != nil {
		return Config{}, err
	}
	return Config{
		Endpoint:  base + "/api/v1/ingest/metrics",
		IngestKey: key,
		Host:      host,
		Interval:  interval,
		TLS:       tlsCfg,
	}, nil
}

func parseURL(raw string) (string, error) {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" || strings.Trim(u.Path, "/") != "" {
		return "", errors.New("config: VIGIA_AGENT_URL must look like https://vigia.example.com")
	}
	switch {
	case u.Scheme == "https":
	case u.Scheme == "http" && isLoopback(u.Hostname()):
	default:
		return "", errors.New("config: VIGIA_AGENT_URL must use https")
	}
	return u.Scheme + "://" + u.Host, nil
}

func isLoopback(host string) bool {
	if host == "localhost" {
		return true
	}
	addr, err := netip.ParseAddr(host)
	return err == nil && addr.IsLoopback()
}

func readKey(path string) (Secret, error) {
	if path == "" {
		return "", errors.New("config: VIGIA_AGENT_INGEST_KEY_FILE is required")
	}
	raw, err := readPrivate(path)
	if err != nil {
		return "", fmt.Errorf("config: ingest key file: %w", err)
	}
	key := strings.TrimSpace(string(raw))
	if !ingestKey.MatchString(key) {
		return "", errors.New("config: ingest key file does not contain a vg_ing_ key")
	}
	return Secret(key), nil
}

// readPrivate refuses files that other users can read or change. The check uses
// the open descriptor, so the file cannot be swapped after being checked.
func readPrivate(path string) ([]byte, error) {
	f, err := os.Open(path) //nolint:gosec // G304: path chosen by the administrator of the host
	if err != nil {
		return nil, errors.New("cannot be opened")
	}
	defer func() { _ = f.Close() }()
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Size() > maxFileBytes {
		return nil, errors.New("must be a small regular file")
	}
	// Group read is allowed: systemd and packages use root:vigia-agent 0640.
	if info.Mode().Perm()&0o027 != 0 {
		return nil, errors.New("must not be writable by the group or accessible by others (use chmod 0640)")
	}
	buf := make([]byte, info.Size())
	if _, err := f.ReadAt(buf, 0); err != nil && len(buf) > 0 {
		return nil, errors.New("cannot be read")
	}
	return buf, nil
}

func loadTLS(caFile, certFile, keyFile string) (*tls.Config, error) {
	cfg := &tls.Config{MinVersion: tls.VersionTLS12}
	if caFile != "" {
		pem, err := os.ReadFile(caFile) //nolint:gosec // G304: path chosen by the administrator of the host
		if err != nil {
			return nil, errors.New("config: VIGIA_AGENT_CA_FILE cannot be read")
		}
		cfg.RootCAs = x509.NewCertPool()
		if !cfg.RootCAs.AppendCertsFromPEM(pem) {
			return nil, errors.New("config: VIGIA_AGENT_CA_FILE has no valid certificate")
		}
	}
	if (certFile == "") != (keyFile == "") {
		return nil, errors.New("config: client certificate and key must be set together")
	}
	if certFile != "" {
		keyPEM, err := readPrivate(keyFile)
		if err != nil {
			return nil, fmt.Errorf("config: client key file: %w", err)
		}
		certPEM, err := os.ReadFile(certFile) //nolint:gosec // G304: path chosen by the administrator of the host
		if err != nil {
			return nil, errors.New("config: VIGIA_AGENT_CLIENT_CERT_FILE cannot be read")
		}
		pair, err := tls.X509KeyPair(certPEM, keyPEM)
		if err != nil {
			return nil, errors.New("config: client certificate and key do not match")
		}
		cfg.Certificates = []tls.Certificate{pair}
	}
	return cfg, nil
}
