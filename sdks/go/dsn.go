package vigia

import (
	"errors"
	"fmt"
	"net/url"
	"strconv"
	"strings"
)

var (
	// ErrInvalidDSN is returned when a DSN string cannot be parsed or fails validation.
	ErrInvalidDSN = errors.New("vigia: invalid DSN")
)

// DSN represents a parsed Vigia Sentry-compatible Data Source Name
// ("https://<public_key>@<host>/<project_id>").
type DSN struct {
	Scheme    string
	PublicKey string
	Host      string
	Path      string
	ProjectID int64
}

// ParseDSN parses and validates a Vigia DSN string.
func ParseDSN(raw string) (DSN, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return DSN{}, fmt.Errorf("%w: empty DSN", ErrInvalidDSN)
	}
	u, err := url.Parse(raw)
	if err != nil {
		return DSN{}, fmt.Errorf("%w: %w", ErrInvalidDSN, err)
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "https" && scheme != "http" {
		return DSN{}, fmt.Errorf("%w: unsupported scheme %q", ErrInvalidDSN, u.Scheme)
	}
	if u.Host == "" {
		return DSN{}, fmt.Errorf("%w: missing host", ErrInvalidDSN)
	}
	if u.User == nil {
		return DSN{}, fmt.Errorf("%w: missing public key", ErrInvalidDSN)
	}
	key := strings.TrimSpace(u.User.Username())
	if key == "" || len(key) > 128 {
		return DSN{}, fmt.Errorf("%w: invalid public key", ErrInvalidDSN)
	}
	for i := 0; i < len(key); i++ {
		if !isDSNKeyChar(key[i]) {
			return DSN{}, fmt.Errorf("%w: public key contains invalid characters", ErrInvalidDSN)
		}
	}

	trimmedPath := strings.Trim(u.Path, "/")
	if trimmedPath == "" {
		return DSN{}, fmt.Errorf("%w: missing project ID", ErrInvalidDSN)
	}
	var prefixPath, idSegment string
	if idx := strings.LastIndex(trimmedPath, "/"); idx >= 0 {
		prefixPath = "/" + trimmedPath[:idx]
		idSegment = trimmedPath[idx+1:]
	} else {
		idSegment = trimmedPath
	}

	projectID, err := strconv.ParseInt(idSegment, 10, 64)
	if err != nil || projectID <= 0 {
		return DSN{}, fmt.Errorf("%w: project ID must be a positive integer", ErrInvalidDSN)
	}

	return DSN{
		Scheme:    scheme,
		PublicKey: key,
		Host:      u.Host,
		Path:      prefixPath,
		ProjectID: projectID,
	}, nil
}

func isDSNKeyChar(c byte) bool {
	return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '-' || c == '_'
}

// EnvelopeURL returns the Vigia Sentry-compatible envelope ingestion URL.
func (d DSN) EnvelopeURL() string {
	return fmt.Sprintf("%s://%s%s/api/%d/envelope/", d.Scheme, d.Host, d.Path, d.ProjectID)
}

// AuthHeader returns the X-Sentry-Auth header value for this DSN (ADR-017 §3.2).
func (d DSN) AuthHeader() string {
	return fmt.Sprintf("Sentry sentry_version=7, sentry_key=%s, sentry_client=%s/%s", d.PublicKey, SDKName, SDKVersion)
}

// String returns a safe representation of the DSN with the key masked.
func (d DSN) String() string {
	masked := "[REDACTED]"
	if len(d.PublicKey) >= 6 {
		masked = d.PublicKey[:4] + "…"
	}
	return fmt.Sprintf("%s://%s@%s%s/%d", d.Scheme, masked, d.Host, d.Path, d.ProjectID)
}
