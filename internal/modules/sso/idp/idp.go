// Package idp defines what the OIDC and SAML verifiers have in common: the
// identity they produce and how they refuse a response (ADR-040 §3.5).
package idp

import (
	"errors"
	"fmt"
	"net/mail"
	"net/url"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

const (
	maxSubjectBytes = 255
	maxEmailBytes   = 254
	maxNameRunes    = 120
)

// ErrRejected is matched by every error caused by the content of an identity
// provider response.
var ErrRejected = errors.New("sso: identity provider response rejected")

// ErrUnavailable is matched by errors reaching the identity provider.
var ErrUnavailable = errors.New("sso: identity provider unavailable")

// Identity is an authenticated user as asserted by the identity provider. The
// caller must still check that the email domain is verified for the connection.
type Identity struct {
	Subject string // stable identifier, unique within the connection
	Email   string // normalized to lower case
	Name    string // may be empty
	// AuthenticatedAt is when the provider authenticated the user. Zero if the
	// provider did not say.
	AuthenticatedAt time.Time
}

// Reject returns an error matching ErrRejected. cause is for the server log
// only and must never reach the user.
func Reject(reason string, cause error) error {
	if cause != nil {
		return fmt.Errorf("%w: %s: %w", ErrRejected, reason, cause)
	}
	return fmt.Errorf("%w: %s", ErrRejected, reason)
}

// NewIdentity validates the raw values of an authenticated response.
func NewIdentity(subject, email, name string) (Identity, error) {
	if subject == "" || len(subject) > maxSubjectBytes || !clean(subject) {
		return Identity{}, Reject("invalid subject", nil)
	}
	email = strings.ToLower(strings.TrimSpace(email))
	// Only a bare ASCII address is accepted: no display name, quoted local part
	// or lookalike Unicode domain.
	addr, err := mail.ParseAddress(email)
	if err != nil || addr.Address != email || addr.Name != "" || len(email) > maxEmailBytes || strings.Count(email, "@") != 1 {
		return Identity{}, Reject("invalid email", nil)
	}
	for _, r := range email {
		if r > unicode.MaxASCII || r <= ' ' || strings.ContainsRune(`"<>()[]\,;:`, r) {
			return Identity{}, Reject("invalid email", nil)
		}
	}
	name = strings.TrimSpace(strings.Map(func(r rune) rune {
		if unicode.IsControl(r) || unicode.Is(unicode.Cf, r) {
			return -1
		}
		return r
	}, strings.ToValidUTF8(name, "")))
	if r := []rune(name); len(r) > maxNameRunes {
		name = string(r[:maxNameRunes])
	}
	return Identity{Subject: subject, Email: email, Name: name}, nil
}

// ValidateHTTPSURL accepts absolute https URLs without credentials or fragment.
func ValidateHTTPSURL(raw string) (*url.URL, error) {
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil || u.Opaque != "" || u.Fragment != "" {
		return nil, errors.New("sso: must be an absolute https URL")
	}
	return u, nil
}

func clean(s string) bool {
	return utf8.ValidString(s) && !strings.ContainsFunc(s, unicode.IsControl) && strings.TrimSpace(s) == s
}
