package sso

import (
	"errors"

	"github.com/Yhanko/vigia/internal/platform/ratelimit"
)

var (
	ErrNotFound           = errors.New("sso: not found")
	ErrNotAvailable       = errors.New("sso: no active connection for this email domain")
	ErrReauthRequired     = errors.New("sso: recent authentication required")
	ErrDomainTaken        = errors.New("sso: domain already verified by another organization")
	ErrDomainExists       = errors.New("sso: domain already added")
	ErrDomainLimit        = errors.New("sso: too many domains")
	ErrDNSRecordMissing   = errors.New("sso: DNS record not found")
	ErrNotReady           = errors.New("sso: connection is not tested or has no verified domain")
	ErrLoginExpired       = errors.New("sso: login request expired or already used")
	ErrDomainNotAllowed   = errors.New("sso: email domain is not verified for this connection")
	ErrAccountConflict    = errors.New("sso: account is linked to another identity")
	ErrAccessRemoved      = errors.New("sso: membership or account is not active")
	ErrMemberLimit        = errors.New("sso: plan member limit reached")
	ErrServiceUnavailable = errors.New("sso: service unavailable")
)

// ValidationError is a field-level failure, reported as 400 VALIDATION_FAILED.
type ValidationError struct {
	Field   string
	Message string
}

func (e *ValidationError) Error() string { return e.Field + ": " + e.Message }

// RateLimitError carries the limiter result for the response headers.
type RateLimitError struct{ Result ratelimit.Result }

func (e *RateLimitError) Error() string { return "sso: rate limit exceeded" }
