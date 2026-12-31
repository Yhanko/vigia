package alerts

import "errors"

var (
	ErrNotFound     = errors.New("alerts: resource not found")
	ErrForbidden    = errors.New("alerts: forbidden")
	ErrMFARequired  = errors.New("alerts: mfa setup required")
	ErrInvalidInput = errors.New("alerts: invalid input")
	ErrRateLimited  = errors.New("alerts: rate limit exceeded")
	// ErrQuotaExceeded means the project has every alert rule its plan allows.
	ErrQuotaExceeded = errors.New("alerts: plan alert rule limit exceeded")
)
