package alerts

import "errors"

var (
	ErrNotFound     = errors.New("alerts: resource not found")
	ErrForbidden    = errors.New("alerts: forbidden")
	ErrMFARequired  = errors.New("alerts: mfa setup required")
	ErrInvalidInput = errors.New("alerts: invalid input")
	ErrRateLimited  = errors.New("alerts: rate limit exceeded")
)
