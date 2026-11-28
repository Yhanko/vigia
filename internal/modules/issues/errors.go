package issues

import "errors"

var (
	ErrNotFound        = errors.New("issues: resource not found")
	ErrForbidden       = errors.New("issues: forbidden")
	ErrMFARequired     = errors.New("issues: mfa setup required")
	ErrInvalidInput    = errors.New("issues: invalid input")
	ErrInvalidAssignee = errors.New("issues: assignee must be an active organization member")
)
