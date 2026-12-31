package ssrf

import (
	"errors"
	"fmt"
)

// Stable machine-readable error codes returned by the SSRF package (ADR-012 §3.2).
// Error messages never include resolved IP addresses or response bodies.
const (
	CodeInvalidURL       = "INVALID_URL"
	CodeBlockedScheme    = "BLOCKED_SCHEME"
	CodeBlockedPort      = "BLOCKED_PORT"
	CodeBlockedAddress   = "BLOCKED_ADDRESS"
	CodeDNSFailed        = "DNS_FAILED"
	CodeTimeout          = "TIMEOUT"
	CodeTLSFailed        = "TLS_FAILED"
	CodeTooManyRedirects = "TOO_MANY_REDIRECTS"
	CodeTooLarge         = "TOO_LARGE"
	CodeConnectFailed    = "CONNECT_FAILED"
)

// Error represents a sanitized outbound error with a stable Code.
// Its Error() string intentionally omits resolved IPs and upstream payloads.
type Error struct {
	Code    string
	Message string
	Err     error
}

// Error implements the error interface without exposing sensitive internals.
func (e *Error) Error() string {
	if e == nil {
		return ""
	}
	return fmt.Sprintf("ssrf[%s]: %s", e.Code, e.Message)
}

// Unwrap returns the underlying cause for errors.Is / errors.As checks.
func (e *Error) Unwrap() error {
	if e == nil {
		return nil
	}
	return e.Err
}

// IsCode reports whether err (or any wrapped error) is an *ssrf.Error with code.
func IsCode(err error, code string) bool {
	var se *Error
	if errors.As(err, &se) {
		return se.Code == code
	}
	return false
}

// CodeOf returns the stable SSRF error code if err wraps *ssrf.Error, or "".
func CodeOf(err error) string {
	var se *Error
	if errors.As(err, &se) {
		return se.Code
	}
	return ""
}

// IsForbidden reports whether err means the destination itself is not allowed
// (URL, scheme, port or address), as opposed to a temporary failure to reach
// it (DNS, connection, TLS, timeout), which is worth retrying.
func IsForbidden(err error) bool {
	switch CodeOf(err) {
	case CodeInvalidURL, CodeBlockedScheme, CodeBlockedPort, CodeBlockedAddress:
		return true
	default:
		return false
	}
}
