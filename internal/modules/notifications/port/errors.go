// Package port defines the provider-agnostic notification interfaces and neutral
// types required by ADR-020. It MUST NOT import any domain module under
// internal/modules (enforced by depguard in .golangci.yml).
package port

import (
	"context"
	"errors"
	"fmt"
	"time"
)

// ErrorClass classifies provider delivery failures for retry, circuit-breaker,
// and destination-deactivation decisions (TASKS 2.6, ADR-020 §3.2).
type ErrorClass string

const (
	ErrClassRetryable          ErrorClass = "retryable"
	ErrClassPermanent          ErrorClass = "permanent"
	ErrClassInvalidDestination ErrorClass = "invalid_destination"
	ErrClassUnavailable        ErrorClass = "unavailable"
)

// ErrWebhookNotFound is returned by InboundHandler.Verify when a path-embedded
// webhook token is invalid and the endpoint MUST respond 404 Not Found without
// disclosing that the route exists (ADR-018 §3.5).
var ErrWebhookNotFound = errors.New("webhook not found")

// DeliveryError wraps a provider send error with its classification and optional retry_after.
type DeliveryError struct {
	Class      ErrorClass
	Code       string
	RetryAfter time.Duration
	Cause      error
}

func (e *DeliveryError) Error() string {
	if e.Cause != nil {
		return fmt.Sprintf("notifications[%s:%s]: %v", e.Class, e.Code, e.Cause)
	}
	return fmt.Sprintf("notifications[%s:%s]", e.Class, e.Code)
}

func (e *DeliveryError) Unwrap() error { return e.Cause }

// ClassifyError extracts ErrorClass, code, and retryAfter from err (defaults to retryable).
func ClassifyError(err error) (ErrorClass, string, time.Duration) {
	if err == nil {
		return "", "", 0
	}
	var de *DeliveryError
	if errors.As(err, &de) {
		code := de.Code
		if code == "" {
			code = string(de.Class)
		}
		return de.Class, code, de.RetryAfter
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return ErrClassRetryable, "timeout", 0
	}
	if errors.Is(err, context.Canceled) {
		return ErrClassRetryable, "context_canceled", 0
	}
	return ErrClassRetryable, "provider_error", 0
}
