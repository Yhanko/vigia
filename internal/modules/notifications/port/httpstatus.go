package port

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"time"
)

const (
	defaultRetryAfter = 5 * time.Second
	maxRetryAfter     = time.Hour
)

// ClassifyHTTPStatus maps the non-2xx answer of a chat webhook to a
// DeliveryError (ADR-041 §3). prefix names the adapter in the error code.
func ClassifyHTTPStatus(prefix string, status int, header http.Header) *DeliveryError {
	e := &DeliveryError{Class: ErrClassPermanent, Code: fmt.Sprintf("%s_%d", prefix, status)}
	switch {
	case status == http.StatusTooManyRequests:
		e.Class, e.RetryAfter = ErrClassRetryable, ParseRetryAfter(header.Get("Retry-After"))
	case status == http.StatusNotFound, status == http.StatusGone:
		e.Class = ErrClassInvalidDestination
	case status == http.StatusRequestTimeout, status >= 500:
		e.Class = ErrClassRetryable
	}
	return e
}

// ClassifyTransportError maps a failed request to a retryable DeliveryError. The
// original error is dropped on purpose: net/http includes the URL in it, and for
// webhook channels the URL is the secret.
func ClassifyTransportError(ctx context.Context, prefix string, err error) *DeliveryError {
	switch {
	case errors.Is(err, context.DeadlineExceeded), errors.Is(ctx.Err(), context.DeadlineExceeded):
		return &DeliveryError{Class: ErrClassRetryable, Code: prefix + "_timeout", Cause: context.DeadlineExceeded}
	case errors.Is(err, context.Canceled), errors.Is(ctx.Err(), context.Canceled):
		return &DeliveryError{Class: ErrClassRetryable, Code: "context_canceled", Cause: context.Canceled}
	default:
		return &DeliveryError{Class: ErrClassRetryable, Code: prefix + "_network_error"}
	}
}

// ParseRetryAfter reads a Retry-After value in seconds, bounded to one hour. A
// missing or invalid value yields a short default.
func ParseRetryAfter(v string) time.Duration {
	secs, err := strconv.Atoi(v)
	if err != nil || secs <= 0 {
		return defaultRetryAfter
	}
	return min(time.Duration(min(secs, int(maxRetryAfter/time.Second)))*time.Second, maxRetryAfter)
}
