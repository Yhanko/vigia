// Package vigia is the official zero-dependency Go SDK for the Vigia error
// tracking and observability platform (ADR-021, TASKS 2.10).
//
// It sends gzip-compressed Sentry-compatible envelopes (ADR-017) to Vigia's
// ingestion endpoints while guaranteeing:
//   - Zero third-party dependencies (Go standard library only).
//   - Local PII and secret redaction enabled by default before leaving the host.
//   - Non-blocking bounded in-memory queue, batching, backoff retries, and
//     respect for 429 + X-Sentry-Rate-Limits / Retry-After.
//   - Strict isolation: the SDK never blocks the caller's request path and
//     recovers internal panics so it cannot crash the host application.
package vigia

const (
	// SDKName is the client identifier sent in envelope headers and X-Sentry-Auth.
	SDKName = "vigia.go"
	// SDKVersion is the semantic version of this SDK module.
	SDKVersion = "0.1.0"
)
