// Package ssrf provides the single SSRF-hardened outbound HTTP client and TCP
// dialer used by Vigia whenever connecting to customer-controlled destinations
// (webhooks, uptime monitors, and pull collectors — ADR-012 §3.2, README §11.2).
package ssrf
