package vigia

import (
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	defaultRateLimitCooldown = 60 * time.Second
	maxRateLimitCooldown     = 24 * time.Hour
)

// Clock supplies the current UTC time (injectable for deterministic tests).
type Clock interface {
	Now() time.Time
}

type systemClock struct{}

func (systemClock) Now() time.Time { return time.Now().UTC() }

type rateLimiter struct {
	mu           sync.Mutex
	clk          Clock
	blockedUntil time.Time
}

func newRateLimiter(clk Clock) *rateLimiter {
	if clk == nil {
		clk = systemClock{}
	}
	return &rateLimiter{clk: clk}
}

// IsBlocked reports whether error-event sending is currently paused by a
// server-issued rate limit or Retry-After header.
func (r *rateLimiter) IsBlocked() bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.clk.Now().Before(r.blockedUntil)
}

// BlockedUntil returns the current cooldown deadline (zero if not blocked).
func (r *rateLimiter) BlockedUntil() time.Time {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.blockedUntil
}

// ApplyHeaders updates the cooldown deadline from X-Sentry-Rate-Limits and/or
// Retry-After headers (ADR-017 §3.8).
func (r *rateLimiter) ApplyHeaders(statusCode int, sentryLimits, retryAfter string) {
	now := r.clk.Now()
	var delay time.Duration

	if d := parseSentryRateLimits(sentryLimits); d > delay {
		delay = d
	}
	if statusCode == http.StatusTooManyRequests || statusCode == http.StatusServiceUnavailable {
		if d := parseRetryAfter(retryAfter, now); d > delay {
			delay = d
		}
		if delay <= 0 && statusCode == http.StatusTooManyRequests {
			delay = defaultRateLimitCooldown
		}
	}
	if delay <= 0 {
		return
	}
	if delay > maxRateLimitCooldown {
		delay = maxRateLimitCooldown
	}

	until := now.Add(delay)
	r.mu.Lock()
	if until.After(r.blockedUntil) {
		r.blockedUntil = until
	}
	r.mu.Unlock()
}

// parseSentryRateLimits parses comma-separated Sentry rate-limit rules:
// "<retry_after>:<categories>:<scope>[:<reason>]"
// Returns the longest retry_after applying to "error" or all categories ("").
func parseSentryRateLimits(header string) time.Duration {
	header = strings.TrimSpace(header)
	if header == "" {
		return 0
	}
	var maxDelay time.Duration
	for _, entry := range strings.Split(header, ",") {
		entry = strings.TrimSpace(entry)
		if entry == "" {
			continue
		}
		parts := strings.Split(entry, ":")
		if len(parts) < 2 {
			continue
		}
		secs, err := strconv.ParseFloat(strings.TrimSpace(parts[0]), 64)
		if err != nil || secs <= 0 {
			continue
		}
		if !appliesToErrorCategory(parts[1]) {
			continue
		}
		d := time.Duration(secs * float64(time.Second))
		if d > maxDelay {
			maxDelay = d
		}
	}
	return maxDelay
}

func appliesToErrorCategory(categories string) bool {
	categories = strings.TrimSpace(categories)
	if categories == "" {
		// Empty category list applies to all data categories per Sentry spec.
		return true
	}
	for _, cat := range strings.Split(categories, ";") {
		c := strings.ToLower(strings.TrimSpace(cat))
		if c == "error" || c == "default" {
			return true
		}
	}
	return false
}

func parseRetryAfter(header string, now time.Time) time.Duration {
	header = strings.TrimSpace(header)
	if header == "" {
		return 0
	}
	if secs, err := strconv.Atoi(header); err == nil {
		if secs <= 0 {
			return 0
		}
		return time.Duration(secs) * time.Second
	}
	if t, err := http.ParseTime(header); err == nil {
		d := t.Sub(now)
		if d > 0 {
			return d
		}
	}
	return 0
}
