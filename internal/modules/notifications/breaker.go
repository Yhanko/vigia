package notifications

import (
	"crypto/rand"
	"encoding/binary"
	"sync"
	"time"

	"github.com/Yhanko/vigia/internal/platform/clock"
)

const (
	defaultBreakerThreshold = 5
	defaultBreakerCooldown  = 30 * time.Second
	// maxRetryAfter bounds how long one provider answer can delay an alert.
	maxRetryAfter = time.Hour
)

type breakerState struct {
	consecutiveFailures int
	openUntil           time.Time
}

// CircuitBreaker tracks consecutive retryable failures per channel and opens
// briefly to protect the dispatcher when an external provider is down (TASKS 2.6).
type CircuitBreaker struct {
	mu        sync.Mutex
	threshold int
	cooldown  time.Duration
	clk       clock.Clock
	channels  map[string]*breakerState
}

// NewCircuitBreaker constructs a per-channel CircuitBreaker.
func NewCircuitBreaker(threshold int, cooldown time.Duration, clk clock.Clock) *CircuitBreaker {
	if threshold <= 0 {
		threshold = defaultBreakerThreshold
	}
	if cooldown <= 0 {
		cooldown = defaultBreakerCooldown
	}
	if clk == nil {
		clk = clock.System{}
	}
	return &CircuitBreaker{
		threshold: threshold,
		cooldown:  cooldown,
		clk:       clk,
		channels:  make(map[string]*breakerState),
	}
}

// Allow reports whether requests to channel are permitted (closed or half-open).
func (b *CircuitBreaker) Allow(channel string) bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	st, ok := b.channels[channel]
	if !ok {
		return true
	}
	if st.openUntil.IsZero() {
		return true
	}
	return !b.clk.Now().Before(st.openUntil)
}

// RecordSuccess closes the circuit for channel.
func (b *CircuitBreaker) RecordSuccess(channel string) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if st, ok := b.channels[channel]; ok {
		st.consecutiveFailures = 0
		st.openUntil = time.Time{}
	}
}

// RecordFailure increments failure count and opens the circuit once threshold is reached.
func (b *CircuitBreaker) RecordFailure(channel string) {
	b.mu.Lock()
	defer b.mu.Unlock()
	st, ok := b.channels[channel]
	if !ok {
		st = &breakerState{}
		b.channels[channel] = st
	}
	st.consecutiveFailures++
	if st.consecutiveFailures >= b.threshold {
		st.openUntil = b.clk.Now().Add(b.cooldown)
	}
}

// RetryDelay computes exponential backoff with jitter (or honors provider RetryAfter).
func RetryDelay(attempt int, retryAfter time.Duration) time.Duration {
	if retryAfter > 0 {
		return min(retryAfter, maxRetryAfter)
	}
	if attempt < 1 {
		attempt = 1
	}
	if attempt > 6 {
		attempt = 6
	}
	base := time.Second << (attempt - 1) // 1s, 2s, 4s, 8s, 16s, 32s
	var buf [8]byte
	_, _ = rand.Read(buf[:])
	// Add 0..50% uniform jitter.
	jitter := time.Duration(binary.LittleEndian.Uint64(buf[:]) % uint64(base/2+1)) //nolint:gosec // bounded <= 16s
	return base + jitter
}

// IsInQuietHours returns true when now (converted to tzName, defaulting to UTC)
// falls inside [startHour, endHour). Supports overnight windows (e.g. 22 -> 7).
func IsInQuietHours(now time.Time, startHour, endHour *int16, tzName string) bool {
	if startHour == nil || endHour == nil {
		return false
	}
	loc := time.UTC
	if tzName != "" {
		if l, err := time.LoadLocation(tzName); err == nil {
			loc = l
		}
	}
	h := now.In(loc).Hour()
	s, e := int(*startHour), int(*endHour)
	if s == e {
		return false
	}
	if s < e {
		return h >= s && h < e
	}
	return h >= s || h < e
}
