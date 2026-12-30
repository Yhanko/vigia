package sso

import (
	"context"
	"errors"
	"sync"
	"time"

	"github.com/redis/go-redis/v9"
)

const (
	redisStatePrefix  = "sso:state:"
	redisReplayPrefix = "sso:saml_replay:"
)

// RedisStateStore backs single-use SSO auth states and SAML assertion replay
// protection in Redis using atomic GETDEL and SET NX EX.
type RedisStateStore struct {
	rdb *redis.Client
}

// NewRedisStateStore constructs a Redis-backed StateStore.
func NewRedisStateStore(rdb *redis.Client) *RedisStateStore {
	return &RedisStateStore{rdb: rdb}
}

// SaveAuthState stores an ephemeral single-use state payload with TTL.
func (s *RedisStateStore) SaveAuthState(ctx context.Context, key string, data []byte, ttl time.Duration) error {
	if s.rdb == nil {
		return ErrServiceUnavailable
	}
	return s.rdb.Set(ctx, redisStatePrefix+key, data, ttl).Err()
}

// ConsumeAuthState atomically retrieves and deletes key (single-use via GETDEL).
func (s *RedisStateStore) ConsumeAuthState(ctx context.Context, key string) ([]byte, bool, error) {
	if s.rdb == nil {
		return nil, false, ErrServiceUnavailable
	}
	val, err := s.rdb.GetDel(ctx, redisStatePrefix+key).Bytes()
	if errors.Is(err, redis.Nil) {
		return nil, false, nil
	}
	if err != nil {
		return nil, false, err
	}
	return val, true, nil
}

// RecordAssertionID marks a SAML Assertion.ID as seen via SET NX EX.
// Returns alreadySeen=true if the assertion was previously processed (replay!).
func (s *RedisStateStore) RecordAssertionID(ctx context.Context, assertionID string, ttl time.Duration) (bool, error) {
	if s.rdb == nil {
		return false, ErrServiceUnavailable
	}
	if ttl <= 0 {
		ttl = 10 * time.Minute
	}
	ok, err := s.rdb.SetNX(ctx, redisReplayPrefix+assertionID, "1", ttl).Result()
	if err != nil {
		return false, err
	}
	return !ok, nil
}

// MemoryStateStore is a concurrency-safe in-memory StateStore for unit and
// single-process integration tests.
type MemoryStateStore struct {
	mu      sync.Mutex
	states  map[string]memEntry
	replays map[string]time.Time
}

type memEntry struct {
	data   []byte
	expiry time.Time
}

// NewMemoryStateStore constructs an in-memory StateStore.
func NewMemoryStateStore() *MemoryStateStore {
	return &MemoryStateStore{
		states:  make(map[string]memEntry),
		replays: make(map[string]time.Time),
	}
}

// SaveAuthState stores key until now+ttl.
func (m *MemoryStateStore) SaveAuthState(_ context.Context, key string, data []byte, ttl time.Duration) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	cp := append([]byte(nil), data...)
	m.states[key] = memEntry{data: cp, expiry: time.Now().Add(ttl)}
	return nil
}

// ConsumeAuthState atomically returns and removes key if unexpired.
func (m *MemoryStateStore) ConsumeAuthState(_ context.Context, key string) ([]byte, bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	e, ok := m.states[key]
	if !ok {
		return nil, false, nil
	}
	delete(m.states, key)
	if time.Now().After(e.expiry) {
		return nil, false, nil
	}
	return e.data, true, nil
}

// RecordAssertionID atomically marks assertionID and reports whether it was already seen.
func (m *MemoryStateStore) RecordAssertionID(_ context.Context, assertionID string, ttl time.Duration) (bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	now := time.Now()
	if exp, ok := m.replays[assertionID]; ok && now.Before(exp) {
		return true, nil
	}
	if ttl <= 0 {
		ttl = 10 * time.Minute
	}
	m.replays[assertionID] = now.Add(ttl)
	return false, nil
}
