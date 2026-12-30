package metrics

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"strconv"
	"time"

	"github.com/google/uuid"
	"github.com/redis/go-redis/v9"

	"github.com/Yhanko/vigia/internal/platform/clock"
)

// activeSeriesScript atomically prunes expired (> 24h) series hashes from an
// organization's ZSET and checks whether adding the batch's unseen series
// hashes stays within maxActiveSeries (ADR-007 §3.3).
// KEYS[1] = series:active:<org_id>
// ARGV[1] = nowUnix, ARGV[2] = cutoffUnix, ARGV[3] = ttlSec, ARGV[4] = maxSeries, ARGV[5..] = seriesHex...
// Returns {allowed (1|0), currentCount}.
var activeSeriesScript = redis.NewScript(`
local key = KEYS[1]
local nowTs = tonumber(ARGV[1])
local cutoff = tonumber(ARGV[2])
local ttlSec = tonumber(ARGV[3])
local maxSeries = tonumber(ARGV[4])

redis.call('ZREMRANGEBYSCORE', key, '-inf', cutoff)
local cur = redis.call('ZCARD', key)

local unseen = 0
for i = 5, #ARGV do
  if not redis.call('ZSCORE', key, ARGV[i]) then
    unseen = unseen + 1
  end
end

if cur + unseen > maxSeries then
  return {0, cur}
end

for i = 5, #ARGV do
  redis.call('ZADD', key, nowTs, ARGV[i])
end
redis.call('EXPIRE', key, ttlSec)
return {1, cur + unseen}
`)

// telemetryEventsQuotaScript atomically enforces daily + monthly quotas for
// generic telemetry events (ADR-016 §3.3).
var telemetryEventsQuotaScript = redis.NewScript(`
local dayUsed = tonumber(redis.call('GET', KEYS[1]) or '0')
local monthUsed = tonumber(redis.call('GET', KEYS[2]) or '0')
local count = tonumber(ARGV[1])
local dayLimit = tonumber(ARGV[2])
local monthLimit = tonumber(ARGV[3])

if monthUsed + count > monthLimit then
  return {0, 2, dayUsed, monthUsed}
end
if dayUsed + count > dayLimit then
  return {0, 1, dayUsed, monthUsed}
end

local newDay = redis.call('INCRBY', KEYS[1], count)
if redis.call('TTL', KEYS[1]) < 0 then
  redis.call('EXPIRE', KEYS[1], tonumber(ARGV[4]))
end
local newMonth = redis.call('INCRBY', KEYS[2], count)
if redis.call('TTL', KEYS[2]) < 0 then
  redis.call('EXPIRE', KEYS[2], tonumber(ARGV[5]))
end
return {1, 0, newDay, newMonth}
`)

// querySemaphoreAcquireScript enforces per-tenant concurrent query limits (ADR-007 §3.4).
var querySemaphoreAcquireScript = redis.NewScript(`
local key = KEYS[1]
local nowMs = tonumber(ARGV[1])
local leaseMs = tonumber(ARGV[2])
local maxConc = tonumber(ARGV[3])
local token = ARGV[4]

redis.call('ZREMRANGEBYSCORE', key, '-inf', nowMs)
if redis.call('ZCARD', key) >= maxConc then
  return 0
end
redis.call('ZADD', key, nowMs + leaseMs, token)
redis.call('PEXPIRE', key, leaseMs * 2)
return 1
`)

// RedisGuard implements active-series cardinality quotas, telemetry-event
// quotas, per-tenant query concurrency limiting, and tenant-prefixed query
// caching on Redis (ADR-007 §3.3–3.4, ADR-016 §3.3).
type RedisGuard struct {
	rdb               *redis.Client
	clk               clock.Clock
	maxActiveSeries   int
	maxConcurrentRead int
	cacheTTL          time.Duration
}

// NewRedisGuard constructs a RedisGuard with ADR-007 / ADR-016 defaults.
func NewRedisGuard(rdb *redis.Client, clk clock.Clock) *RedisGuard {
	if clk == nil {
		clk = clock.System{}
	}
	return &RedisGuard{
		rdb:               rdb,
		clk:               clk,
		maxActiveSeries:   DefaultMaxActiveSeries,
		maxConcurrentRead: MaxConcurrentQueries,
		cacheTTL:          DefaultQueryCacheTTL,
	}
}

// CheckAndTrackActiveSeries verifies and records seriesHashes in the
// organization's 24h sliding active-series window. Fail-closed without Redis.
func (g *RedisGuard) CheckAndTrackActiveSeries(ctx context.Context, orgID string, maxSeries int, seriesHashes []string) (bool, int64, error) {
	if len(seriesHashes) == 0 {
		return true, 0, nil
	}
	if g == nil || g.rdb == nil {
		return false, 0, ErrServiceUnavailable
	}
	if maxSeries <= 0 {
		maxSeries = g.maxActiveSeries
	}
	// Deduplicate within batch so Lua counts each unique hash once.
	seen := make(map[string]struct{}, len(seriesHashes))
	args := make([]any, 0, 4+len(seriesHashes))
	now := g.clk.Now().UTC()
	cutoff := now.Add(-DefaultActiveSeriesWindow).Unix()
	ttlSec := int64((DefaultActiveSeriesWindow + time.Hour) / time.Second)
	args = append(args, now.Unix(), cutoff, ttlSec, maxSeries)
	for _, sh := range seriesHashes {
		if _, ok := seen[sh]; ok {
			continue
		}
		seen[sh] = struct{}{}
		args = append(args, sh)
	}

	raw, err := activeSeriesScript.Run(ctx, g.rdb, []string{"series:active:" + orgID}, args...).Slice()
	if err != nil {
		return false, 0, ErrServiceUnavailable
	}
	if len(raw) != 2 {
		return false, 0, ErrServiceUnavailable
	}
	allowed := toInt64(raw[0]) == 1
	count := toInt64(raw[1])
	return allowed, count, nil
}

func telemetryDayKey(orgID string, now time.Time) string {
	return "quota:tevt:day:" + orgID + ":" + now.Format("2006-01-02")
}

func telemetryMonthKey(orgID string, now time.Time) string {
	return "quota:tevt:month:" + orgID + ":" + now.Format("2006-01")
}

// telemetryEventsReleaseScript subtracts from counters that still exist and
// never goes below zero.
var telemetryEventsReleaseScript = redis.NewScript(`
	for _, key in ipairs(KEYS) do
		local used = tonumber(redis.call('GET', key) or '0')
		local back = math.min(used, tonumber(ARGV[1]))
		if back > 0 then redis.call('DECRBY', key, back) end
	end
	return 1
`)

// ConsumeTelemetryEvents enforces daily (20,000) and monthly (100,000) quotas
// for generic telemetry events (ADR-016 §3.3). Fail-closed without Redis.
func (g *RedisGuard) ConsumeTelemetryEvents(ctx context.Context, orgID string, count, dayLimit, monthLimit int64) (bool, time.Duration, error) {
	if count <= 0 {
		return true, 0, nil
	}
	if g == nil || g.rdb == nil {
		return false, 0, ErrServiceUnavailable
	}
	if dayLimit <= 0 {
		dayLimit = DefaultTelemetryEventsPerDay
	}
	if monthLimit <= 0 {
		monthLimit = DefaultTelemetryEventsPerMonth
	}
	now := g.clk.Now().UTC()
	raw, err := telemetryEventsQuotaScript.Run(ctx, g.rdb,
		[]string{telemetryDayKey(orgID, now), telemetryMonthKey(orgID, now)},
		count, dayLimit, monthLimit,
		48*3600, 35*24*3600,
	).Slice()
	if err != nil || len(raw) != 4 {
		return false, 0, ErrServiceUnavailable
	}
	if toInt64(raw[0]) == 1 {
		return true, 0, nil
	}
	if toInt64(raw[1]) == 2 {
		nextMonth := time.Date(now.Year(), now.Month()+1, 1, 0, 0, 0, 0, time.UTC)
		return false, maxDuration(time.Second, nextMonth.Sub(now)), nil
	}
	nextDay := time.Date(now.Year(), now.Month(), now.Day()+1, 0, 0, 0, 0, time.UTC)
	return false, maxDuration(time.Second, nextDay.Sub(now)), nil
}

// AcquireQuerySlot claims one of the org's concurrent query slots (max 5).
func (g *RedisGuard) AcquireQuerySlot(ctx context.Context, orgID string) (release func(), err error) {
	if g == nil || g.rdb == nil {
		return func() {}, nil
	}
	tok, idErr := uuid.NewV7()
	if idErr != nil {
		return func() {}, nil //nolint:nilerr // read-path concurrency guard degrades gracefully if UUID generation fails
	}
	key := "metrics:qconc:" + orgID
	token := tok.String()
	nowMs := g.clk.Now().UTC().UnixMilli()
	leaseMs := int64(10 * time.Second / time.Millisecond)

	res, rErr := querySemaphoreAcquireScript.Run(ctx, g.rdb, []string{key}, nowMs, leaseMs, g.maxConcurrentRead, token).Int64()
	if rErr != nil {
		// Read path degrades gracefully if Redis is briefly unavailable.
		return func() {}, nil //nolint:nilerr // deliberate fail-open on read-path semaphore when Redis is unavailable
	}
	if res != 1 {
		return nil, &RetryableLimitError{
			Err:        ErrTooManyConcurrentQueries,
			Code:       "TOO_MANY_CONCURRENT_QUERIES",
			Message:    "Too many concurrent metric queries for this organization.",
			RetryAfter: 2 * time.Second,
		}
	}
	return func() {
		relCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), time.Second)
		defer cancel()
		_ = g.rdb.ZRem(relCtx, key, token).Err()
	}, nil
}

// GetCachedQuery returns a cached QueryResponse scoped strictly to orgID.
func (g *RedisGuard) GetCachedQuery(ctx context.Context, orgID string, cacheKey string) (*QueryResponse, bool) {
	if g == nil || g.rdb == nil {
		return nil, false
	}
	b, err := g.rdb.Get(ctx, "metrics:q:"+orgID+":"+cacheKey).Bytes()
	if err != nil || len(b) == 0 {
		return nil, false
	}
	var resp QueryResponse
	if json.Unmarshal(b, &resp) != nil {
		return nil, false
	}
	return &resp, true
}

// SetCachedQuery stores a QueryResponse scoped strictly to orgID with a short TTL.
func (g *RedisGuard) SetCachedQuery(ctx context.Context, orgID string, cacheKey string, resp *QueryResponse) {
	if g == nil || g.rdb == nil || resp == nil {
		return
	}
	b, err := json.Marshal(resp)
	if err != nil {
		return
	}
	_ = g.rdb.Set(ctx, "metrics:q:"+orgID+":"+cacheKey, b, g.cacheTTL).Err()
}

// QueryCacheHash produces a stable cache key for a tenant-scoped metric query.
func QueryCacheHash(req QueryRequest, step time.Duration, agg string) string {
	payload, _ := json.Marshal(struct {
		ProjectID     string            `json:"p"`
		EnvironmentID string            `json:"e"`
		Name          string            `json:"n"`
		From          int64             `json:"f"`
		To            int64             `json:"t"`
		Step          int64             `json:"s"`
		Agg           string            `json:"a"`
		Labels        map[string]string `json:"l"`
	}{
		ProjectID:     req.ProjectID,
		EnvironmentID: req.EnvironmentID,
		Name:          req.Name,
		From:          req.From.UTC().Unix(),
		To:            req.To.UTC().Unix(),
		Step:          int64(step / time.Second),
		Agg:           agg,
		Labels:        req.Labels,
	})
	sum := sha256.Sum256(payload)
	return hex.EncodeToString(sum[:16])
}

// ReleaseTelemetryEvents gives back quota taken by events that were not stored.
// Best effort: at worst the organization is charged for events it can resend.
func (g *RedisGuard) ReleaseTelemetryEvents(ctx context.Context, orgID string, count int64) {
	if g == nil || g.rdb == nil || count <= 0 {
		return
	}
	relCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), time.Second)
	defer cancel()
	now := g.clk.Now().UTC()
	_ = telemetryEventsReleaseScript.Run(relCtx, g.rdb, []string{telemetryDayKey(orgID, now), telemetryMonthKey(orgID, now)}, count).Err()
}

// IdempotencyKeyUsed reports whether a batch with this key was stored in the
// last 24 hours.
func (g *RedisGuard) IdempotencyKeyUsed(ctx context.Context, key string) (bool, error) {
	if g == nil || g.rdb == nil {
		return false, nil
	}
	n, err := g.rdb.Exists(ctx, key).Result()
	return n > 0, err
}

// MarkIdempotencyKeyUsed remembers the key of a stored batch for 24 hours. If
// it fails, the queue still refuses the key while it keeps the job, and each
// point is deduplicated by its event_id.
func (g *RedisGuard) MarkIdempotencyKeyUsed(ctx context.Context, key string) {
	if g == nil || g.rdb == nil {
		return
	}
	_ = g.rdb.Set(ctx, key, "1", DefaultDedupTTL).Err()
}

func toInt64(v any) int64 {
	switch x := v.(type) {
	case int64:
		return x
	case int:
		return int64(x)
	case string:
		n, _ := strconv.ParseInt(x, 10, 64)
		return n
	default:
		return 0
	}
}

func maxDuration(a, b time.Duration) time.Duration {
	if a > b {
		return a
	}
	return b
}
