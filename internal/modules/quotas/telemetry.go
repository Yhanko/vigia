package quotas

import (
	"context"
	"errors"
	"strconv"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
	"github.com/redis/go-redis/v9"

	"github.com/Yhanko/vigia/internal/platform/database"
	"github.com/Yhanko/vigia/internal/platform/database/sqlcgen"
)

// Daily resources of logs and traces (ADR-006 §3.7).
const (
	ResourceLogs           = "logs"
	ResourceSpans          = "spans"
	ResourceUnsampledSpans = "spans_unsampled"
)

var telemetryResources = []string{ResourceLogs, ResourceSpans, ResourceUnsampledSpans}

// consumeTelemetryScript checks the day of one resource and the minute of the
// organization, then adds to both. With a count of 0 it only checks.
// Returns {allowed (1|0), exceededWindow (0=none, 1=day, 2=minute), dayUsed}.
var consumeTelemetryScript = redis.NewScript(`
local day = tonumber(redis.call('GET', KEYS[1]) or '0')
local minute = tonumber(redis.call('GET', KEYS[2]) or '0')
local count = tonumber(ARGV[1])
local needed = math.max(count, 1)
if day + needed > tonumber(ARGV[2]) then return {0, 1, day} end
if minute + needed > tonumber(ARGV[3]) then return {0, 2, day} end
if count == 0 then return {1, 0, day} end
day = redis.call('INCRBY', KEYS[1], count)
if redis.call('TTL', KEYS[1]) < 0 then redis.call('EXPIRE', KEYS[1], tonumber(ARGV[4])) end
redis.call('INCRBY', KEYS[2], count)
redis.call('EXPIRE', KEYS[2], 120)
redis.call('SADD', KEYS[3], ARGV[5])
return {1, 0, day}
`)

// refundTelemetryScript takes from the counters that exist, never below 0.
var refundTelemetryScript = redis.NewScript(`
for i = 1, 2 do
  local cur = tonumber(redis.call('GET', KEYS[i]) or '0')
  if cur > 0 then redis.call('SET', KEYS[i], math.max(cur - tonumber(ARGV[1]), 0), 'KEEPTTL') end
end
return 1
`)

// ConsumeTelemetry takes count logs or spans from the organization's daily and
// per-minute limits, all or none. A count of 0 only asks whether there is any
// room left. Like event quotas it fails closed without Redis.
func (s *Service) ConsumeTelemetry(ctx context.Context, tenantID database.TenantID, resource string, count int64) (QuotaDecision, error) {
	if s.rdb == nil {
		return QuotaDecision{}, ErrServiceUnavailable
	}
	plan, err := s.GetPlan(ctx, tenantID)
	if err != nil {
		return QuotaDecision{}, err
	}
	limit := plan.MaxLogsPerDay
	if resource == ResourceSpans {
		limit = plan.MaxSpansPerDay
	}
	now := s.clk.Now().UTC()
	org := tenantID.String()
	day := telemetryDayKey(org, resource, now)
	if err := s.restoreTelemetryDay(ctx, tenantID, resource, now, day); err != nil {
		return QuotaDecision{}, err
	}
	raw, err := consumeTelemetryScript.Run(ctx, s.rdb,
		[]string{day, telemetryMinuteKey(org, now), dirtyOrgsRedisKey},
		count, limit, plan.MaxRecordsPerMin, dayKeyTTLSeconds, org).Slice()
	if err != nil || len(raw) != 3 {
		s.logger.Warn("redis unavailable during telemetry quota check (fail-closed)", "error", err)
		return QuotaDecision{}, ErrServiceUnavailable
	}
	dec := QuotaDecision{Allowed: toInt64(raw[0]) == 1, DayUsed: toInt64(raw[2]), DayLimit: int64(limit)}
	switch toInt64(raw[1]) {
	case 1:
		dec.Window, dec.RetryAfter = "day", retryAfterDuration(now, nextUTCDay(now))
	case 2:
		dec.Window, dec.RetryAfter = "minute", retryAfterDuration(now, now.Truncate(time.Minute).Add(time.Minute))
	}
	return dec, nil
}

// RefundTelemetry gives back what ConsumeTelemetry took, when the records were
// not queued after all. Best effort.
func (s *Service) RefundTelemetry(ctx context.Context, tenantID database.TenantID, resource string, count int64) {
	if s.rdb == nil || count <= 0 {
		return
	}
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 2*time.Second)
	defer cancel()
	now, org := s.clk.Now().UTC(), tenantID.String()
	keys := []string{telemetryDayKey(org, resource, now), telemetryMinuteKey(org, now)}
	if err := refundTelemetryScript.Run(ctx, s.rdb, keys, count).Err(); err != nil {
		s.logger.Warn("failed to refund telemetry quota (best effort)", "org_id", org, "error", err)
	}
}

// CountUnsampledSpans records spans left out by the trace sample. They use no
// quota. Best effort.
func (s *Service) CountUnsampledSpans(ctx context.Context, tenantID database.TenantID, count int64) {
	if s.rdb == nil || count <= 0 {
		return
	}
	now, org := s.clk.Now().UTC(), tenantID.String()
	key := telemetryDayKey(org, ResourceUnsampledSpans, now)
	if s.restoreTelemetryDay(ctx, tenantID, ResourceUnsampledSpans, now, key) != nil {
		return
	}
	pipe := s.rdb.TxPipeline()
	pipe.IncrBy(ctx, key, count)
	pipe.SAdd(ctx, dirtyOrgsRedisKey, org)
	if _, err := pipe.Exec(ctx); err != nil {
		s.logger.Warn("failed to count unsampled spans (best effort)", "org_id", org, "error", err)
	}
}

// restoreTelemetryDay seeds a missing day counter from usage_aggregates, after
// Redis lost it.
func (s *Service) restoreTelemetryDay(ctx context.Context, tenantID database.TenantID, resource string, now time.Time, key string) error {
	n, err := s.rdb.Exists(ctx, key).Result()
	if err != nil {
		return ErrServiceUnavailable
	}
	if n == 1 {
		return nil
	}
	org, err := parseUUID(tenantID.String())
	if err != nil {
		return err
	}
	var used int64
	err = database.WithTenantTx(ctx, s.pool, tenantID, func(tx pgx.Tx) (err error) {
		used, err = s.telemetryUsedTx(ctx, tx, org, resource, now)
		return err
	})
	if err != nil {
		return err
	}
	if s.rdb.SetNX(ctx, key, used, dayKeyTTLSeconds*time.Second).Err() != nil {
		return ErrServiceUnavailable
	}
	return nil
}

func (s *Service) telemetryUsedTx(ctx context.Context, tx pgx.Tx, org pgtype.UUID, resource string, now time.Time) (int64, error) {
	used, err := s.q.WithTx(tx).GetUsageAggregate(ctx, sqlcgen.GetUsageAggregateParams{
		OrganizationID: org, Resource: resource, PeriodKind: "day", PeriodStart: pgDate(now.Truncate(24 * time.Hour)),
	})
	if errors.Is(err, pgx.ErrNoRows) {
		return 0, nil
	}
	return used, err
}

// telemetryUsage returns today's use of each resource: the live counter, or
// the saved one when it is higher.
func (s *Service) telemetryUsage(ctx context.Context, tenantID database.TenantID, org pgtype.UUID, now time.Time) (map[string]int64, error) {
	out := make(map[string]int64, len(telemetryResources))
	err := database.WithTenantTx(ctx, s.pool, tenantID, func(tx pgx.Tx) error {
		for _, r := range telemetryResources {
			used, err := s.telemetryUsedTx(ctx, tx, org, r, now)
			if err != nil {
				return err
			}
			out[r] = used
		}
		return nil
	})
	if err != nil || s.rdb == nil {
		return out, err
	}
	for _, r := range telemetryResources {
		if v, err := s.rdb.Get(ctx, telemetryDayKey(tenantID.String(), r, now)).Int64(); err == nil {
			out[r] = max(out[r], v)
		}
	}
	return out, nil
}

// flushTelemetryTx saves today's counters of one organization.
func (s *Service) flushTelemetryTx(ctx context.Context, tx pgx.Tx, orgID string, org pgtype.UUID, now time.Time) error {
	for _, r := range telemetryResources {
		used, err := s.rdb.Get(ctx, telemetryDayKey(orgID, r, now)).Int64()
		if errors.Is(err, redis.Nil) || (err == nil && used == 0) {
			continue
		}
		if err != nil {
			return err
		}
		if err := s.q.WithTx(tx).UpsertUsageAggregate(ctx, sqlcgen.UpsertUsageAggregateParams{
			OrganizationID: org, Resource: r, PeriodKind: "day", PeriodStart: pgDate(now.Truncate(24 * time.Hour)),
			Used: used, UpdatedAt: pgtype.Timestamptz{Time: now, Valid: true},
		}); err != nil {
			return err
		}
	}
	return nil
}

func telemetryDayKey(orgID, resource string, now time.Time) string {
	return "quota:" + orgID + ":" + resource + ":" + now.UTC().Format("2006-01-02")
}

func telemetryMinuteKey(orgID string, now time.Time) string {
	return "quota:" + orgID + ":records:" + strconv.FormatInt(now.Unix()/60, 10)
}
