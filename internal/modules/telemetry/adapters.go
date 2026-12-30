package telemetry

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"sync"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/redis/go-redis/v9"
	"github.com/riverqueue/river"

	"github.com/Yhanko/vigia/internal/platform/clock"
	"github.com/Yhanko/vigia/internal/platform/database"
	"github.com/Yhanko/vigia/internal/platform/database/sqlcgen"
)

// RiverEnqueuer inserts jobs with River, in one transaction.
type RiverEnqueuer struct{ Client *river.Client[pgx.Tx] }

// Enqueue implements Enqueuer.
func (e RiverEnqueuer) Enqueue(ctx context.Context, args []river.JobArgs) error {
	params := make([]river.InsertManyParams, len(args))
	for i, a := range args {
		params[i] = river.InsertManyParams{Args: a}
	}
	_, err := e.Client.InsertMany(ctx, params)
	return err
}

// RequestState says whether a request was seen before.
type RequestState int

// States of a request.
const (
	RequestNew RequestState = iota
	RequestPending
	RequestDone
)

// RequestLog recognises a request that a client repeats because the answer was
// lost (ADR-006 §3.5).
type RequestLog interface {
	Begin(ctx context.Context, key string) (RequestState, error)
	Done(ctx context.Context, key string)
	Forget(ctx context.Context, key string)
}

const (
	pendingTTL = 30 * time.Second
	doneTTL    = 10 * time.Minute
)

// RedisRequestLog keeps requests in Redis.
type RedisRequestLog struct {
	Client *redis.Client
	Logger *slog.Logger
}

// Begin implements RequestLog.
func (l RedisRequestLog) Begin(ctx context.Context, key string) (RequestState, error) {
	ok, err := l.Client.SetNX(ctx, key, "pending", pendingTTL).Result()
	if err != nil || ok {
		return RequestNew, err
	}
	v, err := l.Client.Get(ctx, key).Result()
	switch {
	case errors.Is(err, redis.Nil):
		return RequestPending, nil // ended just now: the client tries again
	case err != nil:
		return RequestNew, err
	case v == "done":
		return RequestDone, nil
	default:
		return RequestPending, nil
	}
}

// Done implements RequestLog.
func (l RedisRequestLog) Done(ctx context.Context, key string) {
	l.finish(ctx, func(ctx context.Context) error { return l.Client.Set(ctx, key, "done", doneTTL).Err() })
}

// Forget implements RequestLog.
func (l RedisRequestLog) Forget(ctx context.Context, key string) {
	l.finish(ctx, func(ctx context.Context) error { return l.Client.Del(ctx, key).Err() })
}

func (l RedisRequestLog) finish(ctx context.Context, fn func(context.Context) error) {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 2*time.Second)
	defer cancel()
	if err := fn(ctx); err != nil {
		l.Logger.WarnContext(ctx, "telemetry request log not updated", "error", err)
	}
}

const (
	sampleTTL        = time.Minute
	maxCachedSamples = 10_000
)

// ProjectSampler reads the trace sample of projects, cached for a minute.
type ProjectSampler struct {
	pool *pgxpool.Pool
	clk  clock.Clock

	mu    sync.Mutex
	cache map[string]cachedSample
}

type cachedSample struct {
	percent int
	until   time.Time
}

// NewProjectSampler returns a ProjectSampler.
func NewProjectSampler(pool *pgxpool.Pool, clk clock.Clock) *ProjectSampler {
	return &ProjectSampler{pool: pool, clk: clk, cache: map[string]cachedSample{}}
}

// SamplePercent implements Sampler.
func (s *ProjectSampler) SamplePercent(ctx context.Context, tenant database.TenantID, projectID string) (int, error) {
	now := s.clk.Now()
	s.mu.Lock()
	c, ok := s.cache[projectID]
	s.mu.Unlock()
	if ok && now.Before(c.until) {
		return c.percent, nil
	}
	org, project, err := parseTwo(tenant.String(), projectID)
	if err != nil {
		return 0, err
	}
	var percent int16
	err = database.WithTenantTx(ctx, s.pool, tenant, func(tx pgx.Tx) (err error) {
		percent, err = sqlcgen.New(tx).GetTraceSamplePercent(ctx, sqlcgen.GetTraceSamplePercentParams{OrganizationID: org, ID: project})
		return err
	})
	if err != nil {
		return 0, fmt.Errorf("trace sample: %w", err)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.cache) >= maxCachedSamples {
		clear(s.cache)
	}
	s.cache[projectID] = cachedSample{int(percent), now.Add(sampleTTL)}
	return int(percent), nil
}
