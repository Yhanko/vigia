package database

import (
	"context"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/Yhanko/vigia/internal/platform/metrics"
)

// StorageStatsReader implements metrics.StorageStatsSource. Everything it
// reads is platform-wide and holds no tenant data.
type StorageStatsReader struct {
	Pool *pgxpool.Pool
}

// StorageStats reads one snapshot.
func (r StorageStatsReader) StorageStats(ctx context.Context) (metrics.StorageStats, error) {
	var st metrics.StorageStats
	err := r.Pool.QueryRow(ctx, `
		SELECT pg_database_size(current_database()),
		       (SELECT count(*) FROM pg_stat_activity WHERE datname = current_database()),
		       current_setting('max_connections')::bigint
	`).Scan(&st.DatabaseBytes, &st.Connections, &st.MaxConnections)
	if err != nil {
		return st, fmt.Errorf("database: storage stats: %w", err)
	}
	if st.OldestChunk, err = r.timesByName(ctx, `
		SELECT hypertable_name::text, min(range_start)
		FROM timescaledb_information.chunks
		WHERE range_start IS NOT NULL
		GROUP BY 1`); err != nil {
		return st, fmt.Errorf("database: oldest chunks: %w", err)
	}
	if st.Heartbeats, err = r.timesByName(ctx, `SELECT name, last_success_at FROM platform_heartbeats`); err != nil {
		return st, fmt.Errorf("database: heartbeats: %w", err)
	}
	return st, nil
}

func (r StorageStatsReader) timesByName(ctx context.Context, sql string) (map[string]time.Time, error) {
	rows, err := r.Pool.Query(ctx, sql)
	if err != nil {
		return nil, err
	}
	out := map[string]time.Time{}
	var name string
	var at time.Time
	_, err = pgx.ForEachRow(rows, []any{&name, &at}, func() error {
		out[name] = at
		return nil
	})
	return out, err
}
