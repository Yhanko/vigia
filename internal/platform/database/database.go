// Package database manages the PostgreSQL/TimescaleDB pgx connection pool,
// transactions, and embedded goose migrations.
package database

import (
	"context"
	"fmt"
	"io/fs"
	"strconv"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/jackc/pgx/v5/stdlib"
	"github.com/pressly/goose/v3"
)

// PoolOptions configures connection pool sizing and per-statement timeouts for
// runtime connections (README §13.9). Migrations intentionally bypass
// StatementTimeout because DDL and index builds can take longer.
type PoolOptions struct {
	MaxConns         int32
	StatementTimeout time.Duration
	// Tracer optionally observes every query (spans and latency metrics).
	Tracer pgx.QueryTracer
}

const defaultMinConns int32 = 2

func parsePoolConfig(dsn string, opts PoolOptions) (*pgxpool.Config, error) {
	if opts.MaxConns <= 0 {
		return nil, fmt.Errorf("database: MaxConns must be > 0, got %d", opts.MaxConns)
	}

	cfg, err := pgxpool.ParseConfig(dsn)
	if err != nil {
		return nil, fmt.Errorf("parse database config: %w", err)
	}

	minConns := defaultMinConns
	if opts.MaxConns < minConns {
		minConns = opts.MaxConns
	}

	cfg.MaxConns = opts.MaxConns
	cfg.MinConns = minConns
	cfg.MaxConnLifetime = 30 * time.Minute
	cfg.MaxConnIdleTime = 5 * time.Minute
	cfg.HealthCheckPeriod = 30 * time.Second
	if opts.Tracer != nil {
		cfg.ConnConfig.Tracer = opts.Tracer
	}

	if opts.StatementTimeout > 0 {
		if cfg.ConnConfig.RuntimeParams == nil {
			cfg.ConnConfig.RuntimeParams = make(map[string]string)
		}
		cfg.ConnConfig.RuntimeParams["statement_timeout"] = strconv.FormatInt(opts.StatementTimeout.Milliseconds(), 10)
	}

	return cfg, nil
}

// NewPool creates a configured pgxpool.Pool and verifies connectivity with Ping.
func NewPool(ctx context.Context, dsn string, opts PoolOptions) (*pgxpool.Pool, error) {
	cfg, err := parsePoolConfig(dsn, opts)
	if err != nil {
		return nil, err
	}

	pool, err := pgxpool.NewWithConfig(ctx, cfg)
	if err != nil {
		return nil, fmt.Errorf("create database pool: %w", err)
	}

	pingCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	if err := pool.Ping(pingCtx); err != nil {
		pool.Close()
		return nil, fmt.Errorf("ping database: %w", err)
	}

	return pool, nil
}

// WithTx executes fn inside a PostgreSQL transaction, rolling back on error or panic.
func WithTx(ctx context.Context, pool *pgxpool.Pool, fn func(pgx.Tx) error) (err error) {
	tx, err := pool.Begin(ctx)
	if err != nil {
		return fmt.Errorf("begin tx: %w", err)
	}
	defer func() {
		if p := recover(); p != nil {
			_ = tx.Rollback(ctx)
			panic(p)
		}
		if err != nil {
			_ = tx.Rollback(ctx)
		}
	}()

	if err = fn(tx); err != nil {
		return err
	}
	if err = tx.Commit(ctx); err != nil {
		return fmt.Errorf("commit tx: %w", err)
	}
	return nil
}

// parseMigrateConfig parses a DSN for migrations without applying the runtime
// statement_timeout (DDL and index creation may legitimately take longer).
func parseMigrateConfig(dsn string) (*pgx.ConnConfig, error) {
	cfg, err := pgx.ParseConfig(dsn)
	if err != nil {
		return nil, fmt.Errorf("parse database config: %w", err)
	}
	delete(cfg.RuntimeParams, "statement_timeout")
	return cfg, nil
}

// Migrate runs goose database migrations (up, down, status, version) using
// SQL files embedded in fsys.
func Migrate(ctx context.Context, dsn string, fsys fs.FS, command string) error {
	cfg, err := parseMigrateConfig(dsn)
	if err != nil {
		return err
	}

	db := stdlib.OpenDB(*cfg)
	defer db.Close()

	pingCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	if err := db.PingContext(pingCtx); err != nil {
		return fmt.Errorf("ping database for migration: %w", err)
	}

	goose.SetBaseFS(fsys)
	if err := goose.SetDialect("postgres"); err != nil {
		return fmt.Errorf("set goose dialect: %w", err)
	}

	switch command {
	case "up":
		return goose.UpContext(ctx, db, ".")
	case "down":
		return goose.DownContext(ctx, db, ".")
	case "status":
		return goose.StatusContext(ctx, db, ".")
	case "version":
		v, err := goose.GetDBVersionContext(ctx, db)
		if err != nil {
			return err
		}
		fmt.Printf("migration version: %d\n", v)
		return nil
	default:
		return fmt.Errorf("unknown migrate command %q (supported: up, down, status, version)", command)
	}
}
