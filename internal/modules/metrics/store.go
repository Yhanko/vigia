package metrics

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"sort"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/Yhanko/vigia/internal/platform/database"
)

// MetricsWriter persists deduplicated metric batches and updates metrics_1m.
type MetricsWriter interface {
	WriteMetricBatch(ctx context.Context, tenantID database.TenantID, projectID, envID string, points []NormalizedMetricPoint) (inserted int, err error)
}

// MetricsReader reads aggregated and raw metric series under tenant isolation.
type MetricsReader interface {
	QuerySeries(ctx context.Context, tenantID database.TenantID, req QueryRequest, step time.Duration, agg string) ([]SeriesResult, error)
	MetricHistory(ctx context.Context, tenantID database.TenantID, req HistoryRequest) ([]HistoryPoint, error)
	ListMetricNames(ctx context.Context, tenantID database.TenantID, projectID, envID, prefix string, limit int) ([]MetricNameSummary, error)
}

// EventTelemetryStore persists and lists generic telemetry events (ADR-016).
type EventTelemetryStore interface {
	WriteEventBatch(ctx context.Context, tenantID database.TenantID, projectID, envID string, events []NormalizedTelemetryEvent) (inserted int, err error)
	ListTelemetryEvents(ctx context.Context, tenantID database.TenantID, req ListEventsRequest) ([]TelemetryEventRecord, error)
}

// RetentionSweeper drops expired telemetry chunks and purges old dedup rows.
type RetentionSweeper interface {
	DropOldTelemetryChunks(ctx context.Context, now time.Time) (droppedMetrics, dropped1m, droppedEvents int, err error)
	PurgeDedupBatch(ctx context.Context, now time.Time, batchLimit int) (deletedMetricIDs, deletedEventIDs int64, err error)
}

// TelemetryStore is the ClickHouse-ready storage abstraction (ADR-007 §3.5, README §8.5).
type TelemetryStore interface {
	MetricsWriter
	MetricsReader
	EventTelemetryStore
	RetentionSweeper
}

// PostgresTelemetryStore implements TelemetryStore on TimescaleDB/PostgreSQL with RLS.
type PostgresTelemetryStore struct {
	pool *pgxpool.Pool
}

// NewPostgresTelemetryStore constructs a PostgreSQL/TimescaleDB TelemetryStore.
func NewPostgresTelemetryStore(pool *pgxpool.Pool) *PostgresTelemetryStore {
	return &PostgresTelemetryStore{pool: pool}
}

type aggKey struct {
	seriesHex string
	bucket    time.Time
}

type aggRow struct {
	bucket     time.Time
	name       string
	metricType string
	labelsJSON []byte
	seriesHash []byte
	sum        float64
	count      int64
	min        float64
	max        float64
}

// WriteMetricBatch deduplicates via metric_event_ids, bulk-copies new points
// into `metrics`, and transactionally upserts pre-aggregated 1-minute roll-ups
// into `metrics_1m` inside a single WithTenantTx (ADR-007 §3.1, CTO #86).
func (s *PostgresTelemetryStore) WriteMetricBatch(
	ctx context.Context,
	tenantID database.TenantID,
	projectID, envID string,
	points []NormalizedMetricPoint,
) (int, error) {
	if len(points) == 0 {
		return 0, nil
	}
	orgUUID, err := uuid.Parse(tenantID.String())
	if err != nil {
		return 0, fmt.Errorf("metrics: invalid organization_id: %w", err)
	}
	projUUID, err := uuid.Parse(projectID)
	if err != nil {
		return 0, fmt.Errorf("metrics: invalid project_id: %w", err)
	}
	var envUUID *uuid.UUID
	if envID != "" {
		u, pErr := uuid.Parse(envID)
		if pErr != nil {
			return 0, fmt.Errorf("metrics: invalid environment_id: %w", pErr)
		}
		envUUID = &u
	}

	var insertedCount int
	err = database.WithTenantTx(ctx, s.pool, tenantID, func(tx pgx.Tx) error {
		// 1. Durable deduplication inside the same transaction (prevents double-counting on retries).
		eventIDs := make([]string, 0, len(points))
		seenInBatch := make(map[string]struct{}, len(points))
		dedupCandidates := make([]NormalizedMetricPoint, 0, len(points))
		for _, pt := range points {
			if _, dup := seenInBatch[pt.EventID]; dup {
				continue
			}
			seenInBatch[pt.EventID] = struct{}{}
			eventIDs = append(eventIDs, pt.EventID)
			dedupCandidates = append(dedupCandidates, pt)
		}

		rows, qErr := tx.Query(ctx, `
			INSERT INTO metric_event_ids (organization_id, project_id, event_id, received_at)
			SELECT $1, $2, eid, now()
			FROM unnest($3::text[]) AS t(eid)
			ON CONFLICT (organization_id, project_id, event_id) DO NOTHING
			RETURNING event_id
		`, orgUUID, projUUID, eventIDs)
		if qErr != nil {
			return fmt.Errorf("dedup metric_event_ids: %w", qErr)
		}
		accepted := make(map[string]struct{}, len(dedupCandidates))
		for rows.Next() {
			var eid string
			if sErr := rows.Scan(&eid); sErr != nil {
				rows.Close()
				return fmt.Errorf("scan dedup event_id: %w", sErr)
			}
			accepted[eid] = struct{}{}
		}
		rows.Close()
		if rErr := rows.Err(); rErr != nil {
			return fmt.Errorf("iterate dedup event_ids: %w", rErr)
		}

		fresh := make([]NormalizedMetricPoint, 0, len(accepted))
		for _, pt := range dedupCandidates {
			if _, ok := accepted[pt.EventID]; ok {
				fresh = append(fresh, pt)
			}
		}
		if len(fresh) == 0 {
			return nil
		}

		// 2. Bulk multi-row insert into `metrics` hypertable via unnest (compatible with FORCE RLS).
		times := make([]time.Time, 0, len(fresh))
		receivedAts := make([]time.Time, 0, len(fresh))
		names := make([]string, 0, len(fresh))
		values := make([]float64, 0, len(fresh))
		types := make([]string, 0, len(fresh))
		units := make([]string, 0, len(fresh))
		labelsList := make([][]byte, 0, len(fresh))
		hashes := make([][]byte, 0, len(fresh))
		aggMap := make(map[aggKey]*aggRow, len(fresh))
		for _, pt := range fresh {
			lblJSON, mErr := json.Marshal(pt.Labels)
			if mErr != nil {
				return fmt.Errorf("marshal metric labels: %w", mErr)
			}
			times = append(times, pt.OccurredAt.UTC())
			receivedAts = append(receivedAts, pt.ReceivedAt.UTC())
			names = append(names, pt.Name)
			values = append(values, pt.Value)
			types = append(types, pt.Type)
			units = append(units, pt.Unit)
			labelsList = append(labelsList, lblJSON)
			hashes = append(hashes, pt.SeriesHash)

			bucket := pt.OccurredAt.UTC().Truncate(time.Minute)
			k := aggKey{seriesHex: SeriesHashHex(pt.SeriesHash), bucket: bucket}
			if cur, exists := aggMap[k]; exists {
				cur.sum += pt.Value
				cur.count++
				if pt.Value < cur.min {
					cur.min = pt.Value
				}
				if pt.Value > cur.max {
					cur.max = pt.Value
				}
			} else {
				aggMap[k] = &aggRow{
					bucket:     bucket,
					name:       pt.Name,
					metricType: pt.Type,
					labelsJSON: lblJSON,
					seriesHash: pt.SeriesHash,
					sum:        pt.Value,
					count:      1,
					min:        pt.Value,
					max:        pt.Value,
				}
			}
		}

		if _, iErr := tx.Exec(ctx, `
			INSERT INTO metrics (
				time, received_at, organization_id, project_id, environment_id,
				name, value, type, unit, labels, series_hash
			)
			SELECT u.t, u.ra, $1, $2, $3, u.n, u.v, u.tp, u.un, u.lb, u.sh
			FROM unnest(
				$4::timestamptz[], $5::timestamptz[], $6::text[], $7::double precision[],
				$8::text[], $9::text[], $10::jsonb[], $11::bytea[]
			) AS u(t, ra, n, v, tp, un, lb, sh)
		`, orgUUID, projUUID, envUUID, times, receivedAts, names, values, types, units, labelsList, hashes); iErr != nil {
			return fmt.Errorf("insert metrics batch: %w", iErr)
		}

		// 3. Sort pre-aggregated roll-up keys deterministically to avoid ON CONFLICT deadlocks.
		aggList := make([]*aggRow, 0, len(aggMap))
		for _, row := range aggMap {
			aggList = append(aggList, row)
		}
		sort.Slice(aggList, func(i, j int) bool {
			if cmp := bytes.Compare(aggList[i].seriesHash, aggList[j].seriesHash); cmp != 0 {
				return cmp < 0
			}
			return aggList[i].bucket.Before(aggList[j].bucket)
		})

		batch := &pgx.Batch{}
		const upsertSQL = `
			INSERT INTO metrics_1m (
				bucket, organization_id, project_id, environment_id,
				name, type, labels, series_hash, sum, count, min, max
			) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12)
			ON CONFLICT (organization_id, project_id, environment_id, series_hash, bucket)
			DO UPDATE SET
				sum   = metrics_1m.sum + EXCLUDED.sum,
				count = metrics_1m.count + EXCLUDED.count,
				min   = LEAST(metrics_1m.min, EXCLUDED.min),
				max   = GREATEST(metrics_1m.max, EXCLUDED.max)
		`
		for _, row := range aggList {
			batch.Queue(
				upsertSQL,
				row.bucket, orgUUID, projUUID, envUUID,
				row.name, row.metricType, row.labelsJSON, row.seriesHash,
				row.sum, row.count, row.min, row.max,
			)
		}
		br := tx.SendBatch(ctx, batch)
		for range aggList {
			if _, eErr := br.Exec(); eErr != nil {
				_ = br.Close()
				return fmt.Errorf("upsert metrics_1m: %w", eErr)
			}
		}
		if bErr := br.Close(); bErr != nil {
			return fmt.Errorf("close metrics_1m batch: %w", bErr)
		}

		insertedCount = len(fresh)
		return nil
	})
	return insertedCount, err
}

// QuerySeries executes a time-bucketed query against metrics_1m with a 3s
// statement_timeout, computing avg = sum/count on read (ADR-007 §3.1 & §3.4).
func (s *PostgresTelemetryStore) QuerySeries(
	ctx context.Context,
	tenantID database.TenantID,
	req QueryRequest,
	step time.Duration,
	agg string,
) ([]SeriesResult, error) {
	orgUUID, err := uuid.Parse(tenantID.String())
	if err != nil {
		return nil, ErrInvalidInput
	}
	projUUID, err := uuid.Parse(req.ProjectID)
	if err != nil {
		return nil, ErrInvalidInput
	}
	var envUUID *uuid.UUID
	if req.EnvironmentID != "" {
		u, pErr := uuid.Parse(req.EnvironmentID)
		if pErr != nil {
			return nil, ErrInvalidInput
		}
		envUUID = &u
	}
	var labelsFilterJSON []byte
	if len(req.Labels) > 0 {
		labelsFilterJSON, err = json.Marshal(req.Labels)
		if err != nil {
			return nil, ErrInvalidInput
		}
	}

	var valueExpr string
	switch agg {
	case "sum":
		valueExpr = "SUM(m.sum)"
	case "min":
		valueExpr = "MIN(m.min)"
	case "max":
		valueExpr = "MAX(m.max)"
	case "count":
		valueExpr = "SUM(m.count)::double precision"
	default: // "avg"
		valueExpr = "SUM(m.sum) / NULLIF(SUM(m.count), 0)::double precision"
	}

	stepSeconds := int64(step / time.Second)
	var series []SeriesResult
	err = database.WithTenantTx(ctx, s.pool, tenantID, func(tx pgx.Tx) error {
		if _, sErr := tx.Exec(ctx, "SET LOCAL statement_timeout = '3000ms'"); sErr != nil {
			return sErr
		}
		// Select up to MaxQuerySeries (50) matching series first, then aggregate their buckets.
		query := fmt.Sprintf(`
			WITH matched_series AS (
				SELECT DISTINCT m.series_hash
				FROM metrics_1m m
				WHERE m.organization_id = $1
				  AND m.project_id = $2
				  AND ($3::uuid IS NULL OR m.environment_id = $3)
				  AND m.name = $4
				  AND m.bucket >= $5
				  AND m.bucket < $6
				  AND ($7::jsonb IS NULL OR m.labels @> $7::jsonb)
				ORDER BY m.series_hash
				LIMIT %d
			)
			SELECT m.series_hash,
			       m.type,
			       m.labels,
			       time_bucket(make_interval(secs => $8::double precision), m.bucket) AS bkt,
			       %s AS val,
			       SUM(m.count)::bigint AS cnt
			FROM metrics_1m m
			JOIN matched_series ms ON ms.series_hash = m.series_hash
			WHERE m.organization_id = $1
			  AND m.project_id = $2
			  AND ($3::uuid IS NULL OR m.environment_id = $3)
			  AND m.name = $4
			  AND m.bucket >= $5
			  AND m.bucket < $6
			  AND ($7::jsonb IS NULL OR m.labels @> $7::jsonb)
			GROUP BY m.series_hash, m.type, m.labels, bkt
			ORDER BY m.series_hash, bkt ASC
		`, MaxQuerySeries, valueExpr)

		rows, qErr := tx.Query(ctx, query,
			orgUUID, projUUID, envUUID, req.Name,
			req.From.UTC(), req.To.UTC(), labelsFilterJSON, stepSeconds,
		)
		if qErr != nil {
			return qErr
		}
		defer rows.Close()

		bySeries := make(map[string]*SeriesResult)
		order := make([]string, 0)
		for rows.Next() {
			var (
				sHash    []byte
				mType    string
				lblBytes []byte
				bkt      time.Time
				val      float64
				cnt      int64
			)
			if sErr := rows.Scan(&sHash, &mType, &lblBytes, &bkt, &val, &cnt); sErr != nil {
				return sErr
			}
			key := SeriesHashHex(sHash)
			sr, ok := bySeries[key]
			if !ok {
				lbls := map[string]string{}
				if len(lblBytes) > 0 {
					_ = json.Unmarshal(lblBytes, &lbls)
				}
				sr = &SeriesResult{
					Name:   req.Name,
					Type:   mType,
					Labels: lbls,
				}
				bySeries[key] = sr
				order = append(order, key)
			}
			if len(sr.Points) < MaxQueryPoints {
				sr.Points = append(sr.Points, DataPoint{
					Timestamp: bkt.UTC(),
					Value:     val,
					Count:     cnt,
				})
			}
		}
		if rErr := rows.Err(); rErr != nil {
			return rErr
		}
		series = make([]SeriesResult, 0, len(order))
		for _, k := range order {
			series = append(series, *bySeries[k])
		}
		return nil
	})
	return series, err
}

// MetricHistory returns raw metric points from `metrics` (range <= 24h, limit <= 1500).
func (s *PostgresTelemetryStore) MetricHistory(
	ctx context.Context,
	tenantID database.TenantID,
	req HistoryRequest,
) ([]HistoryPoint, error) {
	orgUUID, err := uuid.Parse(tenantID.String())
	if err != nil {
		return nil, ErrInvalidInput
	}
	projUUID, err := uuid.Parse(req.ProjectID)
	if err != nil {
		return nil, ErrInvalidInput
	}
	var envUUID *uuid.UUID
	if req.EnvironmentID != "" {
		u, pErr := uuid.Parse(req.EnvironmentID)
		if pErr != nil {
			return nil, ErrInvalidInput
		}
		envUUID = &u
	}
	var labelsFilterJSON []byte
	if len(req.Labels) > 0 {
		labelsFilterJSON, err = json.Marshal(req.Labels)
		if err != nil {
			return nil, ErrInvalidInput
		}
	}
	limit := req.Limit
	if limit <= 0 || limit > MaxQueryPoints {
		limit = 200
	}

	var out []HistoryPoint
	err = database.WithTenantTx(ctx, s.pool, tenantID, func(tx pgx.Tx) error {
		if _, sErr := tx.Exec(ctx, "SET LOCAL statement_timeout = '3000ms'"); sErr != nil {
			return sErr
		}
		rows, qErr := tx.Query(ctx, `
			SELECT time, value, type, unit, labels
			FROM metrics
			WHERE organization_id = $1
			  AND project_id = $2
			  AND ($3::uuid IS NULL OR environment_id = $3)
			  AND name = $4
			  AND time >= $5
			  AND time < $6
			  AND ($7::jsonb IS NULL OR labels @> $7::jsonb)
			ORDER BY time DESC
			LIMIT $8
		`, orgUUID, projUUID, envUUID, req.Name, req.From.UTC(), req.To.UTC(), labelsFilterJSON, limit)
		if qErr != nil {
			return qErr
		}
		defer rows.Close()

		out = make([]HistoryPoint, 0)
		for rows.Next() {
			var (
				pt       HistoryPoint
				lblBytes []byte
			)
			if sErr := rows.Scan(&pt.Time, &pt.Value, &pt.Type, &pt.Unit, &lblBytes); sErr != nil {
				return sErr
			}
			pt.Time = pt.Time.UTC()
			pt.Labels = map[string]string{}
			if len(lblBytes) > 0 {
				_ = json.Unmarshal(lblBytes, &pt.Labels)
			}
			out = append(out, pt)
		}
		return rows.Err()
	})
	return out, err
}

// ListMetricNames lists distinct metric names seen in metrics_1m over the last 31 days.
func (s *PostgresTelemetryStore) ListMetricNames(
	ctx context.Context,
	tenantID database.TenantID,
	projectID, envID, prefix string,
	limit int,
) ([]MetricNameSummary, error) {
	orgUUID, err := uuid.Parse(tenantID.String())
	if err != nil {
		return nil, ErrInvalidInput
	}
	projUUID, err := uuid.Parse(projectID)
	if err != nil {
		return nil, ErrInvalidInput
	}
	var envUUID *uuid.UUID
	if envID != "" {
		u, pErr := uuid.Parse(envID)
		if pErr != nil {
			return nil, ErrInvalidInput
		}
		envUUID = &u
	}
	if limit <= 0 || limit > 200 {
		limit = 100
	}

	var out []MetricNameSummary
	err = database.WithTenantTx(ctx, s.pool, tenantID, func(tx pgx.Tx) error {
		if _, sErr := tx.Exec(ctx, "SET LOCAL statement_timeout = '3000ms'"); sErr != nil {
			return sErr
		}
		rows, qErr := tx.Query(ctx, `
			SELECT DISTINCT name, type
			FROM metrics_1m
			WHERE organization_id = $1
			  AND project_id = $2
			  AND ($3::uuid IS NULL OR environment_id = $3)
			  AND bucket >= now() - INTERVAL '31 days'
			  AND ($4 = '' OR starts_with(name, $4))
			ORDER BY name ASC
			LIMIT $5
		`, orgUUID, projUUID, envUUID, prefix, limit)
		if qErr != nil {
			return qErr
		}
		defer rows.Close()

		out = make([]MetricNameSummary, 0)
		for rows.Next() {
			var item MetricNameSummary
			if sErr := rows.Scan(&item.Name, &item.Type); sErr != nil {
				return sErr
			}
			out = append(out, item)
		}
		return rows.Err()
	})
	return out, err
}

// WriteEventBatch deduplicates via telemetry_event_ids and bulk-copies new
// generic events into `telemetry_events` inside one WithTenantTx (ADR-016 §3.2).
func (s *PostgresTelemetryStore) WriteEventBatch(
	ctx context.Context,
	tenantID database.TenantID,
	projectID, envID string,
	events []NormalizedTelemetryEvent,
) (int, error) {
	if len(events) == 0 {
		return 0, nil
	}
	orgUUID, err := uuid.Parse(tenantID.String())
	if err != nil {
		return 0, fmt.Errorf("metrics: invalid organization_id: %w", err)
	}
	projUUID, err := uuid.Parse(projectID)
	if err != nil {
		return 0, fmt.Errorf("metrics: invalid project_id: %w", err)
	}
	var envUUID *uuid.UUID
	if envID != "" {
		u, pErr := uuid.Parse(envID)
		if pErr != nil {
			return 0, fmt.Errorf("metrics: invalid environment_id: %w", pErr)
		}
		envUUID = &u
	}

	var insertedCount int
	err = database.WithTenantTx(ctx, s.pool, tenantID, func(tx pgx.Tx) error {
		eventIDs := make([]string, 0, len(events))
		seen := make(map[string]struct{}, len(events))
		candidates := make([]NormalizedTelemetryEvent, 0, len(events))
		for _, ev := range events {
			if _, dup := seen[ev.EventID]; dup {
				continue
			}
			seen[ev.EventID] = struct{}{}
			eventIDs = append(eventIDs, ev.EventID)
			candidates = append(candidates, ev)
		}

		rows, qErr := tx.Query(ctx, `
			INSERT INTO telemetry_event_ids (organization_id, project_id, event_id, received_at)
			SELECT $1, $2, eid, now()
			FROM unnest($3::text[]) AS t(eid)
			ON CONFLICT (organization_id, project_id, event_id) DO NOTHING
			RETURNING event_id
		`, orgUUID, projUUID, eventIDs)
		if qErr != nil {
			return fmt.Errorf("dedup telemetry_event_ids: %w", qErr)
		}
		accepted := make(map[string]struct{}, len(candidates))
		for rows.Next() {
			var eid string
			if sErr := rows.Scan(&eid); sErr != nil {
				rows.Close()
				return fmt.Errorf("scan telemetry event_id: %w", sErr)
			}
			accepted[eid] = struct{}{}
		}
		rows.Close()
		if rErr := rows.Err(); rErr != nil {
			return fmt.Errorf("iterate telemetry event_ids: %w", rErr)
		}

		rowIDs := make([]uuid.UUID, 0, len(accepted))
		evIDs := make([]string, 0, len(accepted))
		schemaVers := make([]int16, 0, len(accepted))
		sources := make([]string, 0, len(accepted))
		evTypes := make([]string, 0, len(accepted))
		severities := make([]string, 0, len(accepted))
		titles := make([]string, 0, len(accepted))
		services := make([]string, 0, len(accepted))
		hosts := make([]string, 0, len(accepted))
		traceIDs := make([]string, 0, len(accepted))
		spanIDs := make([]string, 0, len(accepted))
		occurredAts := make([]time.Time, 0, len(accepted))
		receivedAts := make([]time.Time, 0, len(accepted))
		attrsList := make([][]byte, 0, len(accepted))

		for _, ev := range candidates {
			if _, ok := accepted[ev.EventID]; !ok {
				continue
			}
			id, idErr := uuid.NewV7()
			if idErr != nil {
				return fmt.Errorf("generate telemetry event uuid: %w", idErr)
			}
			attrBytes, mErr := json.Marshal(ev.Attributes)
			if mErr != nil {
				return fmt.Errorf("marshal event attributes: %w", mErr)
			}
			rowIDs = append(rowIDs, id)
			evIDs = append(evIDs, ev.EventID)
			schemaVers = append(schemaVers, ev.SchemaVersion)
			sources = append(sources, ev.Source)
			evTypes = append(evTypes, ev.EventType)
			severities = append(severities, ev.Severity)
			titles = append(titles, ev.Title)
			services = append(services, ev.ServiceName)
			hosts = append(hosts, ev.HostName)
			traceIDs = append(traceIDs, ev.TraceID)
			spanIDs = append(spanIDs, ev.SpanID)
			occurredAts = append(occurredAts, ev.OccurredAt.UTC())
			receivedAts = append(receivedAts, ev.ReceivedAt.UTC())
			attrsList = append(attrsList, attrBytes)
		}
		if len(rowIDs) == 0 {
			return nil
		}

		if _, iErr := tx.Exec(ctx, `
			INSERT INTO telemetry_events (
				id, organization_id, project_id, environment_id,
				event_id, schema_version, source, event_type,
				severity, title, service_name, host_name,
				trace_id, span_id, occurred_at, received_at, attributes
			)
			SELECT u.id, $1, $2, $3,
			       u.eid, u.sv, u.src, u.et,
			       u.sev, u.ttl, u.svc, u.hst,
			       u.tid, u.sid, u.oa, u.ra, u.at
			FROM unnest(
				$4::uuid[], $5::text[], $6::smallint[], $7::text[], $8::text[],
				$9::text[], $10::text[], $11::text[], $12::text[],
				$13::text[], $14::text[], $15::timestamptz[], $16::timestamptz[], $17::jsonb[]
			) AS u(id, eid, sv, src, et, sev, ttl, svc, hst, tid, sid, oa, ra, at)
		`, orgUUID, projUUID, envUUID,
			rowIDs, evIDs, schemaVers, sources, evTypes,
			severities, titles, services, hosts,
			traceIDs, spanIDs, occurredAts, receivedAts, attrsList); iErr != nil {
			return fmt.Errorf("insert telemetry_events batch: %w", iErr)
		}
		insertedCount = len(rowIDs)
		return nil
	})
	return insertedCount, err
}

// ListTelemetryEvents lists generic telemetry events with cursor pagination
// and a 3s statement_timeout (ADR-016 §3.4).
func (s *PostgresTelemetryStore) ListTelemetryEvents(
	ctx context.Context,
	tenantID database.TenantID,
	req ListEventsRequest,
) ([]TelemetryEventRecord, error) {
	orgUUID, err := uuid.Parse(tenantID.String())
	if err != nil {
		return nil, ErrInvalidInput
	}
	projUUID, err := uuid.Parse(req.ProjectID)
	if err != nil {
		return nil, ErrInvalidInput
	}
	var envUUID *uuid.UUID
	if req.EnvironmentID != "" {
		u, pErr := uuid.Parse(req.EnvironmentID)
		if pErr != nil {
			return nil, ErrInvalidInput
		}
		envUUID = &u
	}
	var cursorID *uuid.UUID
	if req.CursorID != "" {
		u, pErr := uuid.Parse(req.CursorID)
		if pErr != nil {
			return nil, ErrInvalidInput
		}
		cursorID = &u
	}
	limit := req.Limit
	if limit <= 0 || limit > 200 {
		limit = 50
	}

	var out []TelemetryEventRecord
	err = database.WithTenantTx(ctx, s.pool, tenantID, func(tx pgx.Tx) error {
		if _, sErr := tx.Exec(ctx, "SET LOCAL statement_timeout = '3000ms'"); sErr != nil {
			return sErr
		}
		rows, qErr := tx.Query(ctx, `
			SELECT id, project_id, environment_id, event_id, schema_version, source,
			       event_type, severity, title, service_name, host_name,
			       trace_id, span_id, occurred_at, received_at, attributes
			FROM telemetry_events
			WHERE organization_id = $1
			  AND project_id = $2
			  AND ($3::uuid IS NULL OR environment_id = $3)
			  AND ($4 = '' OR event_type = $4)
			  AND ($5 = '' OR severity = $5)
			  AND ($6 = '' OR service_name = $6)
			  AND received_at >= $7
			  AND received_at < $8
			  AND ($9::timestamptz IS NULL OR (received_at, id) < ($9, $10))
			ORDER BY received_at DESC, id DESC
			LIMIT $11
		`, orgUUID, projUUID, envUUID, req.EventType, req.Severity, req.ServiceName,
			req.From.UTC(), req.To.UTC(), req.CursorTime, cursorID, limit)
		if qErr != nil {
			return qErr
		}
		defer rows.Close()

		out = make([]TelemetryEventRecord, 0)
		for rows.Next() {
			var (
				rec       TelemetryEventRecord
				idVal     uuid.UUID
				projVal   uuid.UUID
				envVal    *uuid.UUID
				attrBytes []byte
			)
			if sErr := rows.Scan(
				&idVal, &projVal, &envVal, &rec.EventID, &rec.SchemaVersion, &rec.Source,
				&rec.EventType, &rec.Severity, &rec.Title, &rec.ServiceName, &rec.HostName,
				&rec.TraceID, &rec.SpanID, &rec.OccurredAt, &rec.ReceivedAt, &attrBytes,
			); sErr != nil {
				return sErr
			}
			rec.ID = idVal.String()
			rec.ProjectID = projVal.String()
			if envVal != nil {
				rec.EnvironmentID = envVal.String()
			}
			rec.OccurredAt = rec.OccurredAt.UTC()
			rec.ReceivedAt = rec.ReceivedAt.UTC()
			rec.Attributes = map[string]any{}
			if len(attrBytes) > 0 {
				_ = json.Unmarshal(attrBytes, &rec.Attributes)
			}
			out = append(out, rec)
		}
		return rows.Err()
	})
	return out, err
}

// DropOldTelemetryChunks invokes the SECURITY DEFINER drop_old_telemetry_chunks
// helper enforcing hardcoded 30d/90d/30d minimum retention windows.
func (s *PostgresTelemetryStore) DropOldTelemetryChunks(ctx context.Context, now time.Time) (int, int, int, error) {
	var m, m1m, tevt int
	err := s.pool.QueryRow(ctx, `SELECT dropped_metrics, dropped_metrics_1m, dropped_telemetry_events FROM drop_old_telemetry_chunks($1)`, now.UTC()).
		Scan(&m, &m1m, &tevt)
	return m, m1m, tevt, err
}

// PurgeDedupBatch invokes purge_telemetry_dedup_batch for 7-day dedup cleanup.
func (s *PostgresTelemetryStore) PurgeDedupBatch(ctx context.Context, now time.Time, batchLimit int) (int64, int64, error) {
	var mids, tids int64
	err := s.pool.QueryRow(ctx, `SELECT deleted_metric_ids, deleted_telemetry_event_ids FROM purge_telemetry_dedup_batch($1, $2)`, now.UTC(), batchLimit).
		Scan(&mids, &tids)
	return mids, tids, err
}
