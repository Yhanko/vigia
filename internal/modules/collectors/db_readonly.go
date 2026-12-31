package collectors

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"

	"github.com/Yhanko/vigia/internal/platform/ssrf"
)

// Strict SQL identifier allowlist: ASCII letters/digits/underscore only, max 63 bytes.
// Rejects quotes, semicolons, comments (`--`, `/*`), whitespace, and Unicode (ADR-012 §3.4 & §6.3).
var safePGIdentRe = regexp.MustCompile(`^[a-zA-Z_][a-zA-Z0-9_]{0,62}$`)

// ValidatePGIdentifier rejects any hostile or non-canonical PostgreSQL identifier.
func ValidatePGIdentifier(ident string) error {
	if !safePGIdentRe.MatchString(ident) {
		return fmt.Errorf("%w: invalid PostgreSQL identifier %q", ErrInvalidInput, ident)
	}
	return nil
}

// ValidateDBReadOnlyConfig enforces all ADR-012 §3.4 invariants.
func ValidateDBReadOnlyConfig(cfg DBReadOnlyConfig) error {
	if strings.ToLower(strings.TrimSpace(cfg.Engine)) != "postgres" {
		return fmt.Errorf("%w: only engine=\"postgres\" (PostgreSQL 13+) is supported in V1", ErrInvalidInput)
	}
	host := strings.TrimSpace(cfg.Host)
	if host == "" || len(host) > 253 || strings.ContainsAny(host, " \t\r\n/@:?") {
		return fmt.Errorf("%w: invalid database host", ErrInvalidInput)
	}
	if cfg.Port < 1024 {
		return fmt.Errorf("%w: database port must be between 1024 and 65535", ErrInvalidInput)
	}
	if strings.TrimSpace(cfg.Database) == "" || len(cfg.Database) > 63 || strings.ContainsAny(cfg.Database, "\x00\r\n") {
		return fmt.Errorf("%w: invalid database name", ErrInvalidInput)
	}
	if strings.TrimSpace(cfg.Username) == "" || len(cfg.Username) > 63 || strings.ContainsAny(cfg.Username, "\x00\r\n") {
		return fmt.Errorf("%w: invalid database username", ErrInvalidInput)
	}
	if err := ValidatePGIdentifier(cfg.Schema); err != nil {
		return err
	}
	if err := ValidatePGIdentifier(cfg.View); err != nil {
		return err
	}
	if err := ValidatePGIdentifier(cfg.CursorColumn); err != nil {
		return err
	}
	if err := ValidatePGIdentifier(cfg.TiebreakerColumn); err != nil {
		return err
	}
	if len(cfg.Columns) == 0 || len(cfg.Columns) > MaxMappingFields {
		return fmt.Errorf("%w: columns must specify 1..%d identifiers", ErrInvalidInput, MaxMappingFields)
	}
	seenCols := make(map[string]struct{}, len(cfg.Columns))
	for _, col := range cfg.Columns {
		if err := ValidatePGIdentifier(col); err != nil {
			return err
		}
		seenCols[col] = struct{}{}
	}
	if cfg.Limit < 0 || cfg.Limit > MaxDBRowLimit {
		return fmt.Errorf("%w: limit must be between 1 and %d", ErrInvalidInput, MaxDBRowLimit)
	}
	if strings.TrimSpace(cfg.CustomCAPEM) != "" {
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM([]byte(cfg.CustomCAPEM)) {
			return fmt.Errorf("%w: invalid custom_ca_pem", ErrInvalidInput)
		}
	}
	if len(cfg.ColumnMapping) > MaxMappingFields {
		return fmt.Errorf("%w: column_mapping exceeds max %d fields", ErrInvalidInput, MaxMappingFields)
	}
	for target, srcCol := range cfg.ColumnMapping {
		if strings.TrimSpace(target) == "" || len(target) > 64 {
			return fmt.Errorf("%w: invalid column_mapping target %q", ErrInvalidInput, target)
		}
		if err := ValidatePGIdentifier(srcCol); err != nil {
			return err
		}
		if _, ok := seenCols[srcCol]; !ok && srcCol != cfg.CursorColumn && srcCol != cfg.TiebreakerColumn {
			return fmt.Errorf("%w: column_mapping references unselected column %q", ErrInvalidInput, srcCol)
		}
	}
	return nil
}

// cursorTypes are the column types that can order and resume a pull. The key is
// the PostgreSQL type OID and the value is the type each saved cursor is cast to.
var cursorTypes = map[uint32]string{
	pgtype.Int2OID:        "smallint",
	pgtype.Int4OID:        "integer",
	pgtype.Int8OID:        "bigint",
	pgtype.NumericOID:     "numeric",
	pgtype.Float4OID:      "real",
	pgtype.Float8OID:      "double precision",
	pgtype.TextOID:        "text",
	pgtype.VarcharOID:     "text",
	pgtype.BPCharOID:      "bpchar",
	pgtype.UUIDOID:        "uuid",
	pgtype.DateOID:        "date",
	pgtype.TimestampOID:   "timestamp",
	pgtype.TimestamptzOID: "timestamptz",
}

// queryTypes holds the real SQL types of the cursor and tiebreaker columns.
type queryTypes struct{ cursor, tiebreaker string }

func (q queryTypes) temporal() bool { return q.cursor == "timestamp" || q.cursor == "timestamptz" }

// readPart selects which rows a query reads, relative to the saved cursor.
type readPart int

const (
	readFromStart  readPart = iota // no cursor yet: $1 = limit
	readAfter                      // rows after the cursor: $1 cursor, $2 tiebreaker, $3 limit
	readOverlapped                 // the last 60 s up to the cursor, for rows committed late
)

// BuildSafeReadOnlyQuery generates the ONLY SQL statements a db_readonly
// collector can ever execute (ADR-012 §3.4). Zero client SQL is accepted.
func BuildSafeReadOnlyQuery(cfg DBReadOnlyConfig, types queryTypes, part readPart) (string, []string, error) {
	if err := ValidateDBReadOnlyConfig(cfg); err != nil {
		return "", nil, err
	}
	// The cursor and tiebreaker are always selected: they identify the row.
	selectCols := make([]string, 0, len(cfg.Columns)+2)
	quoted := make([]string, 0, len(cfg.Columns)+2)
	for _, c := range append(slices.Clone(cfg.Columns), cfg.CursorColumn, cfg.TiebreakerColumn) {
		if !slices.Contains(selectCols, c) {
			selectCols = append(selectCols, c)
			quoted = append(quoted, pgx.Identifier{c}.Sanitize())
		}
	}
	cur, tie := pgx.Identifier{cfg.CursorColumn}.Sanitize(), pgx.Identifier{cfg.TiebreakerColumn}.Sanitize()
	saved := fmt.Sprintf("($1::text::%s, $2::text::%s)", types.cursor, types.tiebreaker)
	where := []string{cur + " IS NOT NULL", tie + " IS NOT NULL"}
	order, limit := "ASC", "$1"
	switch part {
	case readAfter:
		where = append(where, fmt.Sprintf("(%s, %s) > %s", cur, tie, saved))
		limit = "$3"
	case readOverlapped:
		where = append(where,
			fmt.Sprintf("%s >= $1::text::%s - interval '%d seconds'", cur, types.cursor, int(TemporalCursorOverlap/time.Second)),
			fmt.Sprintf("(%s, %s) <= %s", cur, tie, saved))
		order, limit = "DESC", "$3"
	}
	if types.temporal() && part != readOverlapped {
		where = append(where, fmt.Sprintf("%s <= now() + interval '%d hours'", cur, int(maxCursorFuture/time.Hour)))
	}
	return fmt.Sprintf("SELECT %s FROM %s WHERE %s ORDER BY %s %s, %s %s LIMIT %s",
		strings.Join(quoted, ", "), pgx.Identifier{cfg.Schema, cfg.View}.Sanitize(),
		strings.Join(where, " AND "), cur, order, tie, order, limit), selectCols, nil
}

// readQueryTypes asks the customer's catalog for the real types of the cursor
// columns, instead of guessing them from the saved text.
func readQueryTypes(ctx context.Context, tx pgx.Tx, cfg DBReadOnlyConfig) (queryTypes, error) {
	rows, err := tx.Query(ctx, `
		SELECT a.attname::text, (CASE WHEN t.typbasetype <> 0 THEN t.typbasetype ELSE t.oid END)::bigint
		FROM pg_catalog.pg_attribute a
		JOIN pg_catalog.pg_type t ON t.oid = a.atttypid
		WHERE a.attrelid = to_regclass($1) AND a.attnum > 0 AND NOT a.attisdropped
		  AND a.attname::text = ANY($2::text[])`,
		pgx.Identifier{cfg.Schema, cfg.View}.Sanitize(), []string{cfg.CursorColumn, cfg.TiebreakerColumn})
	if err != nil {
		return queryTypes{}, err
	}
	found := map[string]string{}
	var name string
	var oid int64
	if _, err := pgx.ForEachRow(rows, []any{&name, &oid}, func() error {
		found[name] = cursorTypes[uint32(oid)] //nolint:gosec // a PostgreSQL OID is an unsigned 32-bit number
		return nil
	}); err != nil {
		return queryTypes{}, err
	}
	types := queryTypes{cursor: found[cfg.CursorColumn], tiebreaker: found[cfg.TiebreakerColumn]}
	if types.cursor == "" || types.tiebreaker == "" {
		return queryTypes{}, errors.New("collectors: the cursor or tiebreaker column does not exist or has a type that cannot be used as a cursor")
	}
	return types, nil
}

// BuildIsolatedPGXConfig constructs a *pgx.ConnConfig strictly from explicit
// fields so host environment variables (PGHOST, PGPORT, PGUSER, PGPASSWORD,
// PGDATABASE, PGPASSFILE, PGSERVICEFILE) can NEVER influence the connection
// (ADR-012 §3.4 & §6.2).
func BuildIsolatedPGXConfig(cfg DBReadOnlyConfig, password string, dialer PGXDialFunc, timeout time.Duration, disableTLSForTests bool) (*pgx.ConnConfig, error) {
	if err := ValidateDBReadOnlyConfig(cfg); err != nil {
		return nil, err
	}
	// ParseConfig reads PG* env vars for any omitted parameter!
	// Pass an explicit neutral dummy DSN overriding EVERY libpq parameter
	// (including passfile and servicefile) and clear Fallbacks so host PG*
	// env vars (PGHOST, PGPASSWORD, PGPASSFILE, PGSERVICEFILE, PGSSL*) have
	// ZERO effect (ADR-012 §3.4 & §6.2).
	connCfg, err := pgx.ParseConfig("host=invalid.vigia.local port=5432 user=x password=x dbname=x sslmode=disable passfile=/dev/null servicefile=/dev/null")
	if err != nil {
		return nil, err
	}
	connCfg.Host = strings.TrimSpace(cfg.Host)
	connCfg.Port = cfg.Port
	connCfg.Database = strings.TrimSpace(cfg.Database)
	connCfg.User = strings.TrimSpace(cfg.Username)
	connCfg.Password = password
	connCfg.Fallbacks = nil
	connCfg.ConnectTimeout = timeout
	connCfg.RuntimeParams = map[string]string{
		"application_name": "vigia_collector_ro",
		"timezone":         "UTC",
	}

	if disableTLSForTests {
		connCfg.TLSConfig = nil
	} else {
		tlsCfg := &tls.Config{
			MinVersion: tls.VersionTLS12,
			ServerName: connCfg.Host,
		}
		if strings.TrimSpace(cfg.CustomCAPEM) != "" {
			pool := x509.NewCertPool()
			if !pool.AppendCertsFromPEM([]byte(cfg.CustomCAPEM)) {
				return nil, fmt.Errorf("%w: invalid custom CA PEM", ErrInvalidInput)
			}
			tlsCfg.RootCAs = pool
		}
		connCfg.TLSConfig = tlsCfg
	}

	if dialer != nil {
		connCfg.DialFunc = dialer
	}
	return connCfg, nil
}

// VerifyExternalRolePrivileges checks that the connected external PostgreSQL
// role is NOT a superuser, does NOT have BYPASSRLS, and holds NO write
// privileges (INSERT/UPDATE/DELETE/TRUNCATE, on the table or on any column) on `<schema>.<view>` (ADR-012 §3.4 & §6.2).
func VerifyExternalRolePrivileges(ctx context.Context, conn *pgx.Conn, schema, view string) error {
	var isSuper, bypassRLS bool
	if err := conn.QueryRow(ctx, `
		SELECT rolsuper, rolbypassrls
		FROM pg_roles
		WHERE rolname = current_user
	`).Scan(&isSuper, &bypassRLS); err != nil {
		return fmt.Errorf("inspect external role attributes: %w", err)
	}
	if isSuper {
		return fmt.Errorf("%w: superuser role is forbidden for db_readonly collectors", ErrPrivilegeCheckFailed)
	}
	if bypassRLS {
		return fmt.Errorf("%w: BYPASSRLS role is forbidden for db_readonly collectors", ErrPrivilegeCheckFailed)
	}

	qual := pgx.Identifier{schema, view}.Sanitize()
	var canInsert, canUpdate, canDelete, canTruncate bool
	if err := conn.QueryRow(ctx, `
		SELECT has_any_column_privilege(current_user, $1, 'INSERT'),
		       has_any_column_privilege(current_user, $1, 'UPDATE'),
		       has_table_privilege(current_user, $1, 'DELETE'),
		       has_table_privilege(current_user, $1, 'TRUNCATE')
	`, qual).Scan(&canInsert, &canUpdate, &canDelete, &canTruncate); err != nil {
		return fmt.Errorf("inspect target table privileges: %w", err)
	}
	if canInsert || canUpdate || canDelete || canTruncate {
		return fmt.Errorf("%w: role must be strictly SELECT-only on target view (found write privileges)", ErrPrivilegeCheckFailed)
	}
	return nil
}

// PullDBReadOnly connects to the customer PostgreSQL database via the SSRF
// pgx dialer (10 MiB wire-read cap), opens a READ ONLY transaction with
// statement_timeout & lock_timeout, runs the Vigia-generated query, scrubs
// all values, and computes deterministic SHA-256 event IDs (ADR-012 §3.4–3.5).
func PullDBReadOnly(
	ctx context.Context,
	collectorID string,
	cfg DBReadOnlyConfig,
	password string,
	dialer PGXDialFunc,
	timeout time.Duration,
	curCursor, curTiebreaker string,
	disableTLSForTests bool,
) (PullResult, string, error) {
	if timeout <= 0 || timeout > MaxTimeoutSeconds*time.Second {
		timeout = DefaultTimeoutSeconds * time.Second
	}
	runCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	connCfg, err := BuildIsolatedPGXConfig(cfg, password, dialer, timeout, disableTLSForTests)
	if err != nil {
		return PullResult{}, "DB_ERROR", err
	}

	conn, err := pgx.ConnectConfig(runCtx, connCfg)
	if err != nil {
		return PullResult{}, classifyDBErrCode(err), err
	}
	defer func() {
		closeCtx, cCancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cCancel()
		_ = conn.Close(closeCtx)
	}()

	// On every run: the customer may grant more to the role after /test.
	if err := VerifyExternalRolePrivileges(runCtx, conn, cfg.Schema, cfg.View); err != nil {
		if errors.Is(err, ErrPrivilegeCheckFailed) {
			return PullResult{}, "PRIVILEGE_ERROR", err
		}
		return PullResult{}, classifyDBErrCode(err), err
	}

	tx, err := conn.BeginTx(runCtx, pgx.TxOptions{AccessMode: pgx.ReadOnly})
	if err != nil {
		return PullResult{}, "DB_ERROR", err
	}
	defer func() { _ = tx.Rollback(context.Background()) }()

	stmtMs := int(timeout / time.Millisecond)
	if _, err := tx.Exec(runCtx, fmt.Sprintf("SET LOCAL statement_timeout = '%dms'", stmtMs)); err != nil {
		return PullResult{}, "DB_ERROR", err
	}
	if _, err := tx.Exec(runCtx, "SET LOCAL lock_timeout = '2000ms'"); err != nil {
		return PullResult{}, "DB_ERROR", err
	}

	limit := cfg.Limit
	if limit <= 0 || limit > MaxDBRowLimit {
		limit = DefaultDBRowLimit
	}

	types, err := readQueryTypes(runCtx, tx, cfg)
	if err != nil {
		return PullResult{}, classifyDBErrCode(err), err
	}

	res := PullResult{Items: []map[string]any{}, NextCursor: curCursor, NextTiebreaker: curTiebreaker}
	source := dbSourceKey(cfg)
	read := func(part readPart, args ...any) error {
		sql, cols, err := BuildSafeReadOnlyQuery(cfg, types, part)
		if err != nil {
			return err
		}
		rows, err := tx.Query(runCtx, sql, args...)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			vals, err := rows.Values()
			if err != nil {
				return err
			}
			item, cursor, tiebreaker, ok := mapRow(cfg, cols, vals)
			if part != readOverlapped && cursor != "" && tiebreaker != "" {
				res.NextCursor, res.NextTiebreaker, res.HasNewCursor = cursor, tiebreaker, true
			}
			if !ok {
				res.Rejected++
				continue
			}
			item["event_id"] = DeterministicEventID(collectorID, source, cursor, tiebreaker)
			res.Items = append(res.Items, item)
		}
		return rows.Err()
	}

	if curCursor == "" || curTiebreaker == "" {
		err = read(readFromStart, limit)
	} else {
		err = read(readAfter, curCursor, curTiebreaker, limit)
	}
	if err != nil {
		return PullResult{}, classifyDBErrCode(err), err
	}
	// Rows committed late sit just before the cursor. They are read apart, so
	// they can never take the place of new rows nor move the cursor back. If
	// this second read fails, the new rows are still kept.
	if types.temporal() && curCursor != "" && curTiebreaker != "" {
		found := len(res.Items)
		if err := read(readOverlapped, curCursor, curTiebreaker, MaxDBRowLimit); err != nil {
			res.Items = res.Items[:found]
			res.OverlapSkipped = true
		}
	}

	if types.temporal() {
		if at, pErr := time.Parse(time.RFC3339Nano, res.NextCursor); pErr == nil {
			res.CursorLagSeconds = max(0, time.Since(at).Seconds())
		}
	}
	return res, "", nil
}

func dbSourceKey(cfg DBReadOnlyConfig) string {
	raw, _ := json.Marshal(cfg)
	return sourceKey(KindDBReadOnly, raw)
}

// mapRow turns one row into a redacted item and returns its identity. ok is
// false when the row has no identity or its date is not valid.
func mapRow(cfg DBReadOnlyConfig, cols []string, vals []any) (item map[string]any, cursor, tiebreaker string, ok bool) {
	item = make(map[string]any, len(cols)+len(cfg.ColumnMapping)+2)
	raw := make(map[string]any, len(cols))
	for i, col := range cols {
		raw[col] = normalizeScalar(vals[i])
		item[col] = scrubField(col, raw[col])
	}
	for target, col := range cfg.ColumnMapping {
		if v, found := raw[col]; found {
			item[target] = scrubField(target, scrubField(col, v))
		}
	}
	cursor, tiebreaker = cursorText(raw[cfg.CursorColumn]), cursorText(raw[cfg.TiebreakerColumn])
	ok = cursor != "" && tiebreaker != "" && setOccurredAt(item, raw[cfg.CursorColumn])
	return item, cursor, tiebreaker, ok
}

func classifyDBErrCode(err error) string {
	var se *ssrf.Error
	if errors.As(err, &se) {
		return se.Code
	}
	if errors.Is(err, context.DeadlineExceeded) || strings.Contains(err.Error(), "57014") {
		return "TIMEOUT"
	}
	if strings.Contains(strings.ToLower(err.Error()), "wire read limit") || strings.Contains(strings.ToLower(err.Error()), "too_large") {
		return "TOO_LARGE"
	}
	return "DB_ERROR"
}
