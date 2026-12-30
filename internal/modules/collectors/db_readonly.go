package collectors

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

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

// BuildSafeReadOnlyQuery generates the ONLY SQL statement a db_readonly
// collector can ever execute (ADR-012 §3.4). Zero client SQL is accepted.
func BuildSafeReadOnlyQuery(cfg DBReadOnlyConfig, hasCursor bool) (string, []string, error) {
	if err := ValidateDBReadOnlyConfig(cfg); err != nil {
		return "", nil, err
	}
	// Ensure cursor and tiebreaker columns are always selected so we can advance watermark.
	selectCols := make([]string, 0, len(cfg.Columns)+2)
	seen := make(map[string]struct{}, len(cfg.Columns)+2)
	addCol := func(c string) {
		if _, ok := seen[c]; !ok {
			seen[c] = struct{}{}
			selectCols = append(selectCols, c)
		}
	}
	for _, c := range cfg.Columns {
		addCol(c)
	}
	addCol(cfg.CursorColumn)
	addCol(cfg.TiebreakerColumn)

	quotedCols := make([]string, 0, len(selectCols))
	for _, c := range selectCols {
		quotedCols = append(quotedCols, pgx.Identifier{c}.Sanitize())
	}
	target := pgx.Identifier{cfg.Schema, cfg.View}.Sanitize()
	curIdent := pgx.Identifier{cfg.CursorColumn}.Sanitize()
	tieIdent := pgx.Identifier{cfg.TiebreakerColumn}.Sanitize()

	if hasCursor {
		sql := fmt.Sprintf(
			"SELECT %s FROM %s WHERE (%s, %s) > ($1, $2) ORDER BY %s ASC, %s ASC LIMIT $3",
			strings.Join(quotedCols, ", "),
			target,
			curIdent, tieIdent,
			curIdent, tieIdent,
		)
		return sql, selectCols, nil
	}
	sql := fmt.Sprintf(
		"SELECT %s FROM %s ORDER BY %s ASC, %s ASC LIMIT $1",
		strings.Join(quotedCols, ", "),
		target,
		curIdent, tieIdent,
	)
	return sql, selectCols, nil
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
// privileges (INSERT/UPDATE/DELETE/TRUNCATE) on `<schema>.<view>` (ADR-012 §3.4 & §6.2).
func VerifyExternalRolePrivileges(ctx context.Context, conn *pgx.Conn, schema, view string) error {
	var isSuper, bypassRLS bool
	if err := conn.QueryRow(ctx, `
		SELECT rolsuper, rolbypassrls
		FROM pg_roles
		WHERE rolname = current_user
	`).Scan(&isSuper, &bypassRLS); err != nil {
		return fmt.Errorf("%w: could not inspect external role attributes: %w", ErrPrivilegeCheckFailed, err)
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
		SELECT has_table_privilege(current_user, $1, 'INSERT'),
		       has_table_privilege(current_user, $1, 'UPDATE'),
		       has_table_privilege(current_user, $1, 'DELETE'),
		       has_table_privilege(current_user, $1, 'TRUNCATE')
	`, qual).Scan(&canInsert, &canUpdate, &canDelete, &canTruncate); err != nil {
		return fmt.Errorf("%w: could not inspect target table privileges: %w", ErrPrivilegeCheckFailed, err)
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
	verifyPrivileges bool,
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
		return PullResult{}, classifySSRFCode(err), err
	}
	defer func() {
		closeCtx, cCancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cCancel()
		_ = conn.Close(closeCtx)
	}()

	if verifyPrivileges {
		if err := VerifyExternalRolePrivileges(runCtx, conn, cfg.Schema, cfg.View); err != nil {
			return PullResult{}, "PRIVILEGE_ERROR", err
		}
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

	hasCursor := curCursor != "" && curTiebreaker != ""
	querySQL, selectCols, err := BuildSafeReadOnlyQuery(cfg, hasCursor)
	if err != nil {
		return PullResult{}, "DB_ERROR", err
	}

	var rows pgx.Rows
	if hasCursor {
		cursorArg := parseTypedCursorParam(curCursor, cfg.CursorIsTemporal, true)
		tieArg := parseTypedCursorParam(curTiebreaker, false, false)
		rows, err = tx.Query(runCtx, querySQL, cursorArg, tieArg, limit)
	} else {
		rows, err = tx.Query(runCtx, querySQL, limit)
	}
	if err != nil {
		return PullResult{}, classifyDBErrCode(err), err
	}
	defer rows.Close()

	res := PullResult{
		Items:          make([]map[string]any, 0),
		NextCursor:     curCursor,
		NextTiebreaker: curTiebreaker,
	}

	for rows.Next() {
		vals, vErr := rows.Values()
		if vErr != nil {
			return PullResult{}, classifyDBErrCode(vErr), vErr
		}
		rawByCol := make(map[string]any, len(selectCols))
		rowMap := make(map[string]any, len(selectCols)+len(cfg.ColumnMapping)+2)
		var cVal, tVal string
		for i, colName := range selectCols {
			v := vals[i]
			strVal := formatCursorScalar(v)
			if colName == cfg.CursorColumn {
				cVal = strVal
			}
			if colName == cfg.TiebreakerColumn {
				tVal = strVal
			}
			scrubbed := scrubField(colName, v)
			rawByCol[colName] = scrubbed
			rowMap[colName] = scrubbed
		}
		for target, srcCol := range cfg.ColumnMapping {
			if val, ok := rawByCol[srcCol]; ok {
				rowMap[target] = scrubField(target, val)
			}
		}
		rowMap["event_id"] = DeterministicEventID(collectorID, cVal, tVal)
		res.Items = append(res.Items, rowMap)

		if cVal != "" {
			res.NextCursor = cVal
			res.NextTiebreaker = tVal
			res.HasNewCursor = true
		}
	}
	if err := rows.Err(); err != nil {
		return PullResult{}, classifyDBErrCode(err), err
	}

	if cfg.CursorIsTemporal && res.NextCursor != "" {
		if ts, pErr := time.Parse(time.RFC3339Nano, res.NextCursor); pErr == nil {
			lag := time.Since(ts).Seconds()
			if lag > 0 {
				res.CursorLagSeconds = lag
			}
		}
	}
	return res, "", nil
}

func formatCursorScalar(v any) string {
	switch x := v.(type) {
	case nil:
		return ""
	case time.Time:
		return x.UTC().Format(time.RFC3339Nano)
	case [16]byte:
		return uuid.UUID(x).String()
	case uuid.UUID:
		return x.String()
	default:
		return fmt.Sprint(x)
	}
}

// parseTypedCursorParam converts stored string cursor/tiebreaker scalars into
// native Go types (time.Time, int64, uuid.UUID, or string) so pgx extended
// protocol binds cleanly to TIMESTAMPTZ, BIGINT/INT, UUID, and TEXT columns.
func parseTypedCursorParam(raw string, isTemporal, applyOverlap bool) any {
	if isTemporal {
		if ts, err := time.Parse(time.RFC3339Nano, raw); err == nil {
			if applyOverlap {
				ts = ts.Add(-TemporalCursorOverlap)
			}
			return ts.UTC()
		}
	}
	if ts, err := time.Parse(time.RFC3339Nano, raw); err == nil {
		return ts.UTC()
	}
	if n, err := strconv.ParseInt(raw, 10, 64); err == nil {
		return n
	}
	if u, err := uuid.Parse(raw); err == nil {
		return u
	}
	return raw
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
