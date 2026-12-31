//go:build integration

package security_test

import (
	"context"
	"slices"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5"

	"github.com/Yhanko/vigia/tests/internal/platformtest"
)

// Functions that run with more rights than the caller. They are the only way
// around row security, so each new one needs a reason here.
var definerFunctions = map[string]string{
	"claim_due_monitors":                  "scheduler of every organization; returns IDs only",
	"list_due_metric_alert_rules":         "scheduler of every organization; returns IDs only",
	"list_active_spike_alert_rules":       "scheduler of every organization; returns IDs only",
	"list_due_escalations":                "scheduler of every organization; returns IDs only",
	"list_due_collectors":                 "scheduler of every organization; returns IDs only",
	"list_due_purges":                     "scheduler of every organization; returns IDs only",
	"list_user_organizations":             "the organizations of the signed-in user",
	"lookup_api_credential_by_prefix":     "finds the organization of a credential before it is known",
	"lookup_dsn_key":                      "finds the organization of a DSN before it is known",
	"lookup_invitation_by_token_hash":     "finds the organization of an invitation token",
	"lookup_telegram_link_token":          "finds the organization of a single-use token",
	"lookup_whatsapp_optin_by_phone_hmac": "finds the opt-in of a keyed hash of the phone",
	"lookup_destinations_by_address_hmac": "finds the destinations of a keyed hash of the address",
	"lookup_sso_organization_by_domain":   "finds the organization of a verified email domain; returns IDs only",
	"list_sso_domains_due_for_check":      "scheduler of every organization; returns IDs only",
	"purge_tenant_batch":                  "deletes a tenant only after its grace period",
	"erase_subject_logs_and_spans":        "only the session's organization, with a running erasure request",
	"expire_data_requests":                "ends old requests; returns a count",
	"purge_audit_logs":                    "retention; the application may not delete audit logs",
	"purge_retention_batch":               "retention; returns a count",
	"purge_telemetry_dedup_batch":         "retention; returns a count",
	"drop_old_issue_event_chunks":         "retention of whole days; the application may not touch chunks",
	"drop_old_log_and_span_chunks":        "retention of whole days; the application may not touch chunks",
	"drop_old_monitor_chunks":             "retention of whole days; the application may not touch chunks",
	"drop_old_telemetry_chunks":           "retention of whole days; the application may not touch chunks",
}

// TestTenantIsolationCatalog reads the rules of ADR-008 from the database
// itself, so that a new table cannot escape them by being forgotten in a test.
// TestDatabaseIntegration checks that every tenant table forces row security.
func TestTenantIsolationCatalog(t *testing.T) {
	ctx := context.Background()
	p := platformtest.Start(t, platformtest.Options{
		Plan: platformtest.PlanLimits{EventsPerDay: 1000, OrgPerMinute: 100, KeyPerMinute: 100, WhatsAppMonth: 10},
	})
	list := func(t *testing.T, sql string) []string {
		t.Helper()
		rows, err := p.AdminPool.Query(ctx, sql)
		if err != nil {
			t.Fatal(err)
		}
		out, err := pgx.CollectRows(rows, pgx.RowTo[string])
		if err != nil {
			t.Fatal(err)
		}
		return out
	}

	const tenantTables = `SELECT c.oid, c.relname, c.relforcerowsecurity AS forced
		FROM pg_class c JOIN pg_attribute a ON a.attrelid = c.oid AND a.attname = 'organization_id' AND NOT a.attisdropped
		WHERE c.relkind IN ('r', 'p') AND c.relnamespace = 'public'::regnamespace`

	t.Run("every policy compares the organization of the session", func(t *testing.T) {
		const rule = `(organization_id = (NULLIF(current_setting('app.organization_id'::text, true), ''::text))::uuid)`
		for _, pol := range list(t, `SELECT x.relname || '|' || coalesce(pg_get_expr(pol.polqual, pol.polrelid), '') || '|' ||
				coalesce(pg_get_expr(pol.polwithcheck, pol.polrelid), pg_get_expr(pol.polqual, pol.polrelid), '')
			FROM (`+tenantTables+`) x LEFT JOIN pg_policy pol ON pol.polrelid = x.oid AND 'vigia_definer'::regrole <> ALL (pol.polroles)
			WHERE x.forced`) {
			f := strings.SplitN(pol, "|", 3)
			// Failed sign-ins have no organization: they can be written, never read.
			if f[0] == "audit_logs" && f[1] == "" && f[2] == "((organization_id IS NULL) OR "+rule+")" {
				continue
			}
			if f[1] != rule || f[2] != rule {
				t.Errorf("%s: USING %s, WITH CHECK %s", f[0], f[1], f[2])
			}
		}
	})

	t.Run("references between tenant tables carry the organization", func(t *testing.T) {
		for _, fk := range list(t, `SELECT src.relname || '.' || c.conname FROM pg_constraint c
			JOIN (`+tenantTables+`) src ON src.oid = c.conrelid JOIN (`+tenantTables+`) dst ON dst.oid = c.confrelid
			WHERE c.contype = 'f' AND NOT EXISTS (
				SELECT 1 FROM unnest(c.conkey, c.confkey) k(s, d)
				JOIN pg_attribute sa ON sa.attrelid = c.conrelid AND sa.attnum = k.s AND sa.attname = 'organization_id'
				JOIN pg_attribute da ON da.attrelid = c.confrelid AND da.attnum = k.d AND da.attname = 'organization_id')`) {
			t.Errorf("%s can point to a row of another organization", fk)
		}
	})

	t.Run("the application cannot reach chunks or own anything", func(t *testing.T) {
		for _, s := range list(t, `SELECT DISTINCT associated_schema_name::text FROM _timescaledb_catalog.hypertable WHERE schema_name = 'public'
			AND has_schema_privilege('vigia_app', associated_schema_name::text, 'USAGE')`) {
			t.Errorf("vigia_app may use schema %s, whose chunks have no row security", s)
		}
		for _, o := range list(t, `SELECT relname::text FROM pg_class WHERE relowner = 'vigia_app'::regrole
			UNION ALL SELECT rolname::text FROM pg_roles WHERE rolname = 'vigia_app' AND (rolsuper OR rolbypassrls OR rolcreaterole OR rolcreatedb)`) {
			t.Errorf("vigia_app owns or may do too much: %s", o)
		}
	})

	t.Run("functions with more rights are known and closed", func(t *testing.T) {
		seen := list(t, `SELECT DISTINCT proname::text FROM pg_proc WHERE prosecdef AND pronamespace = 'public'::regnamespace ORDER BY 1`)
		for _, f := range seen {
			if definerFunctions[f] == "" {
				t.Errorf("%s runs with more rights than its caller: add it with the reason", f)
			}
		}
		for f := range definerFunctions {
			if !slices.Contains(seen, f) {
				t.Errorf("%s is listed but does not exist", f)
			}
		}
		for _, f := range list(t, `SELECT proname::text FROM pg_proc p WHERE prosecdef AND pronamespace = 'public'::regnamespace
			AND (NOT EXISTS (SELECT 1 FROM unnest(proconfig) c WHERE c LIKE 'search_path=%pg_temp')
				OR EXISTS (SELECT 1 FROM aclexplode(coalesce(proacl, acldefault('f', proowner))) a WHERE a.grantee = 0))`) {
			t.Errorf("%s: PUBLIC may run it, or its search_path is not fixed", f)
		}
	})
}
