//go:build integration

package security_test

import (
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"maps"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"go.yaml.in/yaml/v3"

	"github.com/Yhanko/vigia/tests/internal/apptest"
)

type operation struct {
	id, method, path string
	session          bool // signed-in users, not ingest or CLI keys
}

// operations reads every operation from the public document, so a new route is
// covered without touching this test.
func operations(t *testing.T) []operation {
	t.Helper()
	raw, err := os.ReadFile("../../api/openapi.yaml")
	if err != nil {
		t.Fatal(err)
	}
	var doc struct {
		Paths map[string]map[string]yaml.Node `yaml:"paths"`
	}
	if err := yaml.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	var ops []operation
	for path, methods := range doc.Paths {
		for method, node := range methods {
			if method == "parameters" {
				continue
			}
			var op struct {
				ID       string                `yaml:"operationId"`
				Security []map[string][]string `yaml:"security"`
			}
			if err := node.Decode(&op); err != nil {
				t.Fatal(err)
			}
			session := slices.ContainsFunc(op.Security, func(s map[string][]string) bool { _, ok := s["sessionCookie"]; return ok })
			ops = append(ops, operation{op.ID, strings.ToUpper(method), path, session})
		}
	}
	slices.SortFunc(ops, func(a, b operation) int { return strings.Compare(a.path+a.method, b.path+b.method) })
	return ops
}

type tenant struct {
	org   string
	owner *apptest.Client
	ids   map[string]string // path parameter → resource of this organization
}

func (tn tenant) fill(path string) string {
	for name, id := range tn.ids {
		path = strings.ReplaceAll(path, "{"+name+"}", id)
	}
	return path
}

// newTenant creates an organization with one resource of every kind.
func newTenant(t *testing.T, app *apptest.App, slug string) tenant {
	t.Helper()
	ctx := context.Background()
	tn := tenant{org: app.NewOrg(t, slug)}
	tn.owner = app.NewUser(t, tn.org, "owner")
	tn.ids = map[string]string{"orgId": tn.org, "traceId": strings.ReplaceAll(uuid.NewString(), "-", "")}
	create := func(param, path string, body any) {
		t.Helper()
		status, raw := tn.owner.Do(t, "POST", tn.fill(path), body)
		var res struct {
			ID         string `json:"id"`
			Credential struct {
				ID string `json:"id"`
			} `json:"credential"`
		}
		if err := json.Unmarshal(raw, &res); err != nil || status/100 != 2 || res.ID+res.Credential.ID == "" {
			t.Fatalf("create %s: %d %s", param, status, raw)
		}
		tn.ids[param] = res.ID + res.Credential.ID
	}
	insert := func(param, sql string, args ...any) {
		t.Helper()
		id := uuid.NewString()
		if _, err := app.Admin.Exec(ctx, sql, append([]any{id, tn.org}, args...)...); err != nil {
			t.Fatalf("insert %s: %v", param, err)
		}
		tn.ids[param] = id
	}
	const org, project = "/organizations/{orgId}", "/organizations/{orgId}/projects/{projectId}"
	create("projectId", org+"/projects", map[string]any{"name": slug, "slug": slug})
	create("environmentId", project+"/environments", map[string]any{"name": "staging"})
	create("credentialId", project+"/credentials", map[string]any{"kind": "client", "name": "cli", "scopes": []string{"metrics:read"}})
	create("teamId", org+"/teams", map[string]any{"name": "Ops", "slug": "ops"})
	create("invitationId", org+"/invitations", map[string]any{"email": slug + "@example.org", "role": "viewer"})
	create("ruleId", project+"/alert-rules", map[string]any{"name": "New", "ruleType": "new_issue"})
	create("metricRuleId", project+"/metric-alert-rules", bodies(tn)["createMetricAlertRule"])
	create("monitorId", project+"/monitors", map[string]any{"name": "Site", "url": "https://example.com/", "enabled": false})
	create("dashboardId", org+"/dashboards", bodies(tn)["createDashboard"])
	create("destinationId", org+"/notification-destinations/email", map[string]any{"email": slug + "@example.net"})
	create("silenceId", org+"/silences", bodies(tn)["createSilence"])
	create("windowId", org+"/maintenance-windows", bodies(tn)["createMaintenanceWindow"])
	create("collectorId", project+"/collectors", bodies(tn)["createCollector"])
	create("scheduleId", org+"/on-call-schedules", bodies(tn)["createOnCallSchedule"])
	create("overrideId", org+"/on-call-schedules/{scheduleId}/overrides", bodies(tn)["addOnCallOverride"])
	create("requestId", org+"/data-exports", nil)
	create("domainId", org+"/sso/domains", map[string]any{"domain": slug + ".example"})
	insert("issueId", `INSERT INTO issues (id, organization_id, project_id, grouping_version, fingerprint, title, culprit, level, status, first_seen, last_seen)
		VALUES ($1::uuid, $2, $3, 'v1', decode(md5($1::uuid::text) || md5($1::uuid::text), 'hex'), 'Boom', 'main', 'error', 'unresolved', now(), now())`, tn.ids["projectId"])
	insert("incidentId", `INSERT INTO incidents (id, organization_id, project_id, source_type, source_id, dedup_key, title, severity, status, opened_at, last_occurred_at)
		VALUES ($1::uuid, $2, $3, 'platform', $1::uuid, $1::uuid::text, 'Down', 'critical', 'open', now(), now())`, tn.ids["projectId"])
	insert("notificationId", `INSERT INTO in_app_notifications (id, organization_id, user_id, event_type, severity, title, body, resource_url)
		VALUES ($1, $2, $3, 'opened', 'critical', 'Down', '', '/')`, tn.owner.UserID)
	member := app.NewUser(t, tn.org, "member")
	if err := app.Admin.QueryRow(ctx, `SELECT id FROM memberships WHERE organization_id = $1 AND user_id = $2`, tn.org, member.UserID).
		Scan(new(uuid.UUID)); err != nil {
		t.Fatal(err)
	}
	tn.ids["memberId"], tn.ids["memberUserId"] = member.UserID, member.UserID
	return tn
}

// bodies are valid requests, with the resources of one organization. Without
// them, a 400 for a bad body would hide what the authorization does.
func bodies(tn tenant) map[string]any {
	type m = map[string]any
	from, to := time.Now().Add(time.Hour).UTC(), time.Now().Add(2*time.Hour).UTC()
	project := tn.ids["projectId"]
	dashboard := m{"schemaVersion": 1, "timeRange": "24h", "widgets": []any{m{
		"id": "w1", "title": "Errors", "type": "table", "source": "errors", "projectId": project,
		"layout": m{"x": 0, "y": 0, "w": 6, "h": 4},
	}}}
	metricRule := m{"name": "CPU", "operator": ">", "threshold": 90, "query": m{"version": 1, "metric": "cpu", "aggregation": "avg", "window": "5m"}}
	keys := browserKeys()
	schedule := m{"name": "Primary", "timezone": "Africa/Luanda", "rotation": "weekly", "handover_time": "09:00",
		"start_date": "2026-01-05", "participants": []any{tn.owner.UserID}}
	return map[string]any{
		"updateOrganization":            m{"name": "Taken over"},
		"deleteOrganization":            m{"confirmSlug": "victim"},
		"resolveOrganizationIssue":      m{},
		"assignOrganizationIssue":       m{"userId": tn.ids["memberUserId"]},
		"createProjectAlertRule":        m{"name": "New", "ruleType": "new_issue"},
		"updateOrganizationAlertRule":   m{"enabled": false},
		"transferOrganizationOwnership": m{"newOwnerUserId": tn.ids["memberUserId"], "confirmSlug": "victim"},
		"updateOrganizationMember":      m{"role": "viewer"},
		"createOrganizationInvitation":  m{"email": "new@example.org", "role": "admin"},
		"createOrganizationTeam":        m{"name": "New", "slug": "new"},
		"createProjectMonitor":          m{"name": "New", "url": "https://example.com/"},
		"updateMonitor":                 m{"name": "Changed"},
		"createDashboard":               m{"name": "New", "config": dashboard},
		"updateDashboard":               m{"name": "Changed", "revision": 1, "config": dashboard},
		"createDataErasure":             m{"field": "user.id", "value": "42"},
		"createOrganizationProject":     m{"name": "New", "slug": "new"},
		"updateOrganizationProject":     m{"name": "Changed", "platform": "go"},
		"deleteOrganizationProject":     m{"confirmSlug": "victim"},
		"updateProjectPrivacy": m{"allowRequestBody": true, "allowUserIp": true,
			"inboundFilters": m{"browserExtensions": false, "localhost": false, "crawlers": false}},
		"createProjectEnvironment":           m{"name": "new"},
		"createProjectCredential":            m{"kind": "ingest", "name": "New"},
		"rotateOrganizationCredential":       m{},
		"createEmailNotificationDestination": m{"email": "new@example.net"},
		"createDiscordLink":                  m{"purpose": "channel", "projectId": project},
		"addDiscordColleague":                m{"name": "New", "discordUserId": "100000000000000001"},
		"startWhatsAppOptIn":                 m{"phone": "+244923000000"},
		"upsertNotificationSubscription":     m{"enabled": false},
		"createMetricAlertRule":              metricRule,
		"dryRunMetricAlertRule":              metricRule,
		"updateMetricAlertRule":              m{"enabled": false},
		"assignIncident":                     m{"assigned_to": tn.ids["memberUserId"]},
		"addIncidentNote":                    m{"body": "Note"},
		"linkIncidentIssue":                  m{"issue_id": tn.ids["issueId"]},
		"createSilence":                      m{"reason": "Test", "project_id": project, "starts_at": from, "ends_at": to},
		"createMaintenanceWindow":            m{"title": "Test", "project_id": project, "starts_at": from, "ends_at": to},
		"createCollector": m{
			"name": "ERP", "kind": "http_get_json", "output_kind": "events", "interval_seconds": 300, "timeout_seconds": 10, "enabled": false,
			"config": m{"url": "https://example.com/items", "cursor_field": "$.at", "tiebreaker_field": "$.id", "mapping": m{"title": "$.title"}},
		},
		"saveEscalationPolicy": m{"enabled": true, "min_severity": "info", "repeat_count": 0,
			"levels": []any{m{"wait_minutes": 5, "targets": []any{m{"type": "user", "id": tn.ids["memberUserId"]}}}}},
		"createOnCallSchedule":      schedule,
		"updateOnCallSchedule":      schedule,
		"addOnCallOverride":         m{"user_id": tn.owner.UserID, "starts_at": from, "ends_at": to},
		"updateCollector":           m{"name": "Changed"},
		"addSSODomain":              m{"domain": "new.example"},
		"saveSSOConnection":         m{"protocol": "oidc", "default_role": "viewer", "oidc_issuer": "https://idp.example", "oidc_client_id": "x", "oidc_client_secret": "x"},
		"createWebhookDestination":  m{"name": "New", "url": "https://example.com/hook"},
		"createSlackDestination":    m{"name": "New", "webhook_url": "https://hooks.slack.com/services/T000/B000/XXXX"},
		"createTeamsDestination":    m{"name": "New", "webhook_url": "https://example.webhook.office.com/webhookb2/x"},
		"createWebPushSubscription": m{"name": "New", "endpoint": "https://fcm.googleapis.com/fcm/send/x", "keys": keys},
	}
}

// browserKeys are what a browser sends to receive Web Push (RFC 8291).
func browserKeys() map[string]any {
	private, err := ecdh.P256().GenerateKey(rand.Reader)
	if err != nil {
		panic(err)
	}
	auth := make([]byte, 16)
	_, _ = rand.Read(auth)
	encode := base64.RawURLEncoding.EncodeToString
	return map[string]any{"p256dh": encode(private.PublicKey().Bytes()), "auth": encode(auth)}
}

// queries are the parameters that some reads demand.
func queries(tn tenant) map[string]string {
	to := time.Now().UTC().Truncate(time.Second)
	span := "from=" + to.Add(-time.Hour).Format(time.RFC3339) + "&to=" + to.Format(time.RFC3339)
	scope := "organization_id=" + tn.org + "&project_id=" + tn.ids["projectId"]
	return map[string]string{
		"queryMetrics": scope + "&name=cpu&" + span, "getMetricHistory": scope + "&name=cpu&" + span,
		"listMonitorResults": span, "getMonitorUptime": span, "listMetricNames": scope, "listTelemetryEvents": scope,
		"searchProjectLogs": span, "listProjectTraces": span, "getProjectServiceMap": span,
		"listMyNotifications":  "organization_id=" + tn.org,
		"markNotificationRead": "organization_id=" + tn.org, "markAllNotificationsRead": "organization_id=" + tn.org,
	}
}

func (tn tenant) url(op operation) string {
	path := op.path
	if strings.Contains(path, "/metric-alert-rules/{ruleId}") {
		path = strings.ReplaceAll(path, "{ruleId}", "{metricRuleId}")
	}
	path = tn.fill(path)
	if q := queries(tn)[op.id]; q != "" {
		path += "?" + q
	}
	return path
}

// scoped tells whether the operation acts inside an organization.
func (op operation) scoped() bool {
	return op.session && (strings.Contains(op.path, "{") ||
		strings.HasPrefix(op.path, "/metrics/") || op.path == "/events" || strings.HasPrefix(op.path, "/notifications"))
}

// snapshot is what the organization owns, table by table.
func snapshot(t *testing.T, app *apptest.App, org string) map[string]string {
	t.Helper()
	ctx := context.Background()
	rows, err := app.Admin.Query(ctx, `
		SELECT c.table_name FROM information_schema.columns c
		JOIN information_schema.tables t USING (table_schema, table_name)
		WHERE c.table_schema = 'public' AND c.column_name = 'organization_id' AND t.table_type = 'BASE TABLE'
		  AND c.table_name <> 'audit_logs'`)
	if err != nil {
		t.Fatal(err)
	}
	var tables []string
	for rows.Next() {
		var name string
		if err := rows.Scan(&name); err != nil {
			t.Fatal(err)
		}
		tables = append(tables, name)
	}
	if err := rows.Err(); err != nil || len(tables) < 30 {
		t.Fatalf("tables: %d, %v", len(tables), err)
	}
	out := map[string]string{}
	for _, name := range tables {
		var sum string
		if err := app.Admin.QueryRow(ctx, fmt.Sprintf(
			`SELECT count(*) || ':' || coalesce(md5(string_agg(x::text, '|' ORDER BY x::text)), '') FROM %q x WHERE organization_id = $1`, name), org).Scan(&sum); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		out[name] = sum
	}
	return out
}

// nothing tells whether an answer is a list without any data.
func nothing(raw []byte) bool {
	var res map[string]json.RawMessage
	if err := json.Unmarshal(raw, &res); err != nil {
		return false
	}
	for _, key := range []string{"items", "series", "points"} {
		if list, ok := res[key]; ok {
			return string(list) == "[]"
		}
	}
	return strings.Contains(string(res["results"]), `"has_data":false`) && !strings.Contains(string(raw), `"has_data":true`)
}

// TestAPIWalk calls every documented operation as somebody who must not be able
// to: another organization, a viewer, a stranger and a forged page (OWASP API
// 1, 2, 3 and 5).
func TestAPIWalk(t *testing.T) {
	app := apptest.Start(t)
	// Discord is configured, so that its endpoints answer. No request reaches it.
	token := filepath.Join(app.Secrets, "discord")
	if err := os.WriteFile(token, []byte("not-a-real-token"), 0o600); err != nil {
		t.Fatal(err)
	}
	app.Run(t, "api", "DISCORD_PROVIDER=botapi", "DISCORD_APPLICATION_ID=200000000000000001",
		"DISCORD_PUBLIC_KEY="+strings.Repeat("ab", 32), "DISCORD_BOT_TOKEN_FILE="+token)
	victim, attacker := newTenant(t, app, "victim"), newTenant(t, app, "attacker")
	viewer := app.NewUser(t, victim.org, "viewer")
	var ops []operation
	for _, op := range operations(t) {
		if op.scoped() {
			ops = append(ops, op)
		}
	}
	if len(ops) < 90 {
		t.Fatalf("only %d operations", len(ops))
	}
	before := snapshot(t, app, victim.org)
	body := func(op operation, tn tenant) any { return bodies(tn)[op.id] }
	// leaks finds identifiers of the victim that the caller did not send.
	leaks := func(sent string, raw []byte) (found []string) {
		for name, id := range victim.ids {
			if !strings.Contains(sent, id) && strings.Contains(string(raw), id) {
				found = append(found, name)
			}
		}
		return found
	}

	// People named in a request are checked against the organization before the
	// resource, so these two carry a person of the caller.
	sender := func(op operation) tenant {
		if op.id == "assignIncident" || op.id == "assignOrganizationIssue" {
			return attacker
		}
		return victim
	}

	t.Run("the resources exist for their owner", func(t *testing.T) {
		for _, op := range ops {
			if op.method != http.MethodGet || op.id == "downloadDataExport" || op.id == "getOrganizationTrace" {
				continue // an export still being made, and a trace never sent
			}
			if status, raw := victim.owner.Do(t, op.method, victim.url(op), nil); status != 200 {
				t.Errorf("%s: %d %.300s", op.id, status, raw)
			}
		}
	})

	t.Run("another organization", func(t *testing.T) {
		for _, op := range ops {
			// The organization of the victim, then the victim's resource inside
			// the attacker's own organization.
			mixed := tenant{org: attacker.org, ids: maps.Clone(victim.ids)}
			mixed.ids["orgId"] = attacker.org
			targets := []string{victim.url(op)}
			if own := mixed.url(op); own != targets[0] && own != attacker.url(op) {
				targets = append(targets, own)
			}
			for _, target := range targets {
				status, raw := attacker.owner.Do(t, op.method, target, body(op, sender(op)))
				// A read inside the attacker's own organization may also find
				// nothing, as for a project that does not exist.
				empty := target != targets[0] || !strings.Contains(op.path, "{orgId}")
				empty = empty && status == 200 && nothing(raw)
				if status != 403 && status != 404 && !empty {
					t.Errorf("%s %s %s: %d %.300s", op.id, op.method, target, status, raw)
				}
				if found := leaks(target, raw); len(found) > 0 {
					t.Errorf("%s %s reveals %v", op.id, target, found)
				}
			}
		}
	})

	t.Run("a reference inside the request", func(t *testing.T) {
		org, project := "/organizations/"+attacker.org, "/organizations/"+attacker.org+"/projects/"+attacker.ids["projectId"]
		with := func(id string, extra map[string]any) map[string]any {
			b := maps.Clone(bodies(attacker)[id].(map[string]any))
			maps.Copy(b, extra)
			return b
		}
		type m = map[string]any
		for name, c := range map[string]struct {
			method, path string
			body         any
		}{
			"environment of a monitor":     {"POST", project + "/monitors", with("createProjectMonitor", m{"environmentId": victim.ids["environmentId"]})},
			"environment of a credential":  {"POST", project + "/credentials", with("createProjectCredential", m{"environmentId": victim.ids["environmentId"]})},
			"environment of a metric rule": {"POST", project + "/metric-alert-rules", with("createMetricAlertRule", m{"environment_id": victim.ids["environmentId"]})},
			"environment of a collector":   {"POST", project + "/collectors", with("createCollector", m{"environment_id": victim.ids["environmentId"]})},
			"team of an alert rule":        {"POST", project + "/alert-rules", with("createProjectAlertRule", m{"teamId": victim.ids["teamId"]})},
			"project of a silence":         {"POST", org + "/silences", with("createSilence", m{"project_id": victim.ids["projectId"]})},
			"project of a Discord channel": {"POST", org + "/notifications/discord/link", with("createDiscordLink", m{"projectId": victim.ids["projectId"]})},
			"member of a colleague":        {"POST", org + "/notifications/discord/colleagues", with("addDiscordColleague", m{"userId": victim.ids["memberUserId"]})},
			"rule of a silence":            {"POST", org + "/silences", with("createSilence", m{"alert_rule_id": victim.ids["metricRuleId"]})},
			"project of a window":          {"POST", org + "/maintenance-windows", with("createMaintenanceWindow", m{"project_id": victim.ids["projectId"]})},
			"issue of an incident":         {"POST", org + "/incidents/" + attacker.ids["incidentId"] + "/link-issue", m{"issue_id": victim.ids["issueId"]}},
			"assignee of an incident":      {"POST", org + "/incidents/" + attacker.ids["incidentId"] + "/assign", m{"assigned_to": victim.ids["memberUserId"]}},
			"person of a schedule":         {"POST", org + "/on-call-schedules", with("createOnCallSchedule", m{"name": "Other", "participants": []any{victim.ids["memberUserId"]}})},
			"person of a replacement": {"POST", org + "/on-call-schedules/" + attacker.ids["scheduleId"] + "/overrides",
				with("addOnCallOverride", m{"user_id": victim.ids["memberUserId"]})},
			"person of the escalation": {"PUT", org + "/escalation-policy", bodies(victim)["saveEscalationPolicy"]},
			"schedule of the escalation": {"PUT", org + "/escalation-policy", with("saveEscalationPolicy", m{
				"levels": []any{m{"wait_minutes": 5, "targets": []any{m{"type": "schedule", "id": victim.ids["scheduleId"]}}}}})},
			"assignee of an issue": {"POST", org + "/issues/" + attacker.ids["issueId"] + "/assign", m{"userId": victim.ids["memberUserId"]}},
		} {
			status, raw := attacker.owner.Do(t, c.method, c.path, c.body)
			if status/100 != 4 || status == 429 {
				t.Errorf("%s: %d %.300s", name, status, raw)
			}
		}
	})

	t.Run("no session, and a page of another site", func(t *testing.T) {
		anonymous, forged := app.Anonymous(), victim.owner.WithoutCSRF()
		for _, op := range ops {
			if status, raw := anonymous.Do(t, op.method, victim.url(op), body(op, victim)); status != 401 && status != 403 {
				t.Errorf("%s without a session: %d %.300s", op.id, status, raw)
			}
			if op.method == http.MethodGet {
				continue
			}
			if status, raw := forged.Do(t, op.method, victim.url(op), body(op, victim)); status != 403 {
				t.Errorf("%s without the CSRF token: %d %.300s", op.id, status, raw)
			}
		}
	})

	t.Run("a viewer changes nothing", func(t *testing.T) {
		// What belongs to the person, or only reads.
		own := map[string]bool{
			"dryRunMetricAlertRule":              true, // reads metrics and stores nothing
			"createEmailNotificationDestination": true, "testDiscordDestination": true, "startWhatsAppOptIn": true,
			"createWebPushSubscription": true, "markAllNotificationsRead": true, "markNotificationRead": true,
			"upsertNotificationSubscription": true, "deleteNotificationDestination": true, "deleteWebPushSubscription": true,
		}
		for _, op := range ops {
			if op.method == http.MethodGet || own[op.id] {
				continue
			}
			if status, raw := viewer.Do(t, op.method, victim.url(op), body(op, victim)); status != 403 && status != 404 {
				t.Errorf("%s: %d %.300s", op.id, status, raw)
			}
		}
	})

	for name, sum := range snapshot(t, app, victim.org) {
		if sum != before[name] {
			t.Errorf("table %s of the victim changed: %s → %s", name, before[name], sum)
		}
	}
}
