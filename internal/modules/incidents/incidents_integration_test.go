//go:build integration

package incidents

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/Yhanko/vigia/internal/modules/identity"
	"github.com/Yhanko/vigia/internal/platform/database"
	"github.com/Yhanko/vigia/internal/platform/database/dbtest"
)

// TestSuppressionIsAudited covers CTO #110 and #112 for incidents, silences and
// maintenance windows, through HTTP.
func TestSuppressionIsAudited(t *testing.T) {
	db := dbtest.Start(t)
	a, b := db.SeedOrg(t, "inc-a"), db.SeedOrg(t, "inc-b")
	svc, err := NewService(ServiceConfig{Pool: db.App})
	if err != nil {
		t.Fatal(err)
	}
	h, err := NewHandler(svc, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	router := chi.NewRouter()
	router.Use(func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			next.ServeHTTP(w, r.WithContext(identity.WithActiveSession(r.Context(), identity.ActiveSession{UserID: a.Owner.String()})))
		})
	})
	h.Mount(router)
	call := func(t *testing.T, method, path string, body any, want int) string {
		t.Helper()
		raw, _ := json.Marshal(body)
		req := httptest.NewRequest(method, "/organizations/"+path, bytes.NewReader(raw))
		req.Header.Set("Content-Type", "application/json")
		req.RemoteAddr = "203.0.113.77:1234"
		rec := httptest.NewRecorder()
		router.ServeHTTP(rec, req)
		if rec.Code != want {
			t.Fatalf("%s %s: status %d, want %d: %s", method, path, rec.Code, want, rec.Body.String())
		}
		var out struct{ ID string }
		_ = json.Unmarshal(rec.Body.Bytes(), &out)
		return out.ID
	}
	audited := func(t *testing.T, action, id string) {
		t.Helper()
		var n int
		var ip string
		if err := db.Admin.QueryRow(context.Background(), `SELECT count(*), coalesce(max(ip_prefix::text), '') FROM audit_logs
			WHERE organization_id = $1 AND action = $2 AND resource_id = $3 AND actor_id = $4`, a.ID, action, id, a.Owner).Scan(&n, &ip); err != nil {
			t.Fatal(err)
		}
		if n != 1 || ip != "203.0.113.0/24" {
			t.Errorf("%s: %d audit entries with address %q, want 1 with 203.0.113.0/24", action, n, ip)
		}
	}
	now := time.Now().UTC()
	silence := func(over map[string]any) map[string]any {
		in := map[string]any{"reason": "deploy", "starts_at": now, "ends_at": now.Add(time.Hour)}
		for k, v := range over {
			in[k] = v
		}
		return in
	}
	window := func(over map[string]any) map[string]any {
		in := silence(over)
		delete(in, "reason")
		in["title"] = "Deploy"
		return in
	}

	t.Run("silence", func(t *testing.T) {
		id := call(t, http.MethodPost, a.ID.String()+"/silences", silence(map[string]any{"project_id": a.Project, "environment_id": a.Environment}), http.StatusCreated)
		audited(t, "silence.created", id)
		call(t, http.MethodDelete, b.ID.String()+"/silences/"+id, nil, http.StatusNotFound)
		call(t, http.MethodDelete, a.ID.String()+"/silences/"+id, nil, http.StatusNoContent)
		audited(t, "silence.cancelled", id)
	})
	t.Run("maintenance window", func(t *testing.T) {
		id := call(t, http.MethodPost, a.ID.String()+"/maintenance-windows", window(map[string]any{"project_id": a.Project}), http.StatusCreated)
		audited(t, "maintenance_window.created", id)
		call(t, http.MethodDelete, b.ID.String()+"/maintenance-windows/"+id, nil, http.StatusNotFound)
		call(t, http.MethodDelete, a.ID.String()+"/maintenance-windows/"+id, nil, http.StatusNoContent)
		audited(t, "maintenance_window.cancelled", id)
	})
	t.Run("only covers what exists in the organization", func(t *testing.T) {
		for name, scope := range map[string]map[string]any{
			"foreign project":     {"project_id": b.Project},
			"foreign environment": {"project_id": a.Project, "environment_id": b.Environment},
			"mixed":               {"project_id": b.Project, "environment_id": a.Environment},
		} {
			t.Run(name, func(t *testing.T) {
				call(t, http.MethodPost, a.ID.String()+"/silences", silence(scope), http.StatusBadRequest)
				call(t, http.MethodPost, a.ID.String()+"/maintenance-windows", window(scope), http.StatusBadRequest)
			})
		}
		call(t, http.MethodPost, a.ID.String()+"/silences", silence(map[string]any{"alert_rule_id": uuid.New()}), http.StatusBadRequest)
	})
	t.Run("incident", func(t *testing.T) {
		var id uuid.UUID
		if err := database.WithTenantTx(context.Background(), db.App, a.Tenant(), func(tx pgx.Tx) (err error) {
			id, _, err = svc.Open(context.Background(), tx, OpenInput{OrganizationID: a.ID, ProjectID: a.Project, SourceType: SourceMonitor, SourceID: uuid.New(), DedupKey: "k", Title: "Down", Severity: SeverityCritical, OccurredAt: now})
			return err
		}); err != nil {
			t.Fatal(err)
		}
		path := a.ID.String() + "/incidents/" + id.String()
		call(t, http.MethodPost, path+"/acknowledge", nil, http.StatusOK)
		audited(t, "incident.acknowledged", id.String())
	})
}
