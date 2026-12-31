//go:build integration

package alerts

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"

	"github.com/Yhanko/vigia/internal/modules/identity"
	"github.com/Yhanko/vigia/internal/modules/organizations"
	"github.com/Yhanko/vigia/internal/modules/quotas"
	"github.com/Yhanko/vigia/internal/platform/database"
)

type fakeAuthorizer struct {
	denied map[organizations.Permission]error
}

func (f fakeAuthorizer) Authorize(_ context.Context, _ database.TenantID, _ organizations.Actor, p organizations.Permission) (string, error) {
	return "owner", f.denied[p]
}

// TestMetricRuleManagement covers CTO #107, through HTTP.
func TestMetricRuleManagement(t *testing.T) {
	e := newEngine(t)
	limits, err := quotas.NewService(quotas.ServiceConfig{Pool: e.App, Authorizer: fakeAuthorizer{}, Clock: e.clk})
	if err != nil {
		t.Fatal(err)
	}
	auth := &fakeAuthorizer{}
	svc, err := NewService(ServiceConfig{Pool: e.App, Clock: e.clk, Authorizer: auth, Limiter: limits})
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
			next.ServeHTTP(w, r.WithContext(identity.WithActiveSession(r.Context(), identity.ActiveSession{UserID: e.org.Owner.String(), LastAuthAt: time.Now()})))
		})
	})
	h.MountMetricRuleRoutes(router)
	call := func(t *testing.T, method, path string, body any, want int) (out MetricRule) {
		t.Helper()
		raw, _ := json.Marshal(body)
		req := httptest.NewRequest(method, path, bytes.NewReader(raw))
		req.Header.Set("Content-Type", "application/json")
		req.RemoteAddr = "203.0.113.77:1234"
		rec := httptest.NewRecorder()
		router.ServeHTTP(rec, req)
		if rec.Code != want {
			t.Fatalf("%s %s: status %d, want %d: %s", method, path, rec.Code, want, rec.Body.String())
		}
		_ = json.Unmarshal(rec.Body.Bytes(), &out)
		return out
	}
	project := func() string {
		return "/organizations/" + e.org.ID.String() + "/projects/" + e.org.Project.String() + "/metric-alert-rules"
	}
	one := func(id string) string { return "/organizations/" + e.org.ID.String() + "/metric-alert-rules/" + id }
	input := func() map[string]any {
		return map[string]any{"name": "CPU", "query": map[string]any{"metric": "cpu", "aggregation": "max", "window": "2m"}, "operator": ">", "threshold": 90}
	}

	t.Run("create, list, get, update and delete, with audit", func(t *testing.T) {
		e.fresh(t)
		created := call(t, http.MethodPost, project(), input(), http.StatusCreated)
		if got := call(t, http.MethodGet, one(created.ID), nil, http.StatusOK); got.Name != "CPU" || got.Version != 1 || got.Status.State != StateNormal {
			t.Errorf("get: %+v", got)
		}
		req := httptest.NewRequest(http.MethodGet, project(), nil)
		rec := httptest.NewRecorder()
		router.ServeHTTP(rec, req)
		var list struct{ Items []MetricRule }
		if err := json.Unmarshal(rec.Body.Bytes(), &list); err != nil || len(list.Items) != 1 || list.Items[0].ID != created.ID {
			t.Errorf("list: %s (%v)", rec.Body.String(), err)
		}
		updated := call(t, http.MethodPatch, one(created.ID), map[string]any{"name": "Processor", "threshold": 50}, http.StatusOK)
		if updated.Name != "Processor" || updated.Threshold != 50 || updated.Version != 2 || updated.Operator != ">" {
			t.Errorf("update: %+v", updated)
		}
		call(t, http.MethodPatch, one(created.ID), map[string]any{"operator": "; DROP"}, http.StatusBadRequest)
		call(t, http.MethodDelete, one(created.ID), nil, http.StatusNoContent)
		call(t, http.MethodGet, one(created.ID), nil, http.StatusNotFound)
		call(t, http.MethodDelete, one(created.ID), nil, http.StatusNotFound)
		for _, action := range []string{"created", "updated", "deleted"} {
			if n := e.count(t, `SELECT count(*) FROM audit_logs WHERE organization_id = $1 AND resource_type = 'metric_alert_rule' AND resource_id = $2 AND action = $3 AND ip_prefix <> '203.0.113.77'`,
				e.org.ID, created.ID, "metric_alert_rule."+action); n != 1 {
				t.Errorf("%d audit entries for %s, want 1 without the full address", n, action)
			}
		}
	})

	t.Run("disabling or deleting closes the incident and stops the alerts", func(t *testing.T) {
		for _, stop := range []func(id string){
			func(id string) { call(t, http.MethodPatch, one(id), map[string]any{"enabled": false}, http.StatusOK) },
			func(id string) { call(t, http.MethodDelete, one(id), nil, http.StatusNoContent) },
			func(id string) { call(t, http.MethodPatch, one(id), map[string]any{"threshold": 1000}, http.StatusOK) },
		} {
			e.fresh(t)
			id := call(t, http.MethodPost, project(), input(), http.StatusCreated).ID
			e.point(t, "a", 99)
			e.cycle(t)
			if got := call(t, http.MethodGet, one(id), nil, http.StatusOK); got.Status.State != StateFiring || got.Status.FiringGroups != 1 {
				t.Errorf("status: %+v", got.Status)
			}
			stop(id)
			if n := e.count(t, openIncidents, e.org.ID); n != 0 {
				t.Errorf("%d incidents still open", n)
			}
			e.enq.args = nil
			e.clk.Advance(time.Minute)
			e.cycle(t)
			if n := len(e.enq.args); n != 0 {
				t.Errorf("%d notifications afterwards", n)
			}
		}
	})

	t.Run("a new name does not close the incident", func(t *testing.T) {
		e.fresh(t)
		id := call(t, http.MethodPost, project(), input(), http.StatusCreated).ID
		e.point(t, "a", 99)
		e.cycle(t)
		call(t, http.MethodPatch, one(id), map[string]any{"name": "Other"}, http.StatusOK)
		if n := e.count(t, openIncidents, e.org.ID); n != 1 {
			t.Errorf("%d open incidents, want 1", n)
		}
	})

	t.Run("the plan limit counts error rules and metric rules", func(t *testing.T) {
		e.fresh(t)
		limit := e.count(t, `SELECT p.max_alert_rules_per_project FROM organizations o JOIN plans p ON p.id = o.plan WHERE o.id = $1`, e.org.ID)
		e.Exec(t, `INSERT INTO alert_rules (id, organization_id, project_id, name, rule_type) VALUES ($1, $2, $3, 'error rule', 'new_issue')`, uuid.New(), e.org.ID, e.org.Project)
		for range limit - 1 {
			call(t, http.MethodPost, project(), input(), http.StatusCreated)
		}
		call(t, http.MethodPost, project(), input(), http.StatusTooManyRequests)
	})

	t.Run("another organization sees nothing", func(t *testing.T) {
		e.fresh(t)
		id := call(t, http.MethodPost, project(), input(), http.StatusCreated).ID
		foreignProject := project()
		e.fresh(t)
		call(t, http.MethodGet, one(id), nil, http.StatusNotFound)
		call(t, http.MethodPatch, one(id), map[string]any{"enabled": false}, http.StatusNotFound)
		call(t, http.MethodDelete, one(id), nil, http.StatusNotFound)
		mixed := "/organizations/" + e.org.ID.String() + foreignProject[len("/organizations/")+36:]
		call(t, http.MethodPost, mixed, input(), http.StatusNotFound)
		call(t, http.MethodGet, mixed, nil, http.StatusNotFound)
	})

	t.Run("environment of another project", func(t *testing.T) {
		e.fresh(t)
		other := e.org.Environment
		e.fresh(t)
		in := input()
		in["environment_id"] = other.String()
		call(t, http.MethodPost, project(), in, http.StatusBadRequest)
		in["environment_id"] = e.org.Environment.String()
		call(t, http.MethodPost, project(), in, http.StatusCreated)
	})

	t.Run("permissions", func(t *testing.T) {
		e.fresh(t)
		id := call(t, http.MethodPost, project(), input(), http.StatusCreated).ID
		defer func() { auth.denied = nil }()
		auth.denied = map[organizations.Permission]error{organizations.PermProjectUpdate: organizations.ErrForbidden, organizations.PermProjectDelete: organizations.ErrForbidden}
		call(t, http.MethodGet, one(id), nil, http.StatusOK)
		call(t, http.MethodPost, project(), input(), http.StatusForbidden)
		call(t, http.MethodPatch, one(id), map[string]any{"enabled": false}, http.StatusForbidden)
		call(t, http.MethodDelete, one(id), nil, http.StatusForbidden)
		auth.denied = map[organizations.Permission]error{organizations.PermProjectRead: errors.New("database is down")}
		call(t, http.MethodGet, one(id), nil, http.StatusInternalServerError)
	})
}
