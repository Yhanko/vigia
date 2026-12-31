//go:build integration

package stream

import (
	"context"
	"crypto/rand"
	"strings"
	"testing"

	"github.com/google/uuid"

	"github.com/Yhanko/vigia/internal/platform/database/dbtest"
)

// TestRevalidation covers CTO #114: a stream closes as soon as its session or
// credential could not open a new one.
func TestRevalidation(t *testing.T) {
	db := dbtest.Start(t)
	ctx := context.Background()
	reval := NewPostgresRevalidator(db.App)
	random := func() []byte { b := make([]byte, 32); _, _ = rand.Read(b); return b }

	for _, tc := range []struct {
		name, sql string
		byOrg     bool
		want      bool
	}{
		{name: "nothing changed", want: true},
		{name: "revoked", sql: `UPDATE sessions SET revoked_at = now() WHERE id = $1`},
		{name: "idle for too long", sql: `UPDATE sessions SET expires_at = now() - interval '1 second' WHERE id = $1`},
		{name: "absolute expiry", sql: `UPDATE sessions SET absolute_expires_at = now() - interval '1 second' WHERE id = $1`},
		{name: "second factor pending", sql: `UPDATE sessions SET mfa_pending = true WHERE id = $1`},
		{name: "organization being deleted", sql: `UPDATE organizations SET status = 'pending_deletion' WHERE id = $1`, byOrg: true},
		{name: "membership removed", sql: `UPDATE memberships SET status = 'removed' WHERE organization_id = $1`, byOrg: true},
	} {
		t.Run("session: "+tc.name, func(t *testing.T) {
			org := db.SeedOrg(t, "s-"+uuid.NewString()[:8])
			session := uuid.New()
			db.Exec(t, `INSERT INTO sessions (id, user_id, token_hash, csrf_token_hash, last_auth_at, expires_at, absolute_expires_at)
				VALUES ($1, $2, $3, $4, now(), now() + interval '1 hour', now() + interval '1 day')`, session, org.Owner, random(), random())
			if tc.sql != "" {
				id := session
				if tc.byOrg {
					id = org.ID
				}
				db.Exec(t, tc.sql, id)
			}
			if got := reval.ValidateSessionMembership(ctx, session.String(), org.Owner.String(), org.ID.String()); got != tc.want {
				t.Errorf("valid = %v, want %v", got, tc.want)
			}
		})
	}

	for _, tc := range []struct {
		name, sql string
		target    func(o dbtest.Org, cred uuid.UUID) uuid.UUID
		want      bool
	}{
		{name: "nothing changed", want: true},
		{name: "revoked", sql: `UPDATE api_credentials SET revoked_at = now() WHERE id = $1`, target: func(_ dbtest.Org, c uuid.UUID) uuid.UUID { return c }},
		{name: "expired", sql: `UPDATE api_credentials SET expires_at = now() - interval '1 second' WHERE id = $1`, target: func(_ dbtest.Org, c uuid.UUID) uuid.UUID { return c }},
		{name: "organization being deleted", sql: `UPDATE organizations SET status = 'pending_deletion' WHERE id = $1`, target: func(o dbtest.Org, _ uuid.UUID) uuid.UUID { return o.ID }},
		{name: "project being deleted", sql: `UPDATE projects SET status = 'deleting' WHERE id = $1`, target: func(o dbtest.Org, _ uuid.UUID) uuid.UUID { return o.Project }},
	} {
		t.Run("credential: "+tc.name, func(t *testing.T) {
			org := db.SeedOrg(t, "c-"+uuid.NewString()[:8])
			cred := uuid.New()
			db.Exec(t, `INSERT INTO api_credentials (id, organization_id, project_id, name, kind, prefix, secret_hash, created_by)
				VALUES ($1, $2, $3, 'cli', 'client', $4, $5, $6)`, cred, org.ID, org.Project, strings.ReplaceAll(uuid.NewString(), "-", "")[:12], random(), org.Owner)
			if tc.sql != "" {
				db.Exec(t, tc.sql, tc.target(org, cred))
			}
			if got := reval.ValidateCredential(ctx, cred.String(), org.ID.String()); got != tc.want {
				t.Errorf("valid = %v, want %v", got, tc.want)
			}
		})
	}
}

func TestCredentialOnlyGetsEventsOfItsProject(t *testing.T) {
	cred := streamPrincipal{isCredential: true, orgID: "o", projectID: "p"}
	pinned := streamPrincipal{isCredential: true, orgID: "o", projectID: "p", environmentID: "e"}
	human := streamPrincipal{orgID: "o", userID: "u"}
	for _, tc := range []struct {
		name                string
		ev                  Event
		cred, pinned, human bool
	}{
		{"own project", Event{Organization: "o", ProjectID: "p"}, true, false, true},
		{"own environment", Event{Organization: "o", ProjectID: "p", EnvironmentID: "e"}, true, true, true},
		{"other environment", Event{Organization: "o", ProjectID: "p", EnvironmentID: "f"}, true, false, true},
		{"other project", Event{Organization: "o", ProjectID: "q"}, false, false, true},
		{"no project", Event{Organization: "o"}, false, false, true},
		{"other organization", Event{Organization: "x", ProjectID: "p", EnvironmentID: "e"}, false, false, false},
	} {
		if got := cred.allowsEvent(tc.ev); got != tc.cred {
			t.Errorf("%s: project credential = %v, want %v", tc.name, got, tc.cred)
		}
		if got := pinned.allowsEvent(tc.ev); got != tc.pinned {
			t.Errorf("%s: environment credential = %v, want %v", tc.name, got, tc.pinned)
		}
		if got := human.allowsEvent(tc.ev); got != tc.human {
			t.Errorf("%s: member = %v, want %v", tc.name, got, tc.human)
		}
	}
}
