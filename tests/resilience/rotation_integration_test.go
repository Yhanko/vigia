//go:build integration

package resilience_test

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/Yhanko/vigia/internal/modules/credentials"
	"github.com/Yhanko/vigia/internal/modules/notifications"
	"github.com/Yhanko/vigia/internal/modules/notifications/port"
	"github.com/Yhanko/vigia/internal/modules/privacy"
	"github.com/Yhanko/vigia/internal/modules/sourcemaps"
	"github.com/Yhanko/vigia/internal/platform/crypto"
	"github.com/Yhanko/vigia/internal/platform/objectstore/disk"
	"github.com/Yhanko/vigia/tests/internal/apptest"
	"github.com/Yhanko/vigia/tests/internal/platformtest"
)

func cipherOf(t *testing.T, keys string) *crypto.EnvelopeEncrypter {
	t.Helper()
	keyring, err := crypto.ParseKeyring([]byte(keys))
	if err != nil {
		t.Fatal(err)
	}
	c, err := crypto.NewEnvelopeEncrypter(keyring)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

// TestSecretRotation follows docs/runbooks/compromisso-de-credencial.md on a
// running installation.
func TestSecretRotation(t *testing.T) {
	ctx := context.Background()
	app := apptest.Start(t)
	api := app.Run(t, "api")
	org := app.NewOrg(t, "rotation")
	owner := app.NewUser(t, org, "owner")
	write := func(name, value string) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(app.Secrets, name), []byte(value), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	restart := func() { t.Helper(); api.Stop(); api = app.Run(t, "api") }
	create := func(path string, body map[string]any) (id, secret string) {
		t.Helper()
		status, raw := owner.Do(t, "POST", "/organizations/"+org+path, body)
		var res struct{ ID, Secret string }
		if err := json.Unmarshal(raw, &res); err != nil || status/100 != 2 {
			t.Fatalf("%s: %d %s", path, status, raw)
		}
		return res.ID, res.Secret
	}
	project, _ := create("/projects", map[string]any{"name": "App", "slug": "app"})

	t.Run("encryption key", func(t *testing.T) {
		raw, err := os.ReadFile(filepath.Join(app.Secrets, "ENCRYPTION_KEY"))
		if err != nil {
			t.Fatal(err)
		}
		k1, k2 := string(raw), "k2:"+platformtest.RandomHex(t, 32)
		old, fresh := cipherOf(t, k1), cipherOf(t, k2)
		store, err := disk.New(disk.Config{BaseDir: app.Objects})
		if err != nil {
			t.Fatal(err)
		}
		const secret = "kept through the rotation"
		seal := func(scope crypto.Scope) []byte {
			t.Helper()
			enc, err := old.Encrypt(scope, []byte(secret))
			if err != nil {
				t.Fatal(err)
			}
			return enc
		}
		exec := func(sql string, args ...any) {
			t.Helper()
			if _, err := app.Admin.Exec(ctx, sql, args...); err != nil {
				t.Fatal(err)
			}
		}
		// One value in every place that holds encrypted data.
		id := uuid.NewString()
		columns := map[string]crypto.Scope{}
		column := func(table, name, ownerType, ownerID, recordID string) []byte {
			scope := crypto.Scope{OwnerType: ownerType, OwnerID: ownerID, Table: table, Column: name, RecordID: recordID}
			columns[table+"."+name] = scope
			return seal(scope)
		}
		exec(`UPDATE users SET mfa_secret_encrypted = $1 WHERE id = $2`, column("users", "mfa_secret_encrypted", "user", owner.UserID, owner.UserID), owner.UserID)
		exec(`INSERT INTO notification_destinations (id, organization_id, channel, name, config_encrypted) VALUES ($1, $2, 'webhook', 'Hook', $3)`,
			id, org, column("notification_destinations", "config_encrypted", "org", org, id))
		exec(`INSERT INTO collectors (id, organization_id, project_id, name, kind, output_kind, enabled, interval_seconds, timeout_seconds, config, credentials_encrypted, next_run_at)
			VALUES ($1, $2, $3, 'ERP', 'http_get_json', 'events', false, 300, 10, '{}', $4, now())`,
			id, org, project, column("collectors", "credentials_encrypted", "org", org, id))
		exec(`INSERT INTO data_requests (id, organization_id, project_id, kind, status, subject_field, subject_encrypted) VALUES ($1, $2, $3, 'erasure', 'pending', 'user.id', $4)`,
			id, org, project, column("data_requests", "subject_encrypted", "org", org, id))
		exec(`INSERT INTO sso_connections (id, organization_id, protocol, oidc_issuer, oidc_client_id, oidc_client_secret_encrypted)
			VALUES ($1, $2, 'oidc', 'https://idp.example.com', 'vigia', $3)`, id, org,
			column("sso_connections", "oidc_client_secret_encrypted", "org", org, id))

		sha1, sha256, export := strings.Repeat("a", 40), strings.Repeat("b", 64), uuid.NewString()
		objects := map[string]crypto.Scope{"org/" + org + "/chunk": sourcemaps.ChunkScope(org, sha1), "org/" + org + "/map": sourcemaps.ArtifactScope(org, sha256)}
		exec(`INSERT INTO artifact_chunks (organization_id, sha1, object_key, size_bytes) VALUES ($1::uuid, $2, $3, 1)`, org, sha1, "org/"+org+"/chunk")
		exec(`INSERT INTO sourcemap_artifacts (id, organization_id, project_id, debug_id, sha256, object_key, size_bytes) VALUES ($1, $2, $3, 'debug', $4, $5, 1)`,
			id, org, project, sha256, "org/"+org+"/map")
		exec(`INSERT INTO data_requests (id, organization_id, kind, status, part_count, completed_at) VALUES ($1, $2, 'export', 'completed', 2, now())`, export, org)
		for part := range 2 {
			key, scope := privacy.ExportPart(org, export, part)
			objects[key] = scope
		}
		for key, scope := range objects {
			if err := store.Put(ctx, key, seal(scope)); err != nil {
				t.Fatal(err)
			}
		}

		rows, err := app.Admin.Query(ctx, `SELECT table_name || '.' || column_name FROM information_schema.columns
			WHERE table_schema = 'public' AND column_name LIKE '%encrypted%' AND data_type = 'bytea'`)
		if err != nil {
			t.Fatal(err)
		}
		for rows.Next() {
			var name string
			if err := rows.Scan(&name); err != nil {
				t.Fatal(err)
			}
			if _, ok := columns[name]; !ok {
				t.Errorf("%s is encrypted, and neither this test nor `vigia db rewrap-keys` knows it", name)
			}
		}
		if err := rows.Err(); err != nil {
			t.Fatal(err)
		}

		// Taking the old key away too soon must be noticed.
		write("ENCRYPTION_KEY", k2)
		if out, err := app.Command("db", "rewrap-keys"); err == nil || !strings.Contains(out, "do not remove any key") {
			t.Fatalf("without the old key the command must fail: %v\n%s", err, out)
		}
		write("ENCRYPTION_KEY", k2+"\n"+k1)
		restart()
		for range 2 { // the second time there is nothing to do
			if out, err := app.Command("db", "rewrap-keys"); err != nil || strings.Contains(out, secret) {
				t.Fatalf("rewrap: %v\n%s", err, out)
			}
		}
		write("ENCRYPTION_KEY", k2)
		restart()

		check := func(name string, scope crypto.Scope, envelope []byte) {
			t.Helper()
			if plain, err := fresh.Decrypt(scope, envelope); err != nil || string(plain) != secret {
				t.Errorf("%s cannot be read with the new key alone: %v", name, err)
			}
		}
		for name, scope := range columns {
			var envelope []byte
			if err := app.Admin.QueryRow(ctx, fmt.Sprintf(`SELECT %q FROM %q WHERE id = $1`, scope.Column, scope.Table), scope.RecordID).Scan(&envelope); err != nil {
				t.Fatal(err)
			}
			check(name, scope, envelope)
		}
		for key, scope := range objects {
			envelope, err := store.Get(ctx, key)
			if err != nil {
				t.Fatal(err)
			}
			check(key, scope, envelope)
		}
	})

	ingest := func(key string) int {
		t.Helper()
		req, err := http.NewRequest(http.MethodPost, app.URL+"/api/v1/ingest/events", strings.NewReader(`{"events":[{"event_id":"`+uuid.NewString()+`","event_type":"t","title":"T","severity":"info"}]}`))
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Authorization", "Bearer "+key)
		req.Header.Set("Content-Type", "application/json")
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		_ = resp.Body.Close()
		return resp.StatusCode
	}

	t.Run("API key pepper", func(t *testing.T) {
		raw, err := os.ReadFile(filepath.Join(app.Secrets, "API_KEY_PEPPER"))
		if err != nil {
			t.Fatal(err)
		}
		oldPepper, newPepper := string(raw), platformtest.RandomHex(t, 32)
		key := func(name string) string {
			t.Helper()
			_, secret := create("/projects/"+project+"/credentials", map[string]any{"kind": "ingest", "name": name})
			return secret
		}
		hashOf := func(name string) (hash []byte) {
			t.Helper()
			if err := app.Admin.QueryRow(ctx, `SELECT secret_hash FROM api_credentials WHERE project_id = $1 AND name = $2`, project, name).Scan(&hash); err != nil {
				t.Fatal(err)
			}
			return hash
		}
		used, idle := key("used"), key("idle")
		const address = "alerts@example.com"
		destination, _ := create("/notification-destinations/email", map[string]any{"name": "Team", "email": address})
		var index []byte
		oldHash, idleHash := hashOf("used"), hashOf("idle")
		if got := ingest(used); got/100 != 2 {
			t.Fatalf("ingest before: %d", got)
		}

		write("API_KEY_PEPPER", newPepper+"\n"+oldPepper+"\n")
		restart()
		if got := ingest(used); got/100 != 2 {
			t.Fatalf("a key of the previous pepper during the transition: %d", got)
		}
		if got := ingest(strings.TrimSuffix(used, used[len(used)-4:]) + "0000"); got != 401 {
			t.Errorf("a wrong key during the transition: %d, want 401", got)
		}
		after := key("after")
		// The service saves the keys that were used every 30 seconds.
		platformtest.Eventually(t, 70*time.Second, "the key moves to the new pepper", func() bool {
			return bytes.Equal(hashOf("used"), credentials.HashSecret([]byte(newPepper), used))
		})
		if bytes.Equal(oldHash, hashOf("used")) || !bytes.Equal(idleHash, hashOf("idle")) {
			t.Error("only the key that was used must change")
		}
		for range 2 {
			if out, err := app.Command("db", "rewrap-keys"); err != nil || strings.Contains(out, address) {
				t.Fatalf("rewrap: %v\n%s", err, out)
			}
		}
		if err := app.Admin.QueryRow(ctx, `SELECT address_hmac FROM notification_destinations WHERE id = $1`, destination).Scan(&index); err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(index, notifications.ComputeAddressHMAC([]byte(newPepper), port.ChannelEmail, address)) {
			t.Error("the address is not indexed by the new pepper: its opt-out would be lost")
		}

		write("API_KEY_PEPPER", newPepper)
		restart()
		platformtest.Eventually(t, 70*time.Second, "the moved key works with the new pepper alone", func() bool { return ingest(used)/100 == 2 })
		if got := ingest(after); got/100 != 2 {
			t.Errorf("a key created during the transition: %d", got)
		}
		if got := ingest(idle); got != 401 {
			t.Errorf("a key that never moved: %d, want 401", got)
		}
	})

	t.Run("session secret", func(t *testing.T) {
		write("SESSION_SECRET", platformtest.RandomHex(t, 32))
		restart()
		if status, _ := owner.Do(t, "GET", "/organizations/"+org, nil); status != 401 {
			t.Errorf("a session of the old secret: %d, want 401", status)
		}
		app.NewUser(t, org, "admin") // signs in
	})
}
