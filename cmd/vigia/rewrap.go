package main

import (
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"os/signal"
	"syscall"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/Yhanko/vigia/internal/modules/notifications"
	"github.com/Yhanko/vigia/internal/modules/notifications/port"
	"github.com/Yhanko/vigia/internal/modules/privacy"
	"github.com/Yhanko/vigia/internal/modules/sourcemaps"
	"github.com/Yhanko/vigia/internal/platform/config"
	"github.com/Yhanko/vigia/internal/platform/crypto"
	"github.com/Yhanko/vigia/internal/platform/database"
	"github.com/Yhanko/vigia/internal/platform/objectstore"
	"github.com/Yhanko/vigia/internal/platform/telemetry"
)

// encryptedColumns are the columns that hold an ADR-015 envelope. A test
// compares them with the schema, so none can be forgotten.
var encryptedColumns = []struct{ table, column, ownerType, owner string }{
	{"users", "mfa_secret_encrypted", crypto.OwnerTypeUser, "id"},
	{"notification_destinations", "config_encrypted", crypto.OwnerTypeOrg, "organization_id"},
	{"collectors", "credentials_encrypted", crypto.OwnerTypeOrg, "organization_id"},
	{"sso_connections", "oidc_client_secret_encrypted", crypto.OwnerTypeOrg, "organization_id"},
	{"data_requests", "subject_encrypted", crypto.OwnerTypeOrg, "organization_id"},
}

const rewrapBatch = 200

// runRewrapKeys moves everything encrypted to the active key, the first line of
// ENCRYPTION_KEY_FILE (ADR-015 §3.4). It may run while Vigia works, and again
// after a failure.
func runRewrapKeys() error {
	cfg, err := config.LoadDatabaseOnly()
	if err != nil {
		return err
	}
	logger, err := telemetry.NewLogger(os.Stdout, cfg.LogLevel, "vigia-db", cfg.AppEnv)
	if err != nil {
		return err
	}
	slog.SetDefault(logger)

	secret, err := config.ReadSecretFile(os.Getenv, "ENCRYPTION_KEY_FILE")
	if err != nil {
		return err
	}
	if secret.IsEmpty() {
		return errors.New("ENCRYPTION_KEY_FILE is required")
	}
	keyring, err := crypto.ParseKeyring([]byte(secret.Value()))
	if err != nil {
		return fmt.Errorf("load ENCRYPTION_KEY_FILE: %w", err)
	}
	cipher, err := crypto.NewEnvelopeEncrypter(keyring)
	if err != nil {
		return err
	}
	store, err := buildArtifactStoreWithEnv(cfg, os.Getenv)
	if err != nil {
		return fmt.Errorf("open artifact store: %w", err)
	}
	dsn, err := cfg.DatabaseDSN()
	if err != nil {
		return err
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	pool, err := database.NewPool(ctx, dsn, database.PoolOptions{MaxConns: 2})
	if err != nil {
		return err
	}
	defer pool.Close()

	pepper, _, err := config.ReadPepperFile(os.Getenv)
	if err != nil {
		return err
	}
	r := &rewrapper{pool: pool, store: store, cipher: cipher, logger: logger, pepper: []byte(pepper.Value())}
	if err := r.run(ctx); err != nil {
		return err
	}
	logger.Info("encryption keys rewrapped", "active_key_id", keyring.ActiveKeyID(),
		"checked", r.checked, "rewrapped", r.rewrapped, "missing_objects", r.missing, "unreadable", r.unreadable,
		"addresses_indexed", r.indexed)
	if r.unreadable > 0 {
		return fmt.Errorf("%d values cannot be read with the keys in ENCRYPTION_KEY_FILE: do not remove any key", r.unreadable)
	}
	return nil
}

type rewrapper struct {
	pool   *pgxpool.Pool
	store  objectstore.ObjectStore
	cipher *crypto.EnvelopeEncrypter
	logger *slog.Logger
	pepper []byte // API_KEY_PEPPER in use; empty leaves the address index alone

	checked, rewrapped, missing, unreadable, indexed int
}

func (r *rewrapper) run(ctx context.Context) error {
	// Without this, row level security would hide the rows, and "nothing left"
	// would be a lie.
	var sees bool
	if err := r.pool.QueryRow(ctx, `SELECT rolsuper OR rolbypassrls FROM pg_roles WHERE rolname = current_user`).Scan(&sees); err != nil {
		return err
	}
	if !sees {
		return errors.New("this command needs the database owner, not the application role")
	}
	for _, c := range encryptedColumns {
		if err := r.column(ctx, c.table, c.column, c.ownerType, c.owner); err != nil {
			return fmt.Errorf("%s.%s: %w", c.table, c.column, err)
		}
	}
	if len(r.pepper) > 0 {
		if err := r.addresses(ctx); err != nil {
			return fmt.Errorf("address index: %w", err)
		}
	}
	for _, o := range []struct {
		name, query string
		object      func(org, id string, part int, key string) (string, crypto.Scope)
	}{
		{"artifact_chunks", `SELECT organization_id::text, sha1, 0, object_key FROM artifact_chunks`,
			func(org, sha1 string, _ int, key string) (string, crypto.Scope) {
				return key, sourcemaps.ChunkScope(org, sha1)
			}},
		{"sourcemap_artifacts", `SELECT DISTINCT organization_id::text, sha256, 0, object_key FROM sourcemap_artifacts`,
			func(org, sha256 string, _ int, key string) (string, crypto.Scope) {
				return key, sourcemaps.ArtifactScope(org, sha256)
			}},
		{"data exports", `SELECT organization_id::text, id::text, part, '' FROM data_requests, generate_series(0, part_count - 1) part
			WHERE kind = 'export' AND status = 'completed'`,
			func(org, id string, part int, _ string) (string, crypto.Scope) {
				return privacy.ExportPart(org, id, part)
			}},
	} {
		if err := r.objects(ctx, o.name, o.query, o.object); err != nil {
			return fmt.Errorf("%s: %w", o.name, err)
		}
	}
	return nil
}

func (r *rewrapper) column(ctx context.Context, table, column, ownerType, owner string) error {
	t, c, o := pgx.Identifier{table}.Sanitize(), pgx.Identifier{column}.Sanitize(), pgx.Identifier{owner}.Sanitize()
	type value struct {
		ID, Owner string
		Envelope  []byte
	}
	after := "00000000-0000-0000-0000-000000000000"
	for {
		rows, err := r.pool.Query(ctx, fmt.Sprintf(
			`SELECT id::text, %s::text, %s FROM %s WHERE id > $1::uuid AND %s IS NOT NULL ORDER BY id LIMIT %d`,
			o, c, t, c, rewrapBatch), after)
		if err != nil {
			return err
		}
		batch, err := pgx.CollectRows(rows, pgx.RowToStructByPos[value])
		if err != nil {
			return err
		}
		if len(batch) == 0 {
			return nil
		}
		for _, v := range batch {
			after = v.ID
			fresh := r.rewrap(crypto.Scope{OwnerType: ownerType, OwnerID: v.Owner, Table: table, Column: column, RecordID: v.ID}, v.Envelope)
			if fresh == nil {
				continue
			}
			// A value changed meanwhile was written with the active key.
			if _, err := r.pool.Exec(ctx, fmt.Sprintf(`UPDATE %s SET %s = $1 WHERE id = $2::uuid AND %s = $3`, t, c, c),
				fresh, v.ID, v.Envelope); err != nil {
				return err
			}
		}
	}
}

// addresses indexes the destinations by the pepper in use, so an opt-out or a
// bounced email still finds them after the pepper is replaced.
func (r *rewrapper) addresses(ctx context.Context) error {
	type destination struct {
		ID, Org, Channel string
		Config, HMAC     []byte
	}
	after := "00000000-0000-0000-0000-000000000000"
	for {
		rows, err := r.pool.Query(ctx, `SELECT id::text, organization_id::text, channel, config_encrypted, address_hmac
			FROM notification_destinations WHERE id > $1::uuid AND address_hmac IS NOT NULL AND config_encrypted IS NOT NULL
			ORDER BY id LIMIT $2`, after, rewrapBatch)
		if err != nil {
			return err
		}
		batch, err := pgx.CollectRows(rows, pgx.RowToStructByPos[destination])
		if err != nil {
			return err
		}
		if len(batch) == 0 {
			return nil
		}
		for _, d := range batch {
			after = d.ID
			plain, err := r.cipher.Decrypt(crypto.Scope{OwnerType: crypto.OwnerTypeOrg, OwnerID: d.Org,
				Table: "notification_destinations", Column: "config_encrypted", RecordID: d.ID}, d.Config)
			if err != nil {
				continue // already counted and logged as unreadable
			}
			var address struct {
				Address string `json:"address"`
				ChatID  string `json:"chat_id"`
			}
			if err := json.Unmarshal(plain, &address); err != nil {
				return fmt.Errorf("destination %s: invalid configuration", d.ID)
			}
			sum := notifications.ComputeAddressHMAC(r.pepper, port.Channel(d.Channel), cmp.Or(address.Address, address.ChatID))
			if sum == nil || bytes.Equal(sum, d.HMAC) {
				continue
			}
			if _, err := r.pool.Exec(ctx, `UPDATE notification_destinations SET address_hmac = $1 WHERE id = $2::uuid AND address_hmac = $3`,
				sum, d.ID, d.HMAC); err != nil {
				return err
			}
			r.indexed++
		}
	}
}

func (r *rewrapper) objects(ctx context.Context, name, query string, object func(org, id string, part int, key string) (string, crypto.Scope)) error {
	type row struct {
		Org, ID string
		Part    int
		Key     string
	}
	rows, err := r.pool.Query(ctx, query)
	if err != nil {
		return err
	}
	all, err := pgx.CollectRows(rows, pgx.RowToStructByPos[row])
	if err != nil {
		return err
	}
	for _, o := range all {
		key, scope := object(o.Org, o.ID, o.Part, o.Key)
		envelope, err := r.store.Get(ctx, key)
		if errors.Is(err, objectstore.ErrNotFound) {
			r.missing++
			r.logger.Warn("object is not in the store", "kind", name, "record_id", o.ID)
			continue
		}
		if err != nil {
			return err
		}
		if fresh := r.rewrap(scope, envelope); fresh != nil {
			if err := r.store.Put(ctx, key, fresh); err != nil {
				return err
			}
		}
	}
	return nil
}

// rewrap returns the envelope under the active key, or nil when there is
// nothing to write.
func (r *rewrapper) rewrap(scope crypto.Scope, envelope []byte) []byte {
	r.checked++
	fresh, changed, err := r.cipher.Rewrap(scope, envelope)
	if err != nil {
		r.unreadable++
		r.logger.Error("value cannot be read", "table", scope.Table, "column", scope.Column, "record_id", scope.RecordID)
		return nil
	}
	if !changed {
		return nil
	}
	r.rewrapped++
	return fresh
}
