//go:build integration

// Package dbtest starts a throwaway, fully migrated TimescaleDB for integration
// tests, with an administrator pool (seeding) and a vigia_app pool (the code
// under test, subject to RLS).
package dbtest

import (
	"context"
	"net/url"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/testcontainers/testcontainers-go"
	"github.com/testcontainers/testcontainers-go/modules/postgres"
	"github.com/testcontainers/testcontainers-go/wait"

	"github.com/Yhanko/vigia/internal/platform/crypto"
	"github.com/Yhanko/vigia/internal/platform/database"
	"github.com/Yhanko/vigia/migrations"
)

const image = "timescale/timescaledb:2.32.1-pg18@sha256:70e6526ad8e31e3f4833f2c5863b50b92d7a6bee4d432ad1f660e2c6dd956d94"

const appPassword = "test_app_password"

// DB is a migrated test database.
type DB struct {
	Admin    *pgxpool.Pool // superuser: seeding and assertions only
	App      *pgxpool.Pool // vigia_app: what the application uses
	AdminDSN string
}

// Start runs a database container that lives until the test ends.
func Start(t *testing.T) *DB {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	ctr, err := postgres.Run(ctx, image,
		postgres.WithDatabase("vigia"),
		postgres.WithUsername("vigia_admin"),
		postgres.WithPassword("test_admin_password"),
		testcontainers.WithEnv(map[string]string{
			"POSTGRES_INITDB_ARGS":  "--nosync --set fsync=off",
			"NO_TS_TUNE":            "true",
			"TIMESCALEDB_TELEMETRY": "off",
		}),
		testcontainers.WithWaitStrategy(
			wait.ForLog("database system is ready to accept connections").WithOccurrence(2).WithStartupTimeout(2*time.Minute),
		),
	)
	if err != nil {
		t.Fatalf("start timescaledb: %v", err)
	}
	t.Cleanup(func() { _ = testcontainers.TerminateContainer(ctr) })

	dsn, err := ctr.ConnectionString(ctx, "sslmode=disable")
	if err != nil {
		t.Fatalf("connection string: %v", err)
	}
	if err := database.EnsureRoles(ctx, dsn, appPassword); err != nil {
		t.Fatalf("EnsureRoles: %v", err)
	}
	if err := database.Migrate(ctx, dsn, migrations.FS, "up"); err != nil {
		t.Fatalf("Migrate up: %v", err)
	}
	u, err := url.Parse(dsn)
	if err != nil {
		t.Fatal(err)
	}
	u.User = url.UserPassword("vigia_app", appPassword)
	return &DB{Admin: pool(t, dsn), App: pool(t, u.String()), AdminDSN: dsn}
}

func pool(t *testing.T, dsn string) *pgxpool.Pool {
	t.Helper()
	p, err := database.NewPool(context.Background(), dsn, database.PoolOptions{MaxConns: 6, StatementTimeout: 10 * time.Second})
	if err != nil {
		t.Fatalf("pool: %v", err)
	}
	t.Cleanup(p.Close)
	return p
}

// Exec runs a seeding statement as the administrator.
func (d *DB) Exec(t *testing.T, sql string, args ...any) {
	t.Helper()
	if _, err := d.Admin.Exec(context.Background(), sql, args...); err != nil {
		t.Fatalf("seed: %v\n%s", err, sql)
	}
}

// Org is a seeded organization with one project, one environment and one
// verified owner.
type Org struct {
	ID, Project, Environment, Owner uuid.UUID
	OwnerEmail                      string
}

// Tenant returns the tenant identifier of the organization.
func (o Org) Tenant() database.TenantID {
	tid, err := database.ParseTenantID(o.ID.String())
	if err != nil {
		panic(err)
	}
	return tid
}

// SeedOrg creates an organization called slug.
func (d *DB) SeedOrg(t *testing.T, slug string) Org {
	t.Helper()
	o := Org{ID: uuid.New(), Project: uuid.New(), Environment: uuid.New()}
	d.Exec(t, `INSERT INTO organizations (id, name, slug, plan) VALUES ($1, $2, $2, 'beta')`, o.ID, slug)
	d.Exec(t, `INSERT INTO projects (id, organization_id, public_id, name, slug, platform)
		VALUES ($1, $2, (SELECT COALESCE(max(public_id), 7000) + 1 FROM projects), $3, $3, 'go')`, o.Project, o.ID, slug+"-api")
	d.Exec(t, `INSERT INTO environments (id, organization_id, project_id, name) VALUES ($1, $2, $3, 'production')`, o.Environment, o.ID, o.Project)
	o.OwnerEmail = "owner@" + slug + ".example"
	o.Owner = d.SeedMember(t, o, o.OwnerEmail, "owner")
	return o
}

// SeedMember creates a verified user with an active membership.
func (d *DB) SeedMember(t *testing.T, o Org, email, role string) uuid.UUID {
	t.Helper()
	id := uuid.New()
	d.Exec(t, `INSERT INTO users (id, email, name, password_hash, status, email_verified_at) VALUES ($1, $2, $2, 'h', 'active', now())`, id, email)
	d.Exec(t, `INSERT INTO memberships (id, organization_id, user_id, role, status) VALUES ($1, $2, $3, $4, 'active')`, uuid.New(), o.ID, id, role)
	return id
}

// SeedDestination stores an active notification destination with an encrypted
// configuration; owner may be uuid.Nil for one that belongs to nobody.
func (d *DB) SeedDestination(t *testing.T, enc *crypto.EnvelopeEncrypter, o Org, owner uuid.UUID, channel, config string) uuid.UUID {
	t.Helper()
	id := uuid.New()
	sealed, err := enc.Encrypt(crypto.Scope{
		OwnerType: "org", OwnerID: o.ID.String(),
		Table: "notification_destinations", Column: "config_encrypted", RecordID: id.String(),
	}, []byte(config))
	if err != nil {
		t.Fatal(err)
	}
	var ownerArg *uuid.UUID
	if owner != uuid.Nil {
		ownerArg = &owner
	}
	d.Exec(t, `INSERT INTO notification_destinations (id, organization_id, owner_user_id, channel, name, config_encrypted, status)
		VALUES ($1, $2, $3, $4, $4, $5, 'active')`, id, o.ID, ownerArg, channel, sealed)
	return id
}

// Encrypter returns an envelope encrypter with a throwaway key.
func Encrypter(t *testing.T) *crypto.EnvelopeEncrypter {
	t.Helper()
	kr, err := crypto.ParseKeyring([]byte("k1:000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f"))
	if err != nil {
		t.Fatal(err)
	}
	enc, err := crypto.NewEnvelopeEncrypter(kr)
	if err != nil {
		t.Fatal(err)
	}
	return enc
}
