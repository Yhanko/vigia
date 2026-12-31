package main

import (
	"fmt"
	"log/slog"
	"net"

	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/redis/go-redis/v9"

	"github.com/Yhanko/vigia/internal/modules/identity"
	"github.com/Yhanko/vigia/internal/modules/organizations"
	"github.com/Yhanko/vigia/internal/modules/quotas"
	"github.com/Yhanko/vigia/internal/modules/sso"
	"github.com/Yhanko/vigia/internal/platform/clock"
	"github.com/Yhanko/vigia/internal/platform/config"
	"github.com/Yhanko/vigia/internal/platform/crypto"
	"github.com/Yhanko/vigia/internal/platform/mailer"
	"github.com/Yhanko/vigia/internal/platform/ratelimit"
	"github.com/Yhanko/vigia/internal/platform/ssrf"
)

// ssoMaxResponse bounds discovery, JWKS and token responses.
const ssoMaxResponse = 1 << 20

type ssoDeps struct {
	cfg      config.Config
	pool     *pgxpool.Pool
	rdb      *redis.Client
	orgs     *organizations.Service
	sessions *identity.Service
	hasher   sso.PasswordHasher
	login    *identity.Handler
	cipher   *crypto.EnvelopeEncrypter
	quota    *quotas.Service
	limiter  ratelimit.Limiter
	mailer   *mailer.SMTPMailer
	clock    clock.Clock
	logger   *slog.Logger
}

// newSSOHandler wires enterprise SSO (ADR-040).
func newSSOHandler(d ssoDeps) (*sso.Handler, error) {
	client, err := ssrf.NewClient(ssrf.Options{MaxResponseBytes: ssoMaxResponse, RequireHTTPS: true})
	if err != nil {
		return nil, fmt.Errorf("init sso client: %w", err)
	}
	cfg := sso.Config{
		Pool: d.pool, Redis: d.rdb, Authorizer: d.orgs, Sessions: d.sessions, Hasher: d.hasher, Cipher: d.cipher,
		Quota: d.quota, Limiter: d.limiter, HTTP: client, DNS: net.DefaultResolver, AppURL: d.cfg.AppURL,
		Clock: d.clock, Logger: d.logger,
	}
	if d.mailer != nil { // a nil *SMTPMailer is not a nil interface
		cfg.Mailer = d.mailer
	}
	svc, err := sso.NewService(cfg)
	if err != nil {
		return nil, fmt.Errorf("init sso: %w", err)
	}
	return sso.NewHandler(svc, d.login, d.cfg.TrustedProxies, !d.cfg.IsDevelopment(), d.logger)
}
