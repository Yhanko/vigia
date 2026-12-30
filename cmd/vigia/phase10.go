package main

import (
	"context"
	"log/slog"
	"net/netip"

	"github.com/go-chi/chi/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/redis/go-redis/v9"

	"github.com/Yhanko/vigia/internal/modules/identity/session"
	"github.com/Yhanko/vigia/internal/modules/notifications"
	"github.com/Yhanko/vigia/internal/modules/notifications/port"
	"github.com/Yhanko/vigia/internal/modules/notifications/providers/slack"
	"github.com/Yhanko/vigia/internal/modules/notifications/providers/teams"
	"github.com/Yhanko/vigia/internal/modules/organizations"
	"github.com/Yhanko/vigia/internal/modules/sso"
	"github.com/Yhanko/vigia/internal/platform/clock"
	"github.com/Yhanko/vigia/internal/platform/config"
	"github.com/Yhanko/vigia/internal/platform/ratelimit"
)

type nativeChatOperatorAdapter struct {
	slackSender *slack.Sender
	teamsSender *teams.Sender
}

func (a nativeChatOperatorAdapter) ValidateURL(ch port.Channel, rawURL string) error {
	if ch == port.ChannelSlack {
		return slack.ValidateWebhookURL(rawURL, false)
	}
	return teams.ValidateWebhookURL(rawURL, false)
}

func (a nativeChatOperatorAdapter) SendTest(ctx context.Context, ch port.Channel, dest port.Destination, msg port.OutboundMessage) (port.SendResult, error) {
	if ch == port.ChannelSlack {
		return a.slackSender.Send(ctx, dest, msg)
	}
	return a.teamsSender.Send(ctx, dest, msg)
}

type phase10Mounts struct {
	mountV1     func(chi.Router)
	mountPublic func(chi.Router)
}

func initPhase10API(
	cfg config.Config,
	pool *pgxpool.Pool,
	rdb *redis.Client,
	orgSvc *organizations.Service,
	cipher notifications.SecretCipher,
	sessions *session.Codec,
	limiter ratelimit.Limiter,
	targets notifications.TargetLimiter,
	trustedProxies []netip.Prefix,
	clk clock.Clock,
	logger *slog.Logger,
) (*phase10Mounts, error) {
	if pool == nil || cipher == nil {
		return nil, nil
	}

	slackSender, err := slack.New(nil)
	if err != nil {
		return nil, err
	}
	teamsSender, err := teams.New(nil)
	if err != nil {
		return nil, err
	}
	notifH, err := notifications.NewPhase10Handler(notifications.Phase10HandlerConfig{
		Pool:           pool,
		Authorizer:     orgSvc,
		Cipher:         cipher,
		Operator:       nativeChatOperatorAdapter{slackSender: slackSender, teamsSender: teamsSender},
		Limiter:        limiter,
		Targets:        targets,
		TrustedProxies: trustedProxies,
		Clock:          clk,
		Logger:         logger,
	})
	if err != nil {
		return nil, err
	}

	var stateStore sso.StateStore
	if rdb != nil {
		stateStore = sso.NewRedisStateStore(rdb)
	}
	ssoSvc, err := sso.NewService(sso.ServiceConfig{
		Pool:         pool,
		Authorizer:   orgSvc,
		Cipher:       cipher,
		StateStore:   stateStore,
		Sessions:     sessions,
		PublicAppURL: cfg.AppURL,
		RequireHTTPS: !cfg.IsDevelopment(),
		Clock:        clk,
		Logger:       logger,
	})
	if err != nil {
		return nil, err
	}
	ssoH, err := sso.NewHandler(ssoSvc, sessions, limiter, trustedProxies, !cfg.IsDevelopment(), logger)
	if err != nil {
		return nil, err
	}

	return &phase10Mounts{
		mountV1: func(v1 chi.Router) {
			notifH.Mount(v1)
			ssoH.MountAdmin(v1)
		},
		mountPublic: ssoH.MountPublic,
	}, nil
}

// buildPhase10DispatcherSenders constructs the Phase 10 native Slack and Teams
// outbound senders backed strictly by internal/platform/ssrf (ADR-020, ADR-023).
func buildPhase10DispatcherSenders() ([]port.Sender, error) {
	slackSender, err := slack.New(nil)
	if err != nil {
		return nil, err
	}
	teamsSender, err := teams.New(nil)
	if err != nil {
		return nil, err
	}
	return []port.Sender{slackSender, teamsSender}, nil
}
