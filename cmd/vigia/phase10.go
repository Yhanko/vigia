package main

import (
	"context"
	"log/slog"
	"net/netip"

	"github.com/go-chi/chi/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/Yhanko/vigia/internal/modules/notifications"
	"github.com/Yhanko/vigia/internal/modules/notifications/port"
	"github.com/Yhanko/vigia/internal/modules/notifications/providers/slack"
	"github.com/Yhanko/vigia/internal/modules/notifications/providers/teams"
	"github.com/Yhanko/vigia/internal/modules/organizations"
	"github.com/Yhanko/vigia/internal/platform/clock"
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

func initPhase10API(
	pool *pgxpool.Pool,
	orgSvc *organizations.Service,
	cipher notifications.SecretCipher,
	limiter ratelimit.Limiter,
	targets notifications.TargetLimiter,
	trustedProxies []netip.Prefix,
	clk clock.Clock,
	logger *slog.Logger,
) (func(chi.Router), error) {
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

	return notifH.Mount, nil
}

// buildPhase10DispatcherSenders constructs the Phase 10 native Slack and Teams
// outbound senders backed strictly by internal/platform/ssrf (ADR-020, ADR-041).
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
