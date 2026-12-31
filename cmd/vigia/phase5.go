package main

import (
	"context"
	"log/slog"
	"net/netip"
	"os"

	"github.com/go-chi/chi/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/Yhanko/vigia/internal/modules/notifications"
	"github.com/Yhanko/vigia/internal/modules/notifications/port"
	"github.com/Yhanko/vigia/internal/modules/notifications/providers/webhook"
	"github.com/Yhanko/vigia/internal/modules/notifications/providers/webpush"
	"github.com/Yhanko/vigia/internal/modules/organizations"
	"github.com/Yhanko/vigia/internal/platform/clock"
	"github.com/Yhanko/vigia/internal/platform/config"
	"github.com/Yhanko/vigia/internal/platform/ratelimit"
)

type webhookOperatorAdapter struct {
	sender *webhook.Sender
}

func (a webhookOperatorAdapter) GenerateSecret() (string, error) {
	return webhook.GenerateSigningSecret()
}

func (a webhookOperatorAdapter) VerifyChallenge(ctx context.Context, cfg notifications.WebhookConfig) error {
	return a.sender.VerifyChallenge(ctx, webhook.DestConfig{
		URL:            cfg.URL,
		SigningKey:     cfg.SigningKey,
		PrevSigningKey: cfg.PrevSigningKey, PrevKeyExpiresAt: cfg.PrevKeyExpiresAt,
	})
}

func (a webhookOperatorAdapter) SendTest(ctx context.Context, dest port.Destination, msg port.OutboundMessage) (port.SendResult, error) {
	return a.sender.Send(ctx, dest, msg)
}

func initPhase5API(
	cfg config.Config,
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
	whSender, err := webhook.New(nil, clk)
	if err != nil {
		return nil, err
	}
	h, err := notifications.NewPhase5Handler(notifications.Phase5HandlerConfig{
		Pool:           pool,
		Authorizer:     orgSvc,
		Cipher:         cipher,
		WebhookOp:      webhookOperatorAdapter{sender: whSender},
		Limiter:        limiter,
		Targets:        targets,
		VAPIDPublicKey: os.Getenv("VAPID_PUBLIC_KEY"),
		RequireHTTPS:   !cfg.IsDevelopment(),
		TrustedProxies: trustedProxies,
		Clock:          clk,
		Logger:         logger,
	})
	if err != nil {
		return nil, err
	}
	return h.Mount, nil
}

// buildPhase5DispatcherSenders constructs the Phase 5 outbound senders
// (webhook always enabled via ssrf; webpush enabled when VAPID keys are set).
func buildPhase5DispatcherSenders(env ProviderEnv, clk clock.Clock, logger *slog.Logger) ([]port.Sender, error) {
	var out []port.Sender
	whSender, err := webhook.New(nil, clk)
	if err != nil {
		return nil, err
	}
	out = append(out, whSender)

	wpCfg, err := webpush.LoadConfig(env.Getenv, env.ReadSecret)
	if err != nil {
		return nil, err
	}
	if wpCfg.VAPIDPublicKey != "" && wpCfg.VAPIDPrivateKey != "" {
		wpSender, wpErr := webpush.New(wpCfg, nil)
		if wpErr != nil {
			return nil, wpErr
		}
		out = append(out, wpSender)
	} else if logger != nil {
		logger.Info("webpush sender disabled (VAPID keys not configured)")
	}
	return out, nil
}
