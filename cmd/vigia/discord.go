package main

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/go-chi/chi/v5"

	"github.com/Yhanko/vigia/internal/modules/notifications"
	"github.com/Yhanko/vigia/internal/modules/notifications/providers/discord/botapi"
	"github.com/Yhanko/vigia/internal/platform/config"
)

// initDiscordAPI mounts the Discord screen. Without a provider the screen still
// answers, to say that this installation has no bot.
func initDiscordAPI(cfg config.Config, env ProviderEnv, h notifications.DiscordHandlerConfig) (func(chi.Router), error) {
	if !isDisabledProvider(cfg.DiscordProvider) {
		c, err := botapi.LoadConfig(env.Getenv, env.ReadSecret)
		if err != nil {
			return nil, fmt.Errorf("init DISCORD_PROVIDER=%q: %w", cfg.DiscordProvider, err)
		}
		if h.Sender, err = botapi.New(c); err != nil {
			return nil, err
		}
		h.InstallURL = c.InstallURL()
	}
	handler, err := notifications.NewDiscordHandler(h)
	if err != nil {
		return nil, err
	}
	return handler.Mount, nil
}

// runRegisterDiscordCommands tells Discord which commands the bot has.
func runRegisterDiscordCommands() error {
	cfg, err := config.Load()
	if err != nil {
		return err
	}
	if isDisabledProvider(cfg.DiscordProvider) {
		return errors.New("DISCORD_PROVIDER is not set")
	}
	env := OSProviderEnv()
	c, err := botapi.LoadConfig(env.Getenv, env.ReadSecret)
	if err != nil {
		return err
	}
	sender, err := botapi.New(c)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	if err := sender.RegisterCommands(ctx); err != nil {
		return fmt.Errorf("register discord commands: %w", err)
	}
	fmt.Println("Discord commands registered.")
	return nil
}
