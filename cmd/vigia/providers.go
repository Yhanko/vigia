package main

import (
	"fmt"
	"os"
	"sort"
	"strings"

	"github.com/Yhanko/vigia/internal/modules/notifications/port"
	"github.com/Yhanko/vigia/internal/modules/notifications/providers/email/brevo"
	"github.com/Yhanko/vigia/internal/modules/notifications/providers/email/smtp"
	"github.com/Yhanko/vigia/internal/modules/notifications/providers/telegram/botapi"
	"github.com/Yhanko/vigia/internal/modules/notifications/providers/whatsapp/electrosoftware"
	"github.com/Yhanko/vigia/internal/platform/config"
)

// ProviderEnv supplies environment and *_FILE secret lookup functions to each
// adapter's own LoadConfig so adding a new provider never touches
// internal/platform/config (CTO #64, ADR-020 §3.5).
type ProviderEnv struct {
	Getenv     func(string) string
	ReadSecret func(envKey string) (string, error)
}

// OSProviderEnv returns a ProviderEnv backed by os.Getenv and config.ReadSecretFile.
func OSProviderEnv() ProviderEnv {
	return ProviderEnv{
		Getenv: os.Getenv,
		ReadSecret: func(envKey string) (string, error) {
			s, err := config.ReadSecretFile(os.Getenv, envKey)
			return s.Value(), err
		},
	}
}

// SenderConstructor constructs a port.Sender using the adapter's own LoadConfig.
type SenderConstructor func(env ProviderEnv) (port.Sender, error)

// InboundConstructor constructs a port.InboundHandler using the adapter's own LoadConfig.
// Returning (nil, nil) signals that the adapter's optional inbound webhook is not configured.
type InboundConstructor func(env ProviderEnv) (port.InboundHandler, error)

// ProviderRegistry is the single wiring point (ADR-020 §3.5) that maps
// provider names from configuration (EMAIL_PROVIDER, EMAIL_EVENTS_PROVIDER,
// TELEGRAM_PROVIDER, WHATSAPP_PROVIDER) to concrete adapter constructors.
// Unknown provider names or invalid adapter configs fail fast at startup.
type ProviderRegistry struct {
	emailSenders    map[string]SenderConstructor
	telegramSenders map[string]SenderConstructor
	whatsappSenders map[string]SenderConstructor

	emailEvents     map[string]InboundConstructor
	telegramInbound map[string]InboundConstructor
	whatsappInbound map[string]InboundConstructor
}

// defaultProviderRegistry registers all built-in notification provider adapters.
// Adding a new provider requires ONLY creating its package under
// notifications/providers/ (with its own LoadConfig) and registering one line
// here — zero changes to internal/platform/config or domain code (ADR-020 §3.5, CTO #64).
func defaultProviderRegistry() *ProviderRegistry {
	r := &ProviderRegistry{
		emailSenders:    make(map[string]SenderConstructor),
		telegramSenders: make(map[string]SenderConstructor),
		whatsappSenders: make(map[string]SenderConstructor),
		emailEvents:     make(map[string]InboundConstructor),
		telegramInbound: make(map[string]InboundConstructor),
		whatsappInbound: make(map[string]InboundConstructor),
	}

	r.RegisterEmailSender("smtp", func(env ProviderEnv) (port.Sender, error) {
		c, err := smtp.LoadConfig(env.Getenv, env.ReadSecret)
		if err != nil {
			return nil, err
		}
		return smtp.New(c)
	})
	r.RegisterEmailEventsInbound("brevo", func(env ProviderEnv) (port.InboundHandler, error) {
		c, err := brevo.LoadConfig(env.Getenv, env.ReadSecret)
		if err != nil {
			return nil, err
		}
		return brevo.NewInbound(c)
	})

	r.RegisterTelegramSender("botapi", func(env ProviderEnv) (port.Sender, error) {
		c, err := botapi.LoadConfig(env.Getenv, env.ReadSecret)
		if err != nil {
			return nil, err
		}
		return botapi.New(c)
	})
	r.RegisterTelegramInbound("botapi", func(env ProviderEnv) (port.InboundHandler, error) {
		c, err := botapi.LoadConfig(env.Getenv, env.ReadSecret)
		if err != nil {
			return nil, err
		}
		if strings.TrimSpace(c.WebhookSecret) == "" {
			return nil, nil
		}
		return botapi.NewInbound(c.WebhookSecret)
	})

	r.RegisterWhatsAppSender("electrosoftware", func(env ProviderEnv) (port.Sender, error) {
		c, err := electrosoftware.LoadConfig(env.Getenv, env.ReadSecret)
		if err != nil {
			return nil, err
		}
		return electrosoftware.New(c)
	})
	r.RegisterWhatsAppInbound("electrosoftware", func(env ProviderEnv) (port.InboundHandler, error) {
		c, err := electrosoftware.LoadConfig(env.Getenv, env.ReadSecret)
		if err != nil {
			return nil, err
		}
		if strings.TrimSpace(c.WebhookToken) == "" {
			return nil, nil
		}
		return electrosoftware.NewInbound(c)
	})

	return r
}

// RegisterEmailSender registers an email port.Sender constructor under name.
func (r *ProviderRegistry) RegisterEmailSender(name string, fn SenderConstructor) {
	r.emailSenders[strings.ToLower(strings.TrimSpace(name))] = fn
}

// RegisterTelegramSender registers a Telegram port.Sender constructor under name.
func (r *ProviderRegistry) RegisterTelegramSender(name string, fn SenderConstructor) {
	r.telegramSenders[strings.ToLower(strings.TrimSpace(name))] = fn
}

// RegisterWhatsAppSender registers a WhatsApp port.Sender constructor under name.
func (r *ProviderRegistry) RegisterWhatsAppSender(name string, fn SenderConstructor) {
	r.whatsappSenders[strings.ToLower(strings.TrimSpace(name))] = fn
}

// RegisterEmailEventsInbound registers an email bounce/complaint webhook handler.
func (r *ProviderRegistry) RegisterEmailEventsInbound(name string, fn InboundConstructor) {
	r.emailEvents[strings.ToLower(strings.TrimSpace(name))] = fn
}

// RegisterTelegramInbound registers a Telegram inbound webhook handler.
func (r *ProviderRegistry) RegisterTelegramInbound(name string, fn InboundConstructor) {
	r.telegramInbound[strings.ToLower(strings.TrimSpace(name))] = fn
}

// RegisterWhatsAppInbound registers a WhatsApp inbound webhook handler.
func (r *ProviderRegistry) RegisterWhatsAppInbound(name string, fn InboundConstructor) {
	r.whatsappInbound[strings.ToLower(strings.TrimSpace(name))] = fn
}

// ValidateConfig fails fast if any configured provider name is unknown.
func (r *ProviderRegistry) ValidateConfig(cfg config.Config) error {
	if err := validateProviderName("EMAIL_PROVIDER", cfg.EmailProvider, r.emailSenders); err != nil {
		return err
	}
	if err := validateProviderName("EMAIL_EVENTS_PROVIDER", cfg.EmailEventsProvider, r.emailEvents); err != nil {
		return err
	}
	if err := validateProviderName("TELEGRAM_PROVIDER", cfg.TelegramProvider, r.telegramSenders); err != nil {
		return err
	}
	if err := validateProviderName("WHATSAPP_PROVIDER", cfg.WhatsAppProvider, r.whatsappSenders); err != nil {
		return err
	}
	return nil
}

// BuildSenders validates all provider names and constructs every active outbound
// port.Sender via each adapter's own LoadConfig.
func (r *ProviderRegistry) BuildSenders(cfg config.Config, env ProviderEnv) ([]port.Sender, error) {
	if err := r.ValidateConfig(cfg); err != nil {
		return nil, err
	}
	env = normalizeProviderEnv(env)
	var senders []port.Sender

	if !isDisabledProvider(cfg.EmailProvider) {
		s, err := r.emailSenders[cfg.EmailProvider](env)
		if err != nil {
			return nil, fmt.Errorf("init EMAIL_PROVIDER=%q: %w", cfg.EmailProvider, err)
		}
		senders = append(senders, s)
	}
	if !isDisabledProvider(cfg.TelegramProvider) {
		s, err := r.telegramSenders[cfg.TelegramProvider](env)
		if err != nil {
			return nil, fmt.Errorf("init TELEGRAM_PROVIDER=%q: %w", cfg.TelegramProvider, err)
		}
		senders = append(senders, s)
	}
	if !isDisabledProvider(cfg.WhatsAppProvider) {
		s, err := r.whatsappSenders[cfg.WhatsAppProvider](env)
		if err != nil {
			return nil, fmt.Errorf("init WHATSAPP_PROVIDER=%q: %w", cfg.WhatsAppProvider, err)
		}
		senders = append(senders, s)
	}

	return senders, nil
}

// BuildInboundHandlers validates provider names and constructs every active
// port.InboundHandler via each adapter's own LoadConfig.
func (r *ProviderRegistry) BuildInboundHandlers(cfg config.Config, env ProviderEnv) ([]port.InboundHandler, error) {
	if err := r.ValidateConfig(cfg); err != nil {
		return nil, err
	}
	env = normalizeProviderEnv(env)
	var handlers []port.InboundHandler

	if !isDisabledProvider(cfg.EmailEventsProvider) {
		h, err := r.emailEvents[cfg.EmailEventsProvider](env)
		if err != nil {
			return nil, fmt.Errorf("init EMAIL_EVENTS_PROVIDER=%q: %w", cfg.EmailEventsProvider, err)
		}
		if h != nil {
			handlers = append(handlers, h)
		}
	}
	if !isDisabledProvider(cfg.TelegramProvider) {
		if fn, ok := r.telegramInbound[cfg.TelegramProvider]; ok {
			h, err := fn(env)
			if err != nil {
				return nil, fmt.Errorf("init TELEGRAM_PROVIDER=%q inbound: %w", cfg.TelegramProvider, err)
			}
			if h != nil {
				handlers = append(handlers, h)
			}
		}
	}
	if !isDisabledProvider(cfg.WhatsAppProvider) {
		if fn, ok := r.whatsappInbound[cfg.WhatsAppProvider]; ok {
			h, err := fn(env)
			if err != nil {
				return nil, fmt.Errorf("init WHATSAPP_PROVIDER=%q inbound: %w", cfg.WhatsAppProvider, err)
			}
			if h != nil {
				handlers = append(handlers, h)
			}
		}
	}

	return handlers, nil
}

func normalizeProviderEnv(env ProviderEnv) ProviderEnv {
	if env.Getenv == nil {
		env.Getenv = func(string) string { return "" }
	}
	if env.ReadSecret == nil {
		env.ReadSecret = func(envKey string) (string, error) {
			s, err := config.ReadSecretFile(env.Getenv, envKey)
			return s.Value(), err
		}
	}
	return env
}

func isDisabledProvider(name string) bool {
	n := strings.ToLower(strings.TrimSpace(name))
	return n == "" || n == "none"
}

func validateProviderName[T any](envKey, name string, registered map[string]T) error {
	if isDisabledProvider(name) {
		return nil
	}
	if _, ok := registered[name]; ok {
		return nil
	}
	keys := make([]string, 0, len(registered))
	for k := range registered {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return fmt.Errorf("unknown %s=%q (registered: [%s])", envKey, name, strings.Join(keys, ", "))
}
