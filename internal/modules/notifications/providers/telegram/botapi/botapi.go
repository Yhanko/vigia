// Package botapi implements the notifications port.Sender and
// port.InboundHandler adapters for the Telegram Bot API (api.telegram.org).
// It imports ONLY notifications/port and stdlib (ADR-020).
package botapi

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/Yhanko/vigia/internal/modules/notifications/port"
)

const (
	providerName           = "botapi"
	defaultTelegramBaseURL = "https://api.telegram.org"
	// Global pacing (~30 msg/s = 34ms interval) per Telegram Bot API limits (TASKS 2.7).
	telegramMinSendInterval = 34 * time.Millisecond
	telegramMaxPerMinute    = 1800
	telegramMaxBodyRunes    = 4096
)

// Config configures the Telegram Bot API Sender and InboundHandler adapters.
type Config struct {
	BotToken      string
	WebhookSecret string
	BaseURL       string
	Timeout       time.Duration
}

// LoadConfig reads and validates TELEGRAM_* environment variables and secrets
// directly inside the adapter package (CTO #64, ADR-020 §3.5).
func LoadConfig(getenv func(string) string, readSecret func(string) (string, error)) (Config, error) {
	var (
		botToken      string
		webhookSecret string
		err           error
	)
	if readSecret != nil {
		if botToken, err = readSecret("TELEGRAM_BOT_TOKEN_FILE"); err != nil {
			return Config{}, fmt.Errorf("botapi: %w", err)
		}
		if webhookSecret, err = readSecret("TELEGRAM_WEBHOOK_SECRET_FILE"); err != nil {
			return Config{}, fmt.Errorf("botapi: %w", err)
		}
	}
	baseURL := strings.TrimRight(strings.TrimSpace(getenv("TELEGRAM_API_BASE_URL")), "/")
	if err := validateBaseURL(baseURL, getenv("APP_ENV")); err != nil {
		return Config{}, err
	}
	return Config{
		BotToken:      botToken,
		WebhookSecret: webhookSecret,
		BaseURL:       baseURL,
		Timeout:       10 * time.Second,
	}, nil
}

// validateBaseURL keeps the bot token from being sent anywhere but the real
// Bot API (CTO #71): in staging and production the only accepted value is the
// official host (or empty, which means the official host). Overrides exist only
// so development and tests can point at a fake server.
func validateBaseURL(baseURL, appEnv string) error {
	env := strings.ToLower(strings.TrimSpace(appEnv))
	if env != "staging" && env != "production" {
		return nil
	}
	if baseURL == "" || baseURL == defaultTelegramBaseURL {
		return nil
	}
	return fmt.Errorf("botapi: TELEGRAM_API_BASE_URL must be %s in %s (CTO #71)", defaultTelegramBaseURL, env)
}

// Sender delivers HTML-escaped alert messages via the fixed api.telegram.org
// Bot API using a dedicated http.Client with timeout and ~30 msg/s global pacing.
type Sender struct {
	botToken   string
	baseURL    string
	httpClient *http.Client

	rateMu   sync.Mutex
	lastSend time.Time
}

// New constructs a Telegram Bot API port.Sender.
func New(cfg Config) (*Sender, error) {
	tok := strings.TrimSpace(cfg.BotToken)
	if tok == "" {
		return nil, errors.New("botapi: telegram bot token is required")
	}
	u := strings.TrimRight(strings.TrimSpace(cfg.BaseURL), "/")
	if u == "" {
		u = defaultTelegramBaseURL
	}
	timeout := cfg.Timeout
	if timeout <= 0 {
		timeout = 10 * time.Second
	}
	return &Sender{
		botToken: tok,
		baseURL:  u,
		httpClient: &http.Client{
			Timeout: timeout,
			// Never follow redirects: the request path carries the bot token.
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			},
		},
	}, nil
}

// Channel returns port.ChannelTelegram.
func (s *Sender) Channel() port.Channel { return port.ChannelTelegram }

// Provider returns "botapi".
func (s *Sender) Provider() string { return providerName }

// Capabilities declares Telegram Bot API limits and opt-in semantics.
func (s *Sender) Capabilities() port.Capabilities {
	return port.Capabilities{
		DeliveryReceipts:          false,
		RequiresApprovedTemplates: false,
		OptInMode:                 port.OptInUserInitiated,
		MaxPerMinute:              telegramMaxPerMinute,
		MaxBodyRunes:              telegramMaxBodyRunes,
	}
}

// Send posts a pre-rendered parse_mode=HTML message to dest.Address (chat_id).
// Maps 403 -> ErrClassInvalidDestination, 429 -> ErrClassRetryable with RetryAfter,
// 5xx -> ErrClassRetryable, 400 -> ErrClassPermanent.
// Never includes the bot token in returned errors.
func (s *Sender) Send(ctx context.Context, dest port.Destination, msg port.OutboundMessage) (port.SendResult, error) {
	chatID := strings.TrimSpace(dest.Address)
	if chatID == "" {
		return port.SendResult{}, &port.DeliveryError{Class: port.ErrClassInvalidDestination, Code: "telegram_empty_chat_id"}
	}

	if err := s.pace(ctx); err != nil {
		return port.SendResult{}, &port.DeliveryError{Class: port.ErrClassRetryable, Code: "context_canceled", Cause: err}
	}

	bodyText := msg.HTMLBody
	if bodyText == "" {
		bodyText = msg.TextBody
	}
	reqBody, err := json.Marshal(map[string]any{
		"chat_id":                  chatID,
		"text":                     bodyText,
		"parse_mode":               "HTML",
		"disable_web_page_preview": true,
	})
	if err != nil {
		return port.SendResult{}, &port.DeliveryError{Class: port.ErrClassPermanent, Code: "marshal_error"}
	}

	endpoint := fmt.Sprintf("%s/bot%s/sendMessage", s.baseURL, s.botToken)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(reqBody))
	if err != nil {
		return port.SendResult{}, &port.DeliveryError{Class: port.ErrClassPermanent, Code: "request_build_error"}
	}
	req.Header.Set("Content-Type", "application/json")

	resp, err := s.httpClient.Do(req)
	if err != nil {
		// SECURITY: never wrap raw http.Client error because it embeds endpoint URL (with botToken).
		if errors.Is(err, context.DeadlineExceeded) || errors.Is(ctx.Err(), context.DeadlineExceeded) {
			return port.SendResult{}, &port.DeliveryError{Class: port.ErrClassRetryable, Code: "telegram_timeout", Cause: context.DeadlineExceeded}
		}
		if errors.Is(err, context.Canceled) || errors.Is(ctx.Err(), context.Canceled) {
			return port.SendResult{}, &port.DeliveryError{Class: port.ErrClassRetryable, Code: "context_canceled", Cause: context.Canceled}
		}
		return port.SendResult{}, &port.DeliveryError{Class: port.ErrClassRetryable, Code: "telegram_network_error"}
	}
	defer func() { _ = resp.Body.Close() }()

	body, _ := io.ReadAll(io.LimitReader(resp.Body, 16*1024))
	var apiResp struct {
		OK     bool `json:"ok"`
		Result struct {
			MessageID int64 `json:"message_id"`
		} `json:"result"`
		ErrorCode  int `json:"error_code"`
		Parameters struct {
			RetryAfter int `json:"retry_after"`
		} `json:"parameters"`
	}
	_ = json.Unmarshal(body, &apiResp)

	if resp.StatusCode == http.StatusOK && apiResp.OK {
		return port.SendResult{ProviderMessageID: strconv.FormatInt(apiResp.Result.MessageID, 10)}, nil
	}

	switch resp.StatusCode {
	case http.StatusForbidden:
		return port.SendResult{}, &port.DeliveryError{Class: port.ErrClassInvalidDestination, Code: "telegram_403_blocked"}
	case http.StatusTooManyRequests:
		ra := time.Duration(apiResp.Parameters.RetryAfter) * time.Second
		if ra <= 0 {
			ra = 5 * time.Second
		}
		return port.SendResult{}, &port.DeliveryError{Class: port.ErrClassRetryable, Code: "telegram_429", RetryAfter: ra}
	case http.StatusBadRequest:
		return port.SendResult{}, &port.DeliveryError{Class: port.ErrClassPermanent, Code: "telegram_400"}
	default:
		if resp.StatusCode >= 500 {
			return port.SendResult{}, &port.DeliveryError{Class: port.ErrClassRetryable, Code: fmt.Sprintf("telegram_%d", resp.StatusCode)}
		}
		return port.SendResult{}, &port.DeliveryError{Class: port.ErrClassPermanent, Code: fmt.Sprintf("telegram_%d", resp.StatusCode)}
	}
}

func (s *Sender) pace(ctx context.Context) error {
	s.rateMu.Lock()
	wait := telegramMinSendInterval - time.Since(s.lastSend)
	if wait <= 0 {
		s.lastSend = time.Now()
		s.rateMu.Unlock()
		return nil
	}
	s.lastSend = time.Now().Add(wait)
	s.rateMu.Unlock()

	timer := time.NewTimer(wait)
	defer timer.Stop()
	select {
	case <-timer.C:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}
