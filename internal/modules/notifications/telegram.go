package notifications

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
)

const (
	defaultTelegramBaseURL = "https://api.telegram.org"
	// Global pacing (~30 msg/s = 34ms interval) per Telegram Bot API limits (TASKS 2.7).
	telegramMinSendInterval = 34 * time.Millisecond
)

// TelegramChannel delivers HTML-escaped alert messages via the fixed
// api.telegram.org Bot API using a dedicated http.Client with timeout and
// ~30 msg/s global pacing (TASKS 2.7).
type TelegramChannel struct {
	botToken   string
	baseURL    string
	httpClient *http.Client

	rateMu   sync.Mutex
	lastSend time.Time
}

// NewTelegramChannel constructs a TelegramChannel for api.telegram.org.
func NewTelegramChannel(botToken string, baseURL string) (*TelegramChannel, error) {
	tok := strings.TrimSpace(botToken)
	if tok == "" {
		return nil, errors.New("notifications: telegram bot token is required")
	}
	u := strings.TrimRight(strings.TrimSpace(baseURL), "/")
	if u == "" {
		u = defaultTelegramBaseURL
	}
	return &TelegramChannel{
		botToken: tok,
		baseURL:  u,
		httpClient: &http.Client{
			Timeout: 10 * time.Second,
		},
	}, nil
}

// Name returns "telegram".
func (c *TelegramChannel) Name() string { return ChannelTelegram }

// Send posts a parse_mode=HTML message to destination.Address (chat_id).
// Maps 403 -> ErrClassInvalidDestination, 429 -> ErrClassRetryable with RetryAfter,
// 5xx -> ErrClassRetryable, 400 -> ErrClassPermanent.
func (c *TelegramChannel) Send(ctx context.Context, destination DestinationTarget, msg Message) (string, error) {
	chatID := strings.TrimSpace(destination.Address)
	if chatID == "" {
		return "", &DeliveryError{Class: ErrClassInvalidDestination, Code: "telegram_empty_chat_id"}
	}

	// Enforce ~30 msg/s global Telegram pacing.
	if err := c.pace(ctx); err != nil {
		return "", &DeliveryError{Class: ErrClassRetryable, Code: "context_canceled", Cause: err}
	}

	reqBody, err := json.Marshal(map[string]any{
		"chat_id":                  chatID,
		"text":                     RenderTelegramHTML(msg),
		"parse_mode":               "HTML",
		"disable_web_page_preview": true,
	})
	if err != nil {
		return "", &DeliveryError{Class: ErrClassPermanent, Code: "marshal_error", Cause: err}
	}

	endpoint := fmt.Sprintf("%s/bot%s/sendMessage", c.baseURL, c.botToken)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(reqBody))
	if err != nil {
		return "", &DeliveryError{Class: ErrClassPermanent, Code: "request_build_error", Cause: err}
	}
	req.Header.Set("Content-Type", "application/json")

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return "", &DeliveryError{Class: ErrClassRetryable, Code: "telegram_network_error", Cause: err}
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
		return strconv.FormatInt(apiResp.Result.MessageID, 10), nil
	}

	switch resp.StatusCode {
	case http.StatusForbidden:
		return "", &DeliveryError{Class: ErrClassInvalidDestination, Code: "telegram_403_blocked"}
	case http.StatusTooManyRequests:
		ra := time.Duration(apiResp.Parameters.RetryAfter) * time.Second
		if ra <= 0 {
			ra = 5 * time.Second
		}
		return "", &DeliveryError{Class: ErrClassRetryable, Code: "telegram_429", RetryAfter: ra}
	case http.StatusBadRequest:
		return "", &DeliveryError{Class: ErrClassPermanent, Code: "telegram_400"}
	default:
		if resp.StatusCode >= 500 {
			return "", &DeliveryError{Class: ErrClassRetryable, Code: fmt.Sprintf("telegram_%d", resp.StatusCode)}
		}
		return "", &DeliveryError{Class: ErrClassPermanent, Code: fmt.Sprintf("telegram_%d", resp.StatusCode)}
	}
}

func (c *TelegramChannel) pace(ctx context.Context) error {
	c.rateMu.Lock()
	wait := telegramMinSendInterval - time.Since(c.lastSend)
	if wait <= 0 {
		c.lastSend = time.Now()
		c.rateMu.Unlock()
		return nil
	}
	c.lastSend = time.Now().Add(wait)
	c.rateMu.Unlock()

	timer := time.NewTimer(wait)
	defer timer.Stop()
	select {
	case <-timer.C:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}
