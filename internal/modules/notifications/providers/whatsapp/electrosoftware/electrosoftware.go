// Package electrosoftware implements the notifications port.Sender,
// port.HealthChecker, and port.InboundHandler adapters for the ElectroSoftware
// Evolution API WhatsApp gateway with all mandatory ADR-018 §3 safeguards:
//   - HTTPS only + fixed host allowlist validated at startup
//   - Dedicated http.Client (5s timeout, no redirects, no environment proxy)
//   - sendText ONLY (sendMedia is never called)
//   - Global pacing <= 20 msg/min (3s min interval + jitter)
//   - WhatsApp formatting neutralization (*, _, ~, `) & 1000-rune cap
//   - Constant-time path token webhook returning port.ErrWebhookNotFound (404)
//   - Zero storage of inbound message bodies, media, or pushName.
package electrosoftware

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode"

	"github.com/Yhanko/vigia/internal/modules/notifications/port"
)

const (
	providerName        = "electrosoftware"
	defaultMaxPerMinute = 20
	defaultMaxBodyRunes = 1000
	defaultMinInterval  = 3 * time.Second
	defaultHTTPTimeout  = 5 * time.Second
)

// allowedHosts is the fixed compile-time host allowlist (ADR-018 §3.2, §7, CTO #68).
// Remains EMPTY until ElectroSoftware confirms the exact API host in writing.
// No host from database or untrusted input is ever accepted.
var allowedHosts = map[string]struct{}{}

// Config configures the ElectroSoftware Evolution API adapter.
type Config struct {
	AppEnv               string
	BaseURL              string
	Instance             string
	APIKey               string
	WebhookToken         string
	WebhookTokenPrev     string
	Timeout              time.Duration
	MinSendInterval      time.Duration
	AllowLoopbackForTest bool // ONLY set by unit/contract tests against httptest.Server; never from env
}

// LoadConfig reads and validates ELECTROSOFTWARE_* environment variables and
// secrets directly inside the adapter package (CTO #64, #68, ADR-018 §3.2).
func LoadConfig(getenv func(string) string, readSecret func(string) (string, error)) (Config, error) {
	appEnv := strings.ToLower(strings.TrimSpace(getenv("APP_ENV")))
	if appEnv == "" {
		appEnv = "development"
	}
	baseURL := strings.TrimSpace(getenv("ELECTROSOFTWARE_BASE_URL"))
	instance := strings.TrimSpace(getenv("ELECTROSOFTWARE_INSTANCE"))

	var (
		apiKey, whTok, whTokPrev string
		err                      error
	)
	if readSecret != nil {
		if apiKey, err = readSecret("ELECTROSOFTWARE_API_KEY_FILE"); err != nil {
			return Config{}, fmt.Errorf("electrosoftware: %w", err)
		}
		if whTok, err = readSecret("ELECTROSOFTWARE_WEBHOOK_TOKEN_FILE"); err != nil {
			return Config{}, fmt.Errorf("electrosoftware: %w", err)
		}
		if whTokPrev, err = readSecret("ELECTROSOFTWARE_WEBHOOK_TOKEN_PREV_FILE"); err != nil {
			return Config{}, fmt.Errorf("electrosoftware: %w", err)
		}
	}

	return Config{
		AppEnv:           appEnv,
		BaseURL:          baseURL,
		Instance:         instance,
		APIKey:           strings.TrimSpace(apiKey),
		WebhookToken:     strings.TrimSpace(whTok),
		WebhookTokenPrev: strings.TrimSpace(whTokPrev),
		Timeout:          defaultHTTPTimeout,
		MinSendInterval:  defaultMinInterval,
	}, nil
}

// Sender implements port.Sender and port.HealthChecker for ElectroSoftware.
type Sender struct {
	baseURL         string
	instance        string
	apiKey          string
	httpClient      *http.Client
	minSendInterval time.Duration

	rateMu   sync.Mutex
	lastSend time.Time
}

// New constructs a validated ElectroSoftware port.Sender + port.HealthChecker.
func New(cfg Config) (*Sender, error) {
	if err := validateStartupEnv(cfg.AppEnv); err != nil {
		return nil, err
	}
	if err := validateBaseURL(cfg.BaseURL, cfg.AppEnv, cfg.AllowLoopbackForTest); err != nil {
		return nil, err
	}
	inst := strings.TrimSpace(cfg.Instance)
	if inst == "" || strings.ContainsAny(inst, "/\\ \t\r\n?#") {
		return nil, errors.New("electrosoftware: valid ELECTROSOFTWARE_INSTANCE is required")
	}
	key := strings.TrimSpace(cfg.APIKey)
	if key == "" {
		return nil, errors.New("electrosoftware: ELECTROSOFTWARE_API_KEY_FILE is required")
	}
	timeout := cfg.Timeout
	if timeout <= 0 {
		timeout = defaultHTTPTimeout
	}
	minInterval := cfg.MinSendInterval
	if minInterval <= 0 {
		minInterval = defaultMinInterval
	}

	// ADR-018 §3.2: dedicated http.Client, short timeout (5s), no redirects, no env proxy.
	client := &http.Client{
		Timeout: timeout,
		Transport: &http.Transport{
			Proxy: nil,
		},
		CheckRedirect: func(_ *http.Request, _ []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}

	return &Sender{
		baseURL:         strings.TrimRight(strings.TrimSpace(cfg.BaseURL), "/"),
		instance:        inst,
		apiKey:          key,
		httpClient:      client,
		minSendInterval: minInterval,
	}, nil
}

func validateStartupEnv(appEnv string) error {
	env := strings.ToLower(strings.TrimSpace(appEnv))
	if len(allowedHosts) == 0 && (env == "staging" || env == "production") {
		return fmt.Errorf("electrosoftware: refusing to start in %q — official API host not yet confirmed in writing (ADR-018 §7, CTO #68)", env)
	}
	return nil
}

func validateBaseURL(raw string, appEnv string, allowLoopback bool) error {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return errors.New("electrosoftware: ELECTROSOFTWARE_BASE_URL is required")
	}
	u, err := url.Parse(raw)
	if err != nil {
		return fmt.Errorf("electrosoftware: invalid base URL: %w", err)
	}
	host := strings.ToLower(u.Hostname())
	isDev := strings.ToLower(strings.TrimSpace(appEnv)) == "development"
	if (allowLoopback || isDev) && (host == "127.0.0.1" || host == "::1" || host == "localhost") {
		if u.Scheme != "http" && u.Scheme != "https" {
			return errors.New("electrosoftware: unsupported URL scheme")
		}
		return nil
	}
	if u.Scheme != "https" {
		return errors.New("electrosoftware: ELECTROSOFTWARE_BASE_URL must use https:// (ADR-018 §3.2)")
	}
	if _, ok := allowedHosts[host]; !ok {
		return fmt.Errorf("electrosoftware: host %q is not in the confirmed allowlist (ADR-018 §3.2, §7, CTO #68)", host)
	}
	return nil
}

// Channel returns port.ChannelWhatsApp.
func (s *Sender) Channel() port.Channel { return port.ChannelWhatsApp }

// Provider returns "electrosoftware".
func (s *Sender) Provider() string { return providerName }

// Capabilities declares ADR-018 §3.8 capabilities: user-initiated opt-in,
// no delivery receipts, 20 msg/min global pacing, 1000-rune max body.
func (s *Sender) Capabilities() port.Capabilities {
	return port.Capabilities{
		DeliveryReceipts:          false,
		RequiresApprovedTemplates: false,
		OptInMode:                 port.OptInUserInitiated,
		MaxPerMinute:              defaultMaxPerMinute,
		MaxBodyRunes:              defaultMaxBodyRunes,
		MeteredMessages:           true,
	}
}

// Send delivers a sanitized text-only message via POST /message/sendText/{instance}.
// Never calls sendMedia. Never leaks apiKey or phone numbers in errors.
func (s *Sender) Send(ctx context.Context, dest port.Destination, msg port.OutboundMessage) (port.SendResult, error) {
	digits, ok := normalizeE164Digits(dest.Address)
	if !ok {
		return port.SendResult{}, &port.DeliveryError{Class: port.ErrClassInvalidDestination, Code: "whatsapp_invalid_number"}
	}

	if err := s.pace(ctx); err != nil {
		return port.SendResult{}, &port.DeliveryError{Class: port.ErrClassRetryable, Code: "context_canceled", Cause: err}
	}

	text := SanitizeWhatsAppText(msg.TextBody, defaultMaxBodyRunes)
	reqBody, err := json.Marshal(map[string]string{
		"number": digits,
		"text":   text,
	})
	if err != nil {
		return port.SendResult{}, &port.DeliveryError{Class: port.ErrClassPermanent, Code: "marshal_error"}
	}

	endpoint := fmt.Sprintf("%s/message/sendText/%s", s.baseURL, url.PathEscape(s.instance))
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(reqBody))
	if err != nil {
		return port.SendResult{}, &port.DeliveryError{Class: port.ErrClassPermanent, Code: "request_build_error"}
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("apikey", s.apiKey)

	resp, err := s.httpClient.Do(req)
	if err != nil {
		if errors.Is(err, context.DeadlineExceeded) || errors.Is(ctx.Err(), context.DeadlineExceeded) {
			return port.SendResult{}, &port.DeliveryError{Class: port.ErrClassRetryable, Code: "whatsapp_timeout", Cause: context.DeadlineExceeded}
		}
		if errors.Is(err, context.Canceled) || errors.Is(ctx.Err(), context.Canceled) {
			return port.SendResult{}, &port.DeliveryError{Class: port.ErrClassRetryable, Code: "context_canceled", Cause: context.Canceled}
		}
		return port.SendResult{}, &port.DeliveryError{Class: port.ErrClassRetryable, Code: "whatsapp_network_error"}
	}
	defer func() { _ = resp.Body.Close() }()

	body, _ := io.ReadAll(io.LimitReader(resp.Body, 16*1024))

	// Redirects are explicitly refused (ADR-018 §3.2).
	if resp.StatusCode >= 300 && resp.StatusCode < 400 {
		return port.SendResult{}, &port.DeliveryError{Class: port.ErrClassPermanent, Code: "whatsapp_redirect_blocked"}
	}

	if resp.StatusCode >= 200 && resp.StatusCode < 300 {
		var okResp struct {
			Key struct {
				ID string `json:"id"`
			} `json:"key"`
			MessageID string `json:"messageId"`
		}
		_ = json.Unmarshal(body, &okResp)
		msgID := strings.TrimSpace(okResp.Key.ID)
		if msgID == "" {
			msgID = strings.TrimSpace(okResp.MessageID)
		}
		return port.SendResult{ProviderMessageID: msgID}, nil
	}

	switch resp.StatusCode {
	case http.StatusTooManyRequests:
		ra := 10 * time.Second
		if sec, err := strconv.Atoi(strings.TrimSpace(resp.Header.Get("Retry-After"))); err == nil && sec > 0 {
			ra = time.Duration(sec) * time.Second
		}
		return port.SendResult{}, &port.DeliveryError{Class: port.ErrClassRetryable, Code: "whatsapp_429", RetryAfter: ra}
	case http.StatusServiceUnavailable:
		// Instance disconnected -> trigger fallback to email/Telegram (ADR-018 §3.3, §3.6).
		return port.SendResult{}, &port.DeliveryError{Class: port.ErrClassUnavailable, Code: "whatsapp_instance_unavailable"}
	case http.StatusUnauthorized, http.StatusForbidden:
		return port.SendResult{}, &port.DeliveryError{Class: port.ErrClassUnavailable, Code: fmt.Sprintf("whatsapp_%d", resp.StatusCode)}
	case http.StatusBadRequest, http.StatusUnprocessableEntity:
		return port.SendResult{}, &port.DeliveryError{Class: port.ErrClassPermanent, Code: fmt.Sprintf("whatsapp_%d", resp.StatusCode)}
	default:
		if resp.StatusCode >= 500 {
			return port.SendResult{}, &port.DeliveryError{Class: port.ErrClassRetryable, Code: fmt.Sprintf("whatsapp_%d", resp.StatusCode)}
		}
		return port.SendResult{}, &port.DeliveryError{Class: port.ErrClassPermanent, Code: fmt.Sprintf("whatsapp_%d", resp.StatusCode)}
	}
}

// Health calls GET /instance/connectionState/{instance} and reports Healthy=true
// ONLY when state == "open" (ADR-018 §3.6).
func (s *Sender) Health(ctx context.Context) (port.HealthStatus, error) {
	endpoint := fmt.Sprintf("%s/instance/connectionState/%s", s.baseURL, url.PathEscape(s.instance))
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return port.HealthStatus{Healthy: false, Detail: "request_error"}, err
	}
	req.Header.Set("apikey", s.apiKey)

	resp, err := s.httpClient.Do(req)
	if err != nil {
		return port.HealthStatus{Healthy: false, Detail: "network_error"}, errors.New("electrosoftware: connectionState request failed")
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode != http.StatusOK {
		return port.HealthStatus{Healthy: false, Detail: fmt.Sprintf("http_%d", resp.StatusCode)}, nil
	}

	body, _ := io.ReadAll(io.LimitReader(resp.Body, 8*1024))
	var stResp struct {
		State    string `json:"state"`
		Instance struct {
			State string `json:"state"`
		} `json:"instance"`
	}
	if err := json.Unmarshal(body, &stResp); err != nil {
		return port.HealthStatus{Healthy: false, Detail: "invalid_json"}, err
	}
	state := strings.ToLower(strings.TrimSpace(stResp.Instance.State))
	if state == "" {
		state = strings.ToLower(strings.TrimSpace(stResp.State))
	}
	if state == "" {
		state = "unknown"
	}
	return port.HealthStatus{
		Healthy: state == "open",
		Detail:  state,
	}, nil
}

func (s *Sender) pace(ctx context.Context) error {
	if s.minSendInterval <= 0 {
		return nil
	}
	// Add 0..250ms random jitter on top of minSendInterval (capped for tests).
	var jitter time.Duration
	if s.minSendInterval >= time.Second {
		var buf [8]byte
		_, _ = rand.Read(buf[:])
		jitter = time.Duration(binary.LittleEndian.Uint64(buf[:])%250) * time.Millisecond //nolint:gosec // bounded <= 250ms
	}

	s.rateMu.Lock()
	wait := (s.minSendInterval + jitter) - time.Since(s.lastSend)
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

// SanitizeWhatsAppText strips control characters, neutralizes WhatsApp formatting
// markers (*, _, ~, `) from untrusted event text, and caps length to maxRunes (ADR-018 §3.3).
func SanitizeWhatsAppText(s string, maxRunes int) string {
	var b strings.Builder
	b.Grow(len(s))
	for _, r := range s {
		if r == '\n' || r == '\t' {
			b.WriteRune(r)
			continue
		}
		if unicode.IsControl(r) {
			continue
		}
		switch r {
		case '*', '_', '~', '`':
			// Neutralize WhatsApp markdown characters.
			continue
		default:
			b.WriteRune(r)
		}
	}
	out := strings.TrimSpace(b.String())
	if maxRunes > 0 {
		runes := []rune(out)
		if len(runes) > maxRunes {
			if maxRunes <= 1 {
				return "…"
			}
			return string(runes[:maxRunes-1]) + "…"
		}
	}
	return out
}

func normalizeE164Digits(addr string) (string, bool) {
	s := strings.TrimSpace(addr)
	s = strings.TrimPrefix(s, "+")
	if len(s) < 7 || len(s) > 15 {
		return "", false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return "", false
		}
	}
	return s, true
}
