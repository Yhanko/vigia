package botapi

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/Yhanko/vigia/internal/modules/notifications/port"
	"github.com/Yhanko/vigia/internal/platform/ssrf"
)

const (
	maxResponseBytes = 64 << 10
	// Discord allows 50 requests per second; a private message may take two.
	minRequestInterval = 25 * time.Millisecond
	defaultRetryAfter  = 5 * time.Second
	// tokenRetryAfter spaces out the attempts while our own token is refused.
	tokenRetryAfter = 5 * time.Minute
	maxCachedDMs    = 10_000
)

// Addresses of the two kinds of destination.
const (
	userPrefix    = "user:"
	channelPrefix = "channel:"
)

// Sender posts messages as the bot of the platform.
type Sender struct {
	cfg     Config
	client  *ssrf.Client
	baseURL string

	mu           sync.Mutex
	nextRequest  time.Time
	blockedUntil time.Time         // global rate limit
	dms          map[string]string // person → private channel
}

// New constructs a Sender.
func New(cfg Config) (*Sender, error) {
	client, err := newClient()
	if err != nil {
		return nil, fmt.Errorf("botapi: %w", err)
	}
	return NewForTests(cfg, client, apiBaseURL)
}

// NewForTests constructs a Sender that talks to a simulated Discord.
func NewForTests(cfg Config, client *ssrf.Client, baseURL string) (*Sender, error) {
	if cfg.BotToken == "" || client == nil {
		return nil, errors.New("botapi: bot token and client are required")
	}
	return &Sender{cfg: cfg, client: client, baseURL: baseURL, dms: map[string]string{}}, nil
}

// Channel implements port.Sender.
func (s *Sender) Channel() port.Channel { return port.ChannelDiscord }

// Provider implements port.Sender.
func (s *Sender) Provider() string { return providerName }

// Capabilities implements port.Sender.
func (s *Sender) Capabilities() port.Capabilities {
	return port.Capabilities{OptInMode: port.OptInUserInitiated, MaxPerMinute: 1200, MaxBodyRunes: maxTextUnits}
}

// Send posts msg to "user:<id>" or "channel:<id>".
func (s *Sender) Send(ctx context.Context, dest port.Destination, msg port.OutboundMessage) (port.SendResult, error) {
	user, private := strings.CutPrefix(dest.Address, userPrefix)
	channel, shared := strings.CutPrefix(dest.Address, channelPrefix)
	if private && !isSnowflake(user) || shared && !isSnowflake(channel) || !private && !shared {
		return port.SendResult{}, invalid("discord_invalid_address")
	}
	cached := false
	if private {
		var err error
		if channel, cached, err = s.privateChannel(ctx, user); err != nil {
			return port.SendResult{}, err
		}
	}
	id, err := s.post(ctx, channel, msg)
	if de := (*port.DeliveryError)(nil); cached && errors.As(err, &de) && de.Code == unknownChannel {
		// The channel we remembered is gone; the person may still be there.
		s.forget(user)
		if channel, _, err = s.privateChannel(ctx, user); err == nil {
			id, err = s.post(ctx, channel, msg)
		}
	}
	if err != nil {
		return port.SendResult{}, err
	}
	return port.SendResult{ProviderMessageID: id}, nil
}

func (s *Sender) post(ctx context.Context, channel string, msg port.OutboundMessage) (string, error) {
	return s.call(ctx, http.MethodPost, "/channels/"+channel+"/messages", newMessage(msg))
}

func (s *Sender) privateChannel(ctx context.Context, user string) (channel string, cached bool, err error) {
	s.mu.Lock()
	channel, cached = s.dms[user]
	s.mu.Unlock()
	if cached {
		return channel, true, nil
	}
	channel, err = s.call(ctx, http.MethodPost, "/users/@me/channels", map[string]string{"recipient_id": user})
	if err != nil {
		return "", false, err
	}
	s.mu.Lock()
	if len(s.dms) >= maxCachedDMs {
		clear(s.dms)
	}
	s.dms[user] = channel
	s.mu.Unlock()
	return channel, false, nil
}

func (s *Sender) forget(user string) {
	s.mu.Lock()
	delete(s.dms, user)
	s.mu.Unlock()
}

// call makes one request and returns the ID of the object Discord answers with.
func (s *Sender) call(ctx context.Context, method, path string, body any) (string, error) {
	if err := s.pace(ctx); err != nil {
		return "", err
	}
	raw, err := json.Marshal(body)
	if err != nil {
		return "", &port.DeliveryError{Class: port.ErrClassPermanent, Code: "discord_marshal"}
	}
	req, err := http.NewRequestWithContext(ctx, method, s.baseURL+path, bytes.NewReader(raw))
	if err != nil {
		return "", &port.DeliveryError{Class: port.ErrClassPermanent, Code: "discord_request"}
	}
	req.Header.Set("Authorization", "Bot "+s.cfg.BotToken)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", userAgent)

	// The path of the error holds the ID of a customer: causes stay out.
	resp, err := s.client.Do(req)
	if err != nil {
		switch {
		case errors.Is(err, context.DeadlineExceeded) || errors.Is(ctx.Err(), context.DeadlineExceeded):
			return "", &port.DeliveryError{Class: port.ErrClassRetryable, Code: "discord_timeout", Cause: context.DeadlineExceeded}
		case errors.Is(ctx.Err(), context.Canceled):
			return "", canceled()
		default:
			return "", &port.DeliveryError{Class: port.ErrClassRetryable, Code: "discord_network"}
		}
	}
	defer func() { _ = resp.Body.Close() }()
	answer, readErr := ssrf.ReadBody(resp, maxResponseBytes)
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		return "", s.classify(resp, answer)
	}
	if method == http.MethodPut { // a list, which nobody needs
		return "", nil
	}
	var created struct {
		ID string `json:"id"`
	}
	if readErr != nil || json.Unmarshal(answer, &created) != nil || !isSnowflake(created.ID) {
		// Trying again is safe: the nonce avoids a second message.
		return "", &port.DeliveryError{Class: port.ErrClassRetryable, Code: "discord_bad_answer"}
	}
	return created.ID, nil
}

// Codes of the JSON body that mean the destination can no longer be reached.
var unreachable = map[int]string{
	10003: unknownChannel,
	10013: "discord_unknown_user",
	50001: "discord_missing_access",
	50007: "discord_dm_closed",
	50013: "discord_missing_permission",
	50033: "discord_invalid_recipient",
	50278: "discord_no_mutual_server",
}

const unknownChannel = "discord_unknown_channel"

// classify follows the table in ADR-045 §3.3. The message of Discord is not
// kept: it can quote what we sent.
func (s *Sender) classify(resp *http.Response, body []byte) error {
	var e struct {
		Code       int     `json:"code"`
		RetryAfter float64 `json:"retry_after"`
		Global     bool    `json:"global"`
	}
	_ = json.Unmarshal(body, &e) // a proxy may answer with HTML
	status := resp.StatusCode
	code := fmt.Sprintf("discord_%d", status)
	if e.Code != 0 {
		code = fmt.Sprintf("discord_%d_%d", status, e.Code)
	}
	switch {
	case status == http.StatusTooManyRequests:
		wait := port.ParseRetryAfter(resp.Header, time.Now())
		if e.RetryAfter > 0 && e.RetryAfter < 86400 {
			wait = max(wait, time.Duration(math.Ceil(e.RetryAfter*1000))*time.Millisecond)
		}
		if wait <= 0 {
			wait = defaultRetryAfter
		}
		if e.Global || strings.EqualFold(resp.Header.Get("X-RateLimit-Scope"), "global") || resp.Header.Get("X-RateLimit-Global") == "true" {
			s.mu.Lock()
			s.blockedUntil = time.Now().Add(wait)
			s.mu.Unlock()
		}
		return &port.DeliveryError{Class: port.ErrClassRetryable, Code: code, RetryAfter: wait}
	case status >= 500:
		return &port.DeliveryError{Class: port.ErrClassRetryable, Code: code, RetryAfter: port.ParseRetryAfter(resp.Header, time.Now())}
	case status == http.StatusUnauthorized:
		return &port.DeliveryError{Class: port.ErrClassRetryable, Code: "discord_token_refused", RetryAfter: tokenRetryAfter}
	case unreachable[e.Code] != "":
		return invalid(unreachable[e.Code])
	case e.Code == 40003, status == http.StatusForbidden:
		// Opening conversations too fast, or a block of our address: neither is
		// about this destination.
		return &port.DeliveryError{Class: port.ErrClassRetryable, Code: code, RetryAfter: tokenRetryAfter}
	default:
		return &port.DeliveryError{Class: port.ErrClassPermanent, Code: code}
	}
}

// pace spreads the requests of this process and stops them during a global
// rate limit.
func (s *Sender) pace(ctx context.Context) error {
	now := time.Now()
	s.mu.Lock()
	if left := s.blockedUntil.Sub(now); left > 0 {
		s.mu.Unlock()
		return &port.DeliveryError{Class: port.ErrClassRetryable, Code: "discord_global_limit", RetryAfter: left}
	}
	at := now
	if s.nextRequest.After(now) {
		at = s.nextRequest
	}
	s.nextRequest = at.Add(minRequestInterval)
	s.mu.Unlock()

	timer := time.NewTimer(at.Sub(now))
	defer timer.Stop()
	select {
	case <-timer.C:
	case <-ctx.Done():
	}
	if ctx.Err() != nil {
		return canceled()
	}
	return nil
}

func invalid(code string) error {
	return &port.DeliveryError{Class: port.ErrClassInvalidDestination, Code: code}
}

func canceled() error {
	return &port.DeliveryError{Class: port.ErrClassRetryable, Code: "context_canceled", Cause: context.Canceled}
}

// nonceOf fits an idempotency key in the 25 characters of a nonce.
func nonceOf(key string) string {
	if key == "" {
		return ""
	}
	sum := sha256.Sum256([]byte(key))
	return base64.RawURLEncoding.EncodeToString(sum[:18])
}
