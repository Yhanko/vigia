// Package botapi implements the notifications port.Sender, port.InboundHandler
// and port.Responder for Discord, with one bot of the platform and signed HTTP
// interactions (ADR-045).
package botapi

import (
	"crypto/ed25519"
	"encoding/hex"
	"errors"
	"fmt"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/Yhanko/vigia/internal/platform/ssrf"
)

const (
	providerName = "botapi"
	// apiBaseURL has no override: the bot token goes nowhere else (ADR-045 §3.1).
	apiBaseURL = "https://discord.com/api/v10"
	userAgent  = "DiscordBot (https://github.com/Yhanko/vigia, 1.0)"

	// View Channel and Send Messages.
	permViewChannel  = 1 << 10
	permSendMessages = 1 << 11
	permAdmin        = 1 << 3
	permManageServer = 1 << 5
)

// Config configures the adapter.
type Config struct {
	ApplicationID string
	PublicKey     ed25519.PublicKey
	BotToken      string
}

// LoadConfig reads and validates the DISCORD_* variables and the bot token.
func LoadConfig(getenv func(string) string, readSecret func(string) (string, error)) (Config, error) {
	c := Config{ApplicationID: strings.TrimSpace(getenv("DISCORD_APPLICATION_ID"))}
	if !isSnowflake(c.ApplicationID) {
		return Config{}, errors.New("botapi: DISCORD_APPLICATION_ID must be the numeric application ID")
	}
	key, err := hex.DecodeString(strings.TrimSpace(getenv("DISCORD_PUBLIC_KEY")))
	if err != nil || len(key) != ed25519.PublicKeySize {
		return Config{}, errors.New("botapi: DISCORD_PUBLIC_KEY must be 64 hexadecimal characters")
	}
	c.PublicKey = key
	if readSecret != nil {
		if c.BotToken, err = readSecret("DISCORD_BOT_TOKEN_FILE"); err != nil {
			return Config{}, fmt.Errorf("botapi: %w", err)
		}
	}
	c.BotToken = strings.TrimSpace(c.BotToken)
	if c.BotToken == "" || strings.ContainsAny(c.BotToken, " \r\n") {
		return Config{}, errors.New("botapi: DISCORD_BOT_TOKEN_FILE must hold the bot token")
	}
	return c, nil
}

// InstallURL is where the manager of a server adds the bot to it.
func (c Config) InstallURL() string {
	return "https://discord.com/oauth2/authorize?" + url.Values{
		"client_id":        {c.ApplicationID},
		"scope":            {"bot applications.commands"},
		"permissions":      {strconv.Itoa(permViewChannel | permSendMessages)},
		"integration_type": {"0"},
	}.Encode()
}

func newClient() (*ssrf.Client, error) {
	return ssrf.NewClient(ssrf.Options{
		Timeout:          10 * time.Second,
		MaxResponseBytes: maxResponseBytes,
		RequireHTTPS:     true,
		AllowedPorts:     map[uint16]struct{}{443: {}},
	})
}

// isSnowflake accepts a Discord ID: an unsigned 64-bit number.
func isSnowflake(s string) bool {
	if len(s) < 15 || len(s) > 20 || s[0] == '0' {
		return false
	}
	_, err := strconv.ParseUint(s, 10, 64)
	return err == nil
}
