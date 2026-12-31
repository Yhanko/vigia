package sso

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/redis/go-redis/v9"

	"github.com/Yhanko/vigia/internal/modules/sso/idp"
)

const (
	requestTTL = 10 * time.Minute
	codeTTL    = 60 * time.Second

	requestPrefix   = "sso:request:"
	codePrefix      = "sso:code:"
	assertionPrefix = "sso:assertion:"
)

// loginRequest is what must be remembered while the user is at the provider.
type loginRequest struct {
	OrgID         string `json:"org"`
	ConnectionID  string `json:"conn"`
	ConfigVersion int32  `json:"ver"`
	Protocol      string `json:"proto"`
	BrowserHash   string `json:"browser,omitempty"`
	Nonce         string `json:"nonce,omitempty"`
	PKCEVerifier  string `json:"pkce,omitempty"`
	SAMLRequestID string `json:"saml_id,omitempty"`
	TestedBy      string `json:"tested_by,omitempty"` // set only for a test by an owner
}

// loginGrant is a validated identity waiting for the browser to claim it.
type loginGrant struct {
	OrgID         string       `json:"org"`
	ConnectionID  string       `json:"conn"`
	ConfigVersion int32        `json:"ver"`
	BrowserHash   string       `json:"browser"`
	Identity      idp.Identity `json:"identity"`
}

// stateStore keeps single-use login state in Redis. Tokens are stored hashed.
type stateStore struct{ rdb redis.Cmdable }

func (s stateStore) save(ctx context.Context, prefix, token string, v any, ttl time.Duration) error {
	b, err := json.Marshal(v)
	if err != nil {
		return fmt.Errorf("sso: encode state: %w", err)
	}
	if err := s.rdb.Set(ctx, prefix+hashToken(token), b, ttl).Err(); err != nil {
		return fmt.Errorf("%w: save state: %w", ErrServiceUnavailable, err)
	}
	return nil
}

// take reads and deletes in one step, so a token works at most once.
func (s stateStore) take(ctx context.Context, prefix, token string, v any) error {
	if len(token) != tokenLen {
		return ErrLoginExpired
	}
	b, err := s.rdb.GetDel(ctx, prefix+hashToken(token)).Bytes()
	if errors.Is(err, redis.Nil) {
		return ErrLoginExpired
	}
	if err != nil {
		return fmt.Errorf("%w: read state: %w", ErrServiceUnavailable, err)
	}
	if err := json.Unmarshal(b, v); err != nil {
		return fmt.Errorf("sso: decode state: %w", err)
	}
	return nil
}

func (s stateStore) consumeAssertion(ctx context.Context, connectionID, assertionID string, ttl time.Duration) error {
	if ttl < time.Second {
		ttl = time.Second
	}
	err := s.rdb.SetArgs(ctx, assertionPrefix+connectionID+":"+hashToken(assertionID), 1, redis.SetArgs{Mode: "NX", TTL: ttl}).Err()
	if errors.Is(err, redis.Nil) {
		return errors.New("assertion already used")
	}
	if err != nil {
		return fmt.Errorf("%w: record assertion: %w", ErrServiceUnavailable, err)
	}
	return nil
}

const tokenLen = 43 // 256 bits in unpadded base64url

func newToken() string {
	var b [32]byte
	_, _ = rand.Read(b[:]) // never fails: crypto/rand aborts the program instead
	return base64.RawURLEncoding.EncodeToString(b[:])
}

func hashToken(token string) string {
	sum := sha256.Sum256([]byte(token))
	return hex.EncodeToString(sum[:])
}
