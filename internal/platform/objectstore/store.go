// Package objectstore defines the provider-agnostic ObjectStore port for binary
// artifacts such as encrypted source maps (ADR-017 §7.3, ADR-020 §3.8).
// Beta uses the local disk adapter (ARTIFACT_STORE=disk); future adapters (minio, s3)
// plug in without changing domain code.
package objectstore

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"
)

// ErrNotFound is returned when an object key does not exist in the store.
var ErrNotFound = errors.New("objectstore: object not found")

// ObjectInfo describes stored object metadata.
type ObjectInfo struct {
	Size    int64
	ModTime time.Time
}

// ObjectStore is the minimal port required by ADR-017 §7.3.
type ObjectStore interface {
	Put(ctx context.Context, key string, data []byte) error
	Get(ctx context.Context, key string) ([]byte, error)
	Delete(ctx context.Context, key string) error
	Stat(ctx context.Context, key string) (ObjectInfo, error)
}

// Walker is implemented by stores that can list what they hold. The orphan
// sweep needs it to find objects whose database row is gone.
type Walker interface {
	// Walk calls fn for every object whose key starts with the directory
	// prefix, and stops at the first error.
	Walk(ctx context.Context, prefix string, fn func(key string, info ObjectInfo) error) error
}

// ValidateKey rejects empty, absolute, backslash, or path-traversal keys.
func ValidateKey(key string) error {
	if key == "" {
		return errors.New("objectstore: key is required")
	}
	if strings.HasPrefix(key, "/") || strings.Contains(key, "\\") || strings.Contains(key, "\x00") {
		return fmt.Errorf("objectstore: invalid key %q", key)
	}
	for _, seg := range strings.Split(key, "/") {
		if seg == "" || seg == "." || seg == ".." {
			return fmt.Errorf("objectstore: path traversal or empty segment in key %q", key)
		}
		for i := 0; i < len(seg); i++ {
			c := seg[i]
			valid := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
				(c >= '0' && c <= '9') || c == '-' || c == '_' || c == '.'
			if !valid {
				return fmt.Errorf("objectstore: disallowed character in key %q", key)
			}
		}
	}
	return nil
}
