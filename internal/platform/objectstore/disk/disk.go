// Package disk implements objectstore.ObjectStore on a local directory
// (ADR-017 §7.3: ARTIFACT_STORE=disk, default /var/lib/vigia/artifacts).
package disk

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"

	"github.com/Yhanko/vigia/internal/platform/objectstore"
)

const defaultArtifactsDir = "/var/lib/vigia/artifacts"

// Config configures the local disk ObjectStore adapter.
type Config struct {
	BaseDir string
}

// LoadConfig reads ARTIFACT_DISK_DIR from the environment (CTO #64 style).
func LoadConfig(getenv func(string) string) Config {
	dir := strings.TrimSpace(getenv("ARTIFACT_DISK_DIR"))
	if dir == "" {
		dir = defaultArtifactsDir
	}
	return Config{BaseDir: dir}
}

// Store persists content-addressed encrypted blobs on local disk with atomic
// temp-file writes and strict base-directory containment.
type Store struct {
	baseDir string
}

// New constructs a disk-backed ObjectStore, creating baseDir if necessary.
func New(cfg Config) (*Store, error) {
	dir := strings.TrimSpace(cfg.BaseDir)
	if dir == "" {
		return nil, errors.New("disk objectstore: base directory is required")
	}
	absDir, err := filepath.Abs(dir)
	if err != nil {
		return nil, fmt.Errorf("disk objectstore: resolve base dir: %w", err)
	}
	if err := os.MkdirAll(absDir, 0o750); err != nil {
		return nil, fmt.Errorf("disk objectstore: mkdir base dir: %w", err)
	}
	// Verify write permissions immediately at startup so a read-only filesystem
	// or root-owned volume fails fast instead of failing silently on first Put (CTO #79).
	probe, err := os.CreateTemp(absDir, ".vigia-write-probe-*")
	if err != nil {
		return nil, fmt.Errorf("disk objectstore: base dir %q is not writable: %w", absDir, err)
	}
	probeName := probe.Name()
	_ = probe.Close()
	if err := os.Remove(probeName); err != nil {
		return nil, fmt.Errorf("disk objectstore: cleanup write probe: %w", err)
	}
	return &Store{baseDir: absDir}, nil
}

func (s *Store) resolvePath(key string) (string, error) {
	if err := objectstore.ValidateKey(key); err != nil {
		return "", err
	}
	full := filepath.Join(s.baseDir, filepath.FromSlash(key))
	rel, err := filepath.Rel(s.baseDir, full)
	if err != nil || strings.HasPrefix(rel, "..") || filepath.IsAbs(rel) {
		return "", fmt.Errorf("disk objectstore: key %q escapes base directory", key)
	}
	return full, nil
}

// Put writes data atomically (temp file in target dir + rename) under key.
func (s *Store) Put(ctx context.Context, key string, data []byte) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	target, err := s.resolvePath(key)
	if err != nil {
		return err
	}
	dir := filepath.Dir(target)
	if err := os.MkdirAll(dir, 0o750); err != nil {
		return fmt.Errorf("disk objectstore: mkdir parent: %w", err)
	}
	tmp, err := os.CreateTemp(dir, ".tmp-*")
	if err != nil {
		return fmt.Errorf("disk objectstore: create temp: %w", err)
	}
	tmpName := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpName)
		}
	}()

	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("disk objectstore: write temp: %w", err)
	}
	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("disk objectstore: chmod temp: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("disk objectstore: close temp: %w", err)
	}
	if err := os.Rename(tmpName, target); err != nil {
		return fmt.Errorf("disk objectstore: rename: %w", err)
	}
	cleanup = false
	return nil
}

// Get reads the stored blob at key or returns objectstore.ErrNotFound.
func (s *Store) Get(ctx context.Context, key string) ([]byte, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	target, err := s.resolvePath(key)
	if err != nil {
		return nil, err
	}
	data, err := os.ReadFile(target) //nolint:gosec // G304: path validated & contained in baseDir
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, objectstore.ErrNotFound
		}
		return nil, fmt.Errorf("disk objectstore: read: %w", err)
	}
	return data, nil
}

// Delete removes the blob at key (idempotent when already absent).
func (s *Store) Delete(ctx context.Context, key string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	target, err := s.resolvePath(key)
	if err != nil {
		return err
	}
	if err := os.Remove(target); err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("disk objectstore: delete: %w", err)
	}
	return nil
}

// Stat returns size and modification time for key or objectstore.ErrNotFound.
func (s *Store) Stat(ctx context.Context, key string) (objectstore.ObjectInfo, error) {
	if err := ctx.Err(); err != nil {
		return objectstore.ObjectInfo{}, err
	}
	target, err := s.resolvePath(key)
	if err != nil {
		return objectstore.ObjectInfo{}, err
	}
	fi, err := os.Stat(target)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return objectstore.ObjectInfo{}, objectstore.ErrNotFound
		}
		return objectstore.ObjectInfo{}, fmt.Errorf("disk objectstore: stat: %w", err)
	}
	return objectstore.ObjectInfo{Size: fi.Size(), ModTime: fi.ModTime().UTC()}, nil
}

// Walk implements objectstore.Walker. Files that vanish meanwhile are skipped.
func (s *Store) Walk(ctx context.Context, prefix string, fn func(string, objectstore.ObjectInfo) error) error {
	root, err := s.resolvePath(prefix)
	if err != nil {
		return err
	}
	return filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err == nil {
			err = ctx.Err()
		}
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		if err != nil {
			return fmt.Errorf("disk objectstore: walk: %w", err)
		}
		if !d.Type().IsRegular() {
			return nil
		}
		fi, err := d.Info()
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		if err != nil {
			return fmt.Errorf("disk objectstore: walk: %w", err)
		}
		rel, err := filepath.Rel(s.baseDir, path)
		if err != nil {
			return fmt.Errorf("disk objectstore: walk: %w", err)
		}
		return fn(filepath.ToSlash(rel), objectstore.ObjectInfo{Size: fi.Size(), ModTime: fi.ModTime().UTC()})
	})
}
