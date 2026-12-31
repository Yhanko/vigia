package disk_test

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/Yhanko/vigia/internal/platform/objectstore"
	"github.com/Yhanko/vigia/internal/platform/objectstore/disk"
)

func TestDiskObjectStoreLifecycleAndTraversalProtection(t *testing.T) {
	ctx := context.Background()
	st, err := disk.New(disk.Config{BaseDir: t.TempDir()})
	if err != nil {
		t.Fatalf("disk.New: %v", err)
	}

	key := "org/11111111-1111-1111-1111-111111111111/deadbeef0123456789"
	payload := []byte("encrypted-sourcemap-payload")

	if _, err := st.Get(ctx, key); !errors.Is(err, objectstore.ErrNotFound) {
		t.Fatalf("expected ErrNotFound before Put, got %v", err)
	}

	if err := st.Put(ctx, key, payload); err != nil {
		t.Fatalf("Put: %v", err)
	}

	info, err := st.Stat(ctx, key)
	if err != nil || info.Size != int64(len(payload)) {
		t.Fatalf("Stat: info=%+v err=%v", info, err)
	}

	got, err := st.Get(ctx, key)
	if err != nil || !bytes.Equal(got, payload) {
		t.Fatalf("Get: got=%q err=%v", got, err)
	}

	if err := st.Delete(ctx, key); err != nil {
		t.Fatalf("Delete: %v", err)
	}
	if _, err := st.Get(ctx, key); !errors.Is(err, objectstore.ErrNotFound) {
		t.Fatalf("expected ErrNotFound after Delete, got %v", err)
	}

	// Path traversal & invalid keys must always be rejected.
	for _, badKey := range []string{
		"",
		"/etc/passwd",
		"org/../secret",
		"../outside",
		`org\bad`,
		"org/a b/c",
	} {
		if err := st.Put(ctx, badKey, payload); err == nil {
			t.Fatalf("expected Put(%q) to fail", badKey)
		}
		if _, err := st.Get(ctx, badKey); err == nil {
			t.Fatalf("expected Get(%q) to fail", badKey)
		}
	}
}

func TestDiskObjectStoreFailsFastWhenUnwritable(t *testing.T) {
	// Existing directory without write permission (simulates read_only rootfs or
	// volume owned by root when running as UID 65532 — CTO #79).
	roDir := filepath.Join(t.TempDir(), "readonly")
	if err := os.MkdirAll(roDir, 0o500); err != nil {
		t.Fatalf("mkdir roDir: %v", err)
	}
	t.Cleanup(func() { _ = os.Chmod(roDir, 0o700) })

	if os.Geteuid() != 0 {
		if _, err := disk.New(disk.Config{BaseDir: roDir}); err == nil {
			t.Fatalf("expected disk.New to fail fast on unwritable directory %s", roDir)
		}
	}

	// File blocking baseDir always fails even when running as root.
	blocker := filepath.Join(t.TempDir(), "not-a-dir")
	if err := os.WriteFile(blocker, []byte("x"), 0o600); err != nil {
		t.Fatalf("write blocker: %v", err)
	}
	if _, err := disk.New(disk.Config{BaseDir: blocker}); err == nil {
		t.Fatalf("expected disk.New to fail when baseDir is a regular file")
	}
}

func TestDiskObjectStoreWalk(t *testing.T) {
	ctx := context.Background()
	st, err := disk.New(disk.Config{BaseDir: t.TempDir()})
	if err != nil {
		t.Fatalf("disk.New: %v", err)
	}
	walk := func(prefix string) map[string]int64 {
		got := map[string]int64{}
		if err := st.Walk(ctx, prefix, func(k string, i objectstore.ObjectInfo) error {
			got[k] = i.Size
			return nil
		}); err != nil {
			t.Fatalf("Walk(%q): %v", prefix, err)
		}
		return got
	}
	if got := walk("org"); len(got) != 0 {
		t.Errorf("empty store returned %v", got)
	}
	for _, k := range []string{"org/a/chunks/1", "org/a/2", "other/3"} {
		if err := st.Put(ctx, k, []byte("xy")); err != nil {
			t.Fatal(err)
		}
	}
	if got := walk("org"); len(got) != 2 || got["org/a/chunks/1"] != 2 || got["org/a/2"] != 2 {
		t.Errorf("Walk(org) = %v", got)
	}
	stop := errors.New("stop")
	if err := st.Walk(ctx, "org", func(string, objectstore.ObjectInfo) error { return stop }); !errors.Is(err, stop) {
		t.Errorf("Walk must return the callback error, got %v", err)
	}
	if err := st.Walk(ctx, "../etc", func(string, objectstore.ObjectInfo) error { return nil }); err == nil {
		t.Error("Walk must reject path traversal")
	}
}
