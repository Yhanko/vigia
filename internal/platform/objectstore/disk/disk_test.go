package disk_test

import (
	"bytes"
	"context"
	"errors"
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
