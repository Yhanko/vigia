package sourcemaps

import (
	"archive/zip"
	"bytes"
	"errors"
	"strings"
	"testing"
)

func buildTestZip(t *testing.T, files map[string]string) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	for name, body := range files {
		w, err := zw.Create(name)
		if err != nil {
			t.Fatalf("zip create %s: %v", name, err)
		}
		if _, err := w.Write([]byte(body)); err != nil {
			t.Fatalf("zip write %s: %v", name, err)
		}
	}
	if err := zw.Close(); err != nil {
		t.Fatalf("zip close: %v", err)
	}
	return buf.Bytes()
}

func TestExtractBundleMapsAndSecurityLimits(t *testing.T) {
	// 1. Valid bundle with manifest.json debug-id.
	validZip := buildTestZip(t, map[string]string{
		"manifest.json":    `{"files":{"files/app.js.map":{"url":"~/assets/app.js","type":"source_map","headers":{"debug-id":"11111111-2222-3333-4444-555555555555"}}}}`,
		"files/app.js.map": `{"version":3,"sources":["src/App.tsx"],"sourcesContent":["const x = 1;\nthrow new Error('boom');\n"],"names":["boom"],"mappings":"AAAA;AACA"}`,
	})
	maps, _, err := ExtractBundleMaps(validZip)
	if err != nil {
		t.Fatalf("ExtractBundleMaps valid: %v", err)
	}
	if len(maps) != 1 || maps[0].DebugID != "11111111-2222-3333-4444-555555555555" || maps[0].AbsPath != "~/assets/app.js" {
		t.Fatalf("unexpected extracted map: %+v", maps)
	}

	// 2. Path traversal must be rejected.
	traversalZip := buildTestZip(t, map[string]string{
		"../../etc/passwd.map": `{"version":3,"mappings":""}`,
	})
	if _, _, err := ExtractBundleMaps(traversalZip); !errors.Is(err, ErrUnsafeZipPath) {
		t.Fatalf("expected ErrUnsafeZipPath, got %v", err)
	}

	// 3. Zip-bomb compression ratio (> 100:1) must be rejected.
	bombZip := buildTestZip(t, map[string]string{
		"bomb.js.map": strings.Repeat("A", 2<<20), // 2 MiB of 'A' compresses > 500:1
	})
	if _, _, err := ExtractBundleMaps(bombZip); !errors.Is(err, ErrZipBombRatio) {
		t.Fatalf("expected ErrZipBombRatio on 2 MiB repetitive data, got %v", err)
	}
}

func TestParseSourceMapV3AndLookupAndLRUCache(t *testing.T) {
	// Mappings:
	// Line 1 (minified): genCol 0 -> src 0 ("src/checkout.ts"), origLine 1 (2nd line, 0-based=1), origCol 4, name 0 ("pay")
	// VLQ: A(0), A(0), C(1), I(4), A(0) => "AACIA"
	raw := []byte(`{
		"version": 3,
		"sources": ["src/checkout.ts"],
		"sourcesContent": ["export function pay() {\n    throw new Error('card declined');\n}\n"],
		"names": ["pay"],
		"mappings": "AACIA"
	}`)

	sm, err := ParseSourceMapV3(raw)
	if err != nil {
		t.Fatalf("ParseSourceMapV3: %v", err)
	}
	pos := sm.Lookup(1, 1)
	if !pos.Found {
		t.Fatal("expected Lookup(1,1) to find original position")
	}
	if pos.Filename != "src/checkout.ts" || pos.Function != "pay" || pos.Line != 2 || pos.Column != 5 {
		t.Fatalf("unexpected resolved position: %+v", pos)
	}
	if !strings.Contains(pos.ContextLine, "card declined") || len(pos.PreContext) != 1 || len(pos.PostContext) < 1 {
		t.Fatalf("unexpected context lines: pre=%v ctx=%q post=%v", pos.PreContext, pos.ContextLine, pos.PostContext)
	}

	// LRU cache eviction when budget is small.
	cache := NewLRUCache(sm.ApproxMemoryBytes() + 10)
	cache.Put("k1", sm)
	cache.Put("k2", sm)
	if _, ok := cache.Get("k1"); ok {
		t.Fatal("expected k1 to be evicted when cache exceeds budget")
	}
	if _, ok := cache.Get("k2"); !ok {
		t.Fatal("expected k2 to remain in cache")
	}
}
