package ingestion_test

import (
	"bytes"
	"compress/gzip"
	"encoding/hex"
	"encoding/json"
	"flag"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/Yhanko/vigia/internal/modules/credentials"
	"github.com/Yhanko/vigia/internal/modules/ingestion"
	"github.com/Yhanko/vigia/internal/modules/issues"
	"github.com/Yhanko/vigia/internal/platform/redaction"
)

// Regression tests over envelopes recorded from the official SDKs (TASKS 2.9).
//
// testdata/sdk-envelopes/<sdk>-<version>/NNN.envelope holds what the SDK sent
// (decompressed; NNN.meta.json says whether it came gzip-compressed, and the
// test re-compresses it so the decompression path runs too). The apps are the
// ones of the SDK matrix (tests/contract/sentry/<sdk>), so every run sends
// MatrixAlpha twice (orders 1001 and 1002, which must group together) and
// MatrixBeta once (which must not). Paths, host names and package locations
// were anonymized after recording; see testdata/sdk-envelopes/README.md.
//
// expected.json in each directory is the golden summary: parsed item types,
// exception type, frame counts, platform, title and fingerprint. A parser,
// normalizer or grouping change that alters any of these for a real SDK
// payload fails here. Regenerate deliberately with:
//
//	go test ./internal/modules/ingestion -run TestRecordedSDKEnvelopes -update-sdk-golden
//
// A fingerprint change means existing issues stop matching new events: it
// needs a new grouping version (ADR-017 §3.9), not just a regenerated file.
var updateSDKGolden = flag.Bool("update-sdk-golden", false, "rewrite testdata/sdk-envelopes/*/expected.json")

type fixtureMeta struct {
	Path            string   `json:"path"`
	ContentEncoding string   `json:"content_encoding"`
	UserAgent       string   `json:"user_agent"`
	ItemTypes       []string `json:"item_types"`
}

type fixtureEvent struct {
	ExceptionType string `json:"exception_type"`
	Frames        int    `json:"frames"`
	InAppFrames   int    `json:"in_app_frames"`
	Platform      string `json:"platform"`
	Level         string `json:"level"`
	Release       string `json:"release"`
	Title         string `json:"title"`
	Culprit       string `json:"culprit"`
	Fingerprint   string `json:"fingerprint"`
}

type fixtureEnvelope struct {
	File         string         `json:"file"`
	SDK          string         `json:"sdk"`
	TotalItems   int            `json:"total_items"`
	DroppedItems map[string]int `json:"dropped_items,omitempty"`
	Events       []fixtureEvent `json:"events"`
}

func TestRecordedSDKEnvelopes(t *testing.T) {
	dirs, err := filepath.Glob(filepath.Join("testdata", "sdk-envelopes", "*-*"))
	if err != nil || len(dirs) == 0 {
		t.Fatalf("no recorded SDK envelopes found (err=%v)", err)
	}
	for _, dir := range dirs {
		t.Run(filepath.Base(dir), func(t *testing.T) {
			got := summarizeFixtureDir(t, dir)
			checkMatrixInvariants(t, got)

			goldenPath := filepath.Join(dir, "expected.json")
			want, _ := json.MarshalIndent(got, "", "  ")
			want = append(want, '\n')
			if *updateSDKGolden {
				if err := os.WriteFile(goldenPath, want, 0o644); err != nil {
					t.Fatal(err)
				}
				return
			}
			golden, err := os.ReadFile(goldenPath)
			if err != nil {
				t.Fatalf("read %s (run with -update-sdk-golden to create it): %v", goldenPath, err)
			}
			if !bytes.Equal(bytes.ReplaceAll(golden, []byte("\r\n"), []byte("\n")), want) {
				t.Errorf("summary of %s changed.\n--- expected.json\n%s\n--- got\n%s", dir, golden, want)
			}
		})
	}
}

func summarizeFixtureDir(t *testing.T, dir string) []fixtureEnvelope {
	t.Helper()
	files, _ := filepath.Glob(filepath.Join(dir, "*.envelope"))
	sort.Strings(files)
	if len(files) == 0 {
		t.Fatalf("%s has no .envelope files", dir)
	}
	var out []fixtureEnvelope
	for _, f := range files {
		raw, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		var meta fixtureMeta
		metaRaw, err := os.ReadFile(strings.TrimSuffix(f, ".envelope") + ".meta.json")
		if err != nil {
			t.Fatal(err)
		}
		if err := json.Unmarshal(metaRaw, &meta); err != nil {
			t.Fatal(err)
		}
		if meta.Path == "" || !strings.HasSuffix(meta.Path, "/envelope/") {
			t.Fatalf("%s: recorded path %q is not the envelope endpoint", f, meta.Path)
		}

		body := raw
		if meta.ContentEncoding == "gzip" {
			var buf bytes.Buffer
			zw := gzip.NewWriter(&buf)
			_, _ = zw.Write(raw)
			_ = zw.Close()
			body = buf.Bytes()
		}
		rc, err := ingestion.DecompressReader(bytes.NewReader(body), meta.ContentEncoding, 0, 0)
		if err != nil {
			t.Fatalf("%s: decompress: %v", f, err)
		}
		res, err := ingestion.ParseEnvelope(rc)
		_ = rc.Close()
		if err != nil {
			t.Fatalf("%s: ParseEnvelope: %v", f, err)
		}

		env := fixtureEnvelope{File: filepath.Base(f), TotalItems: res.TotalItems, DroppedItems: res.DroppedItems}
		if res.Header.SDK != nil {
			env.SDK = res.Header.SDK.Name
		}
		if len(env.DroppedItems) == 0 {
			env.DroppedItems = nil
		}
		wantEvents := 0
		for _, it := range meta.ItemTypes {
			if it == "event" {
				wantEvents++
			}
		}
		if len(res.Events) != wantEvents {
			t.Fatalf("%s: parsed %d events, recorded item types %v", f, len(res.Events), meta.ItemTypes)
		}

		for _, evRaw := range res.Events {
			norm, filtered, err := ingestion.NormalizeEvent(evRaw, time.Unix(0, 0), res.Header.EventID,
				"production", redaction.Options{}, credentials.InboundFilters{}, meta.UserAgent)
			if err != nil || filtered {
				t.Fatalf("%s: NormalizeEvent filtered=%v err=%v", f, filtered, err)
			}
			g := issues.ComputeGrouping(norm.Payload, time.Unix(0, 0))
			env.Events = append(env.Events, summarizeEvent(t, f, norm.Payload, g))
		}
		out = append(out, env)
	}
	return out
}

func summarizeEvent(t *testing.T, file string, payload []byte, g issues.GroupingResult) fixtureEvent {
	t.Helper()
	var ev struct {
		Exception struct {
			Values []struct {
				Type       string `json:"type"`
				Stacktrace *struct {
					Frames []struct {
						InApp *bool `json:"in_app"`
					} `json:"frames"`
				} `json:"stacktrace"`
			} `json:"values"`
		} `json:"exception"`
	}
	if err := json.Unmarshal(payload, &ev); err != nil {
		t.Fatalf("%s: normalized payload is not in the canonical shape: %v", file, err)
	}
	if len(ev.Exception.Values) == 0 {
		t.Fatalf("%s: normalized event has no exception", file)
	}
	// The SDKs put the outermost exception last.
	exc := ev.Exception.Values[len(ev.Exception.Values)-1]
	fe := fixtureEvent{
		ExceptionType: exc.Type,
		Platform:      g.Platform,
		Level:         g.Level,
		Release:       g.Release,
		Title:         g.Title,
		Culprit:       g.Culprit,
		Fingerprint:   g.GroupingVersion + ":" + hex.EncodeToString(g.Fingerprint[:8]),
	}
	if exc.Stacktrace != nil {
		fe.Frames = len(exc.Stacktrace.Frames)
		for _, fr := range exc.Stacktrace.Frames {
			if fr.InApp != nil && *fr.InApp {
				fe.InAppFrames++
			}
		}
	}
	return fe
}

// checkMatrixInvariants holds independently of the golden file: what the
// matrix apps send must always be parsed and grouped this way.
func checkMatrixInvariants(t *testing.T, envs []fixtureEnvelope) {
	t.Helper()
	byType := map[string]map[string]int{}
	for _, e := range envs {
		for _, ev := range e.Events {
			if ev.Frames == 0 || ev.InAppFrames == 0 {
				t.Errorf("%s: %s has %d frames (%d in app); the stack trace was lost", e.File, ev.ExceptionType, ev.Frames, ev.InAppFrames)
			}
			if ev.Release == "" || !strings.HasPrefix(ev.Release, "matrix-") {
				t.Errorf("%s: release = %q", e.File, ev.Release)
			}
			if ev.Level != "error" {
				t.Errorf("%s: level = %q, want error", e.File, ev.Level)
			}
			kind := ""
			switch {
			case strings.Contains(ev.ExceptionType, "MatrixAlpha"):
				kind = "alpha"
			case strings.Contains(ev.ExceptionType, "MatrixBeta"):
				kind = "beta"
			default:
				t.Errorf("%s: unexpected exception type %q", e.File, ev.ExceptionType)
				continue
			}
			if byType[kind] == nil {
				byType[kind] = map[string]int{}
			}
			byType[kind][ev.Fingerprint]++
		}
	}
	if len(byType["alpha"]) != 1 || len(byType["beta"]) != 1 {
		t.Fatalf("grouping: alpha fingerprints %v, beta fingerprints %v; want one each", byType["alpha"], byType["beta"])
	}
	for fa, n := range byType["alpha"] {
		if n != 2 {
			t.Errorf("MatrixAlpha grouped %d events, want 2", n)
		}
		if _, clash := byType["beta"][fa]; clash {
			t.Errorf("MatrixAlpha and MatrixBeta share fingerprint %s", fa)
		}
	}
}
