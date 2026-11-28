// Package sourcemaps implements Sentry-compatible source map artifact bundle
// uploads (chunk-upload, artifactbundle/assemble, and direct ZIP upload),
// encrypted storage via ObjectStore + ADR-015, and budgeted synchronous
// deminification in the worker before issue grouping (TASKS 2.4, ADR-017 §7).
package sourcemaps

import (
	"archive/zip"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"strings"
)

// Anti-zip-bomb limits mandated by ADR-017 §7.2.
const (
	MaxBundleUncompressedBytes int64 = 50 << 20 // 50 MiB total uncompressed
	MaxBundleFiles             int   = 2000     // 2,000 files max per bundle
	MaxMapFileBytes            int64 = 10 << 20 // 10 MiB max per .map file
	MaxCompressionRatio        int64 = 100      // 100:1 max compression ratio
)

var (
	ErrBundleTooLarge     = errors.New("sourcemaps: bundle exceeds 50 MiB uncompressed limit")
	ErrTooManyFiles       = errors.New("sourcemaps: bundle exceeds 2000 files limit")
	ErrMapTooLarge        = errors.New("sourcemaps: individual .map exceeds 10 MiB limit")
	ErrZipBombRatio       = errors.New("sourcemaps: compression ratio exceeds 100:1 limit")
	ErrUnsafeZipPath      = errors.New("sourcemaps: unsafe path or symlink in archive")
	ErrInvalidZip         = errors.New("sourcemaps: invalid zip archive")
	ErrQuotaExceeded      = errors.New("sourcemaps: organization artifact storage quota exceeded")
	ErrChunkQuotaExceeded = errors.New("sourcemaps: organization pending chunk storage quota exceeded")
	ErrChunkHashMismatch  = errors.New("sourcemaps: chunk SHA-1 mismatch")
	ErrBundleHashMismatch = errors.New("sourcemaps: assembled bundle SHA-1 mismatch")
)

// ExtractedMap represents a validated source map extracted from an artifact bundle.
type ExtractedMap struct {
	DebugID string
	AbsPath string
	Content []byte
}

type bundleManifest struct {
	Files map[string]struct {
		URL     string            `json:"url"`
		Type    string            `json:"type"`
		Headers map[string]string `json:"headers"`
	} `json:"files"`
}

// ExtractBundleMaps safely unpacks an artifact bundle ZIP enforcing all
// ADR-017 §7.2 anti-zip-bomb and path-safety limits.
func ExtractBundleMaps(zipBytes []byte) ([]ExtractedMap, int64, error) {
	zr, err := zip.NewReader(bytes.NewReader(zipBytes), int64(len(zipBytes)))
	if err != nil {
		return nil, 0, fmt.Errorf("%w: %w", ErrInvalidZip, err)
	}
	if len(zr.File) > MaxBundleFiles {
		return nil, 0, ErrTooManyFiles
	}

	var (
		totalUncompressed int64
		manifest          bundleManifest
		rawFiles          = make(map[string][]byte)
	)

	for _, f := range zr.File {
		// Reject symlinks (ADR-017 §7.2).
		if f.Mode()&os.ModeSymlink != 0 {
			return nil, 0, ErrUnsafeZipPath
		}
		cleanName, ok := sanitizeZipEntryName(f.Name)
		if !ok {
			return nil, 0, ErrUnsafeZipPath
		}
		if f.FileInfo().IsDir() {
			continue
		}

		// Pre-check declared compression ratio (anti-zip-bomb).
		if f.CompressedSize64 > 0 && f.UncompressedSize64/f.CompressedSize64 > uint64(MaxCompressionRatio) {
			return nil, 0, ErrZipBombRatio
		}

		isMap := strings.HasSuffix(strings.ToLower(cleanName), ".map")
		isManifest := cleanName == "manifest.json"
		if !isMap && !isManifest {
			// Count declared size toward total budget without loading non-map files.
			// Still read bounded to verify actual uncompressed size.
			rc, err := f.Open()
			if err != nil {
				return nil, 0, fmt.Errorf("%w: %w", ErrInvalidZip, err)
			}
			remaining := MaxBundleUncompressedBytes - totalUncompressed + 1
			n, rErr := io.Copy(io.Discard, io.LimitReader(rc, remaining))
			_ = rc.Close()
			if rErr != nil {
				return nil, 0, fmt.Errorf("%w: %w", ErrInvalidZip, rErr)
			}
			totalUncompressed += n
			if totalUncompressed > MaxBundleUncompressedBytes {
				return nil, 0, ErrBundleTooLarge
			}
			if f.CompressedSize64 > 0 && n/int64(f.CompressedSize64) > MaxCompressionRatio { //nolint:gosec // bounded
				return nil, 0, ErrZipBombRatio
			}
			continue
		}

		perFileLimit := MaxMapFileBytes
		if isManifest {
			perFileLimit = 4 << 20 // 4 MiB max for manifest.json
		}
		rc, err := f.Open()
		if err != nil {
			return nil, 0, fmt.Errorf("%w: %w", ErrInvalidZip, err)
		}
		data, rErr := io.ReadAll(io.LimitReader(rc, perFileLimit+1))
		_ = rc.Close()
		if rErr != nil {
			return nil, 0, fmt.Errorf("%w: %w", ErrInvalidZip, rErr)
		}
		if int64(len(data)) > perFileLimit {
			return nil, 0, ErrMapTooLarge
		}
		totalUncompressed += int64(len(data))
		if totalUncompressed > MaxBundleUncompressedBytes {
			return nil, 0, ErrBundleTooLarge
		}
		if f.CompressedSize64 > 0 && int64(len(data))/int64(f.CompressedSize64) > MaxCompressionRatio { //nolint:gosec // bounded
			return nil, 0, ErrZipBombRatio
		}

		if isManifest {
			_ = json.Unmarshal(data, &manifest)
		} else {
			rawFiles[cleanName] = data
		}
	}

	maps := make([]ExtractedMap, 0, len(rawFiles))
	for name, content := range rawFiles {
		debugID := ""
		absPath := ""
		if entry, ok := manifest.Files[name]; ok {
			absPath = strings.TrimSpace(entry.URL)
			for hk, hv := range entry.Headers {
				if strings.EqualFold(hk, "debug-id") || strings.EqualFold(hk, "sourcemap-debug-id") {
					debugID = normalizeDebugID(hv)
				}
			}
		}
		if debugID == "" {
			debugID = extractDebugIDFromMapJSON(content)
		}
		if debugID == "" {
			// Fallback deterministic key from filename if no debug_id was embedded.
			debugID = "path:" + name
		}
		if absPath == "" {
			absPath = strings.TrimSuffix(name, ".map")
		}
		maps = append(maps, ExtractedMap{
			DebugID: debugID,
			AbsPath: absPath,
			Content: content,
		})
	}
	return maps, totalUncompressed, nil
}

func sanitizeZipEntryName(raw string) (string, bool) {
	if raw == "" || strings.Contains(raw, "\\") || strings.Contains(raw, "\x00") {
		return "", false
	}
	if strings.HasPrefix(raw, "/") {
		return "", false
	}
	// Reject Windows drive letters (e.g. C:foo).
	if len(raw) >= 2 && raw[1] == ':' {
		return "", false
	}
	for _, seg := range strings.Split(raw, "/") {
		if seg == ".." {
			return "", false
		}
	}
	cleaned := path.Clean(raw)
	if cleaned == "." || cleaned == ".." || strings.HasPrefix(cleaned, "../") || strings.HasPrefix(cleaned, "/") {
		return "", false
	}
	return cleaned, true
}

func normalizeDebugID(s string) string {
	return strings.ToLower(strings.TrimSpace(s))
}

func extractDebugIDFromMapJSON(data []byte) string {
	var hdr struct {
		DebugID    string `json:"debugId"`
		DebugIDAlt string `json:"debug_id"`
	}
	if err := json.Unmarshal(data, &hdr); err != nil {
		return ""
	}
	if id := normalizeDebugID(hdr.DebugID); id != "" {
		return id
	}
	return normalizeDebugID(hdr.DebugIDAlt)
}
