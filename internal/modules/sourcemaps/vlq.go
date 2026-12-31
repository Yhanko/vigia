package sourcemaps

import (
	"encoding/json"
	"errors"
	"sort"
	"strings"

	"github.com/Yhanko/vigia/internal/platform/textutil"
)

const (
	maxMappings      = 1_000_000 // lines and segments: about 40 MiB
	maxNameLength    = 1024
	maxContextLength = 1024
	contextRadius    = 5
)

// ParsedSourceMap holds the decoded Source Map v3 index for fast O(log N)
// line/column lookups with bounded memory footprint (ADR-017 §7.4).
type ParsedSourceMap struct {
	Sources        []string
	SourcesContent []string
	Names          []string
	// lines[genLineZeroBased] holds sorted column mappings for that generated line.
	lines     [][]mappingEntry
	approxMem int64
}

type mappingEntry struct {
	genCol  int // 0-based generated column
	srcIdx  int // index into Sources (-1 if unmapped)
	origLn  int // 0-based original line
	origCol int // 0-based original column
	nameIdx int // index into Names (-1 if none)
}

// OriginalPosition is the resolved source location and context lines.
type OriginalPosition struct {
	Filename    string
	Function    string
	Line        int // 1-based
	Column      int // 1-based
	ContextLine string
	PreContext  []string
	PostContext []string
	Found       bool
}

type rawSourceMapV3 struct {
	Version        int      `json:"version"`
	Sources        []string `json:"sources"`
	SourcesContent []string `json:"sourcesContent"`
	Names          []string `json:"names"`
	Mappings       string   `json:"mappings"`
}

// ParseSourceMapV3 decodes a Source Map v3 JSON document into a ParsedSourceMap.
func ParseSourceMapV3(raw []byte) (*ParsedSourceMap, error) {
	if int64(len(raw)) > MaxMapFileBytes {
		return nil, ErrMapTooLarge
	}
	var doc rawSourceMapV3
	if err := json.Unmarshal(raw, &doc); err != nil {
		return nil, errors.New("sourcemaps: invalid source map JSON")
	}
	if doc.Version != 3 {
		return nil, errors.New("sourcemaps: only source map version 3 is supported")
	}

	sm := &ParsedSourceMap{
		Sources:        doc.Sources,
		SourcesContent: doc.SourcesContent,
		Names:          doc.Names,
		approxMem:      int64(len(raw)),
	}

	// Every separator becomes a few dozen bytes, so a small file could fill the
	// memory of the worker, which every organization shares.
	lineCount := strings.Count(doc.Mappings, ";") + 1
	if lineCount+strings.Count(doc.Mappings, ",") > maxMappings {
		return nil, ErrMapTooLarge
	}
	sm.lines = make([][]mappingEntry, lineCount)
	sm.approxMem += int64(lineCount)*24 + int64(len(doc.Sources)+len(doc.SourcesContent)+len(doc.Names))*16

	var (
		srcIdx  int
		origLn  int
		origCol int
		nameIdx int
	)

	lineIdx := -1
	for lineStr := range strings.SplitSeq(doc.Mappings, ";") {
		lineIdx++
		if lineStr == "" {
			continue
		}
		genCol := 0
		entries := make([]mappingEntry, 0, strings.Count(lineStr, ",")+1)
		for seg := range strings.SplitSeq(lineStr, ",") {
			if seg == "" {
				continue
			}
			vals, err := decodeVLQSegment(seg)
			if err != nil || len(vals) == 0 {
				continue
			}
			genCol += vals[0]
			e := mappingEntry{
				genCol:  genCol,
				srcIdx:  -1,
				nameIdx: -1,
			}
			if len(vals) >= 4 {
				srcIdx += vals[1]
				origLn += vals[2]
				origCol += vals[3]
				e.srcIdx = srcIdx
				e.origLn = origLn
				e.origCol = origCol
				if len(vals) >= 5 {
					nameIdx += vals[4]
					e.nameIdx = nameIdx
				}
			}
			entries = append(entries, e)
		}
		sm.lines[lineIdx] = entries
		sm.approxMem += int64(len(entries)) * 40
	}

	return sm, nil
}

// ApproxMemoryBytes returns the estimated RAM footprint for the 64 MiB LRU cache.
func (sm *ParsedSourceMap) ApproxMemoryBytes() int64 {
	if sm == nil {
		return 0
	}
	return sm.approxMem
}

// Lookup maps a 1-based minified (line, col) to the original source position and
// extracts up to 5 lines of pre/post context from sourcesContent.
func (sm *ParsedSourceMap) Lookup(line1, col1 int) OriginalPosition {
	if sm == nil || line1 < 1 {
		return OriginalPosition{}
	}
	lineIdx := line1 - 1
	if lineIdx >= len(sm.lines) {
		return OriginalPosition{}
	}
	entries := sm.lines[lineIdx]
	if len(entries) == 0 {
		return OriginalPosition{}
	}
	col0 := max(0, col1-1)
	// Find largest entry with genCol <= col0.
	idx := sort.Search(len(entries), func(i int) bool {
		return entries[i].genCol > col0
	}) - 1
	if idx < 0 {
		idx = 0
	}
	e := entries[idx]
	if e.srcIdx < 0 || e.srcIdx >= len(sm.Sources) {
		return OriginalPosition{}
	}

	pos := OriginalPosition{
		Filename: textutil.Truncate(sm.Sources[e.srcIdx], maxNameLength),
		Line:     e.origLn + 1,
		Column:   e.origCol + 1,
		Found:    true,
	}
	if e.nameIdx >= 0 && e.nameIdx < len(sm.Names) {
		pos.Function = textutil.Truncate(sm.Names[e.nameIdx], maxNameLength)
	}

	if e.srcIdx < len(sm.SourcesContent) && sm.SourcesContent[e.srcIdx] != "" && e.origLn >= 0 {
		pos.PreContext, pos.ContextLine, pos.PostContext = contextLines(sm.SourcesContent[e.srcIdx], e.origLn)
	}

	return pos
}

// contextLines returns line n of src, from 0, with the 5 lines before and after
// it, reading no further than it needs. A line can be a whole minified file, so
// each one is cut.
func contextLines(src string, n int) (pre []string, line string, post []string) {
	i := 0
	for l := range strings.SplitSeq(src, "\n") {
		if i > n+contextRadius {
			break
		}
		if i >= n-contextRadius {
			l = textutil.Truncate(strings.TrimRight(l, "\r"), maxContextLength)
			switch {
			case i < n:
				pre = append(pre, l)
			case i == n:
				line = l
			default:
				post = append(post, l)
			}
		}
		i++
	}
	if i <= n { // the file has fewer lines
		return nil, "", nil
	}
	return pre, line, post
}

func decodeVLQSegment(seg string) ([]int, error) {
	var out []int
	var (
		result int
		shift  uint
	)
	for i := 0; i < len(seg); i++ {
		digit := base64Digit(seg[i])
		if digit < 0 {
			return nil, errors.New("invalid base64 VLQ char")
		}
		continuation := (digit & 32) != 0
		digit &= 31
		result += digit << shift
		if continuation {
			shift += 5
			if shift > 30 {
				return nil, errors.New("vlq overflow")
			}
			continue
		}
		neg := (result & 1) == 1
		val := result >> 1
		if neg {
			val = -val
		}
		out = append(out, val)
		result = 0
		shift = 0
	}
	return out, nil
}

func base64Digit(c byte) int {
	switch {
	case c >= 'A' && c <= 'Z':
		return int(c - 'A')
	case c >= 'a' && c <= 'z':
		return int(c-'a') + 26
	case c >= '0' && c <= '9':
		return int(c-'0') + 52
	case c == '+':
		return 62
	case c == '/':
		return 63
	default:
		return -1
	}
}
