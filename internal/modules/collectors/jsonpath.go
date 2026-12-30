package collectors

import (
	"fmt"
	"regexp"
	"strconv"
	"strings"
)

var safeFieldSegRe = regexp.MustCompile(`^[a-zA-Z_][a-zA-Z0-9_-]{0,63}$`)

type pathSegment struct {
	key      string
	index    int  // >= 0 for [n]
	wildcard bool // true for [*]
}

// SafeJSONPath represents a parsed, strictly safe subset of JSONPath per
// ADR-012 §3.3: ONLY `$.a.b`, `[n]`, and `[*]`. Rejects filters `[?...]`,
// scripts `(...)`, recursive descent `..`, slices `[a:b]`, and wildcards `.*`.
type SafeJSONPath struct {
	raw      string
	segments []pathSegment
}

// ParseSafeJSONPath validates and parses a restricted JSONPath expression.
func ParseSafeJSONPath(expr string) (SafeJSONPath, error) {
	expr = strings.TrimSpace(expr)
	if expr == "" || len(expr) > 256 {
		return SafeJSONPath{}, fmt.Errorf("%w: jsonpath must be 1..256 chars", ErrInvalidInput)
	}
	if !strings.HasPrefix(expr, "$") {
		return SafeJSONPath{}, fmt.Errorf("%w: jsonpath must start with '$'", ErrInvalidInput)
	}
	if strings.Contains(expr, "..") || strings.ContainsAny(expr, "?()@;,") {
		return SafeJSONPath{}, fmt.Errorf("%w: forbidden jsonpath construct in %q", ErrInvalidInput, expr)
	}

	var segs []pathSegment
	i := 1
	for i < len(expr) {
		switch expr[i] {
		case '.':
			i++
			start := i
			for i < len(expr) && expr[i] != '.' && expr[i] != '[' {
				i++
			}
			key := expr[start:i]
			if !safeFieldSegRe.MatchString(key) {
				return SafeJSONPath{}, fmt.Errorf("%w: invalid jsonpath key %q", ErrInvalidInput, key)
			}
			segs = append(segs, pathSegment{key: key, index: -1})
		case '[':
			end := strings.IndexByte(expr[i:], ']')
			if end < 2 {
				return SafeJSONPath{}, fmt.Errorf("%w: unclosed or empty bracket in jsonpath %q", ErrInvalidInput, expr)
			}
			inner := expr[i+1 : i+end]
			if inner == "*" {
				segs = append(segs, pathSegment{index: -1, wildcard: true})
			} else {
				idx, err := strconv.Atoi(inner)
				if err != nil || idx < 0 || idx > 10000 {
					return SafeJSONPath{}, fmt.Errorf("%w: invalid array index %q in jsonpath", ErrInvalidInput, inner)
				}
				segs = append(segs, pathSegment{index: idx})
			}
			i += end + 1
		default:
			return SafeJSONPath{}, fmt.Errorf("%w: unexpected token in jsonpath %q", ErrInvalidInput, expr)
		}
		if len(segs) > 16 {
			return SafeJSONPath{}, fmt.Errorf("%w: jsonpath exceeds maximum depth of 16", ErrInvalidInput)
		}
	}
	return SafeJSONPath{raw: expr, segments: segs}, nil
}

// Extract evaluates the parsed JSONPath against root and returns all matched values.
func (p SafeJSONPath) Extract(root any) []any {
	cur := []any{root}
	for _, seg := range p.segments {
		var next []any
		for _, node := range cur {
			switch {
			case seg.key != "":
				m, ok := node.(map[string]any)
				if !ok {
					continue
				}
				if v, exists := m[seg.key]; exists {
					next = append(next, v)
				}
			case seg.wildcard:
				arr, ok := node.([]any)
				if !ok {
					continue
				}
				next = append(next, arr...)
			case seg.index >= 0:
				arr, ok := node.([]any)
				if !ok || seg.index >= len(arr) {
					continue
				}
				next = append(next, arr[seg.index])
			}
		}
		cur = next
		if len(cur) == 0 {
			break
		}
	}
	return cur
}

// ExtractOne returns the first matched value, or nil if absent.
func (p SafeJSONPath) ExtractOne(root any) any {
	vals := p.Extract(root)
	if len(vals) == 0 {
		return nil
	}
	return vals[0]
}
