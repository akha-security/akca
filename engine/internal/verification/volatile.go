package verification

import (
	"encoding/json"
	"sort"
	"strings"
	"unicode/utf8"
)

const (
	maxVolatileSampleBytes = 512 * 1024
	maxVolatileJSONPaths   = 64
	maxVolatileLines       = 32
	maxJSONWalkDepth       = 32
	maxJSONPaths           = 2048
)

// VolatileMask stores endpoint-specific response fields or lines that were
// observed changing between identical baseline requests.
type VolatileMask struct {
	JSONPaths     []string `json:"json_paths,omitempty"`
	VolatileLines []string `json:"volatile_lines,omitempty"`
}

func (m VolatileMask) Empty() bool {
	return len(m.JSONPaths) == 0 && len(m.VolatileLines) == 0
}

// LearnVolatileMask inspects two or more responses captured from identical
// baseline requests and identifies per-endpoint fields or lines that vary
// naturally so downstream differential checks ignore benign dynamic noise.
func LearnVolatileMask(samples []string) VolatileMask {
	if len(samples) < 2 {
		return VolatileMask{}
	}
	normalized := make([]string, 0, len(samples))
	for _, s := range samples {
		if len(s) > maxVolatileSampleBytes {
			continue
		}
		normalized = append(normalized, NormalizeVolatileFields(s))
	}
	if len(normalized) < 2 {
		return VolatileMask{}
	}

	if mask, ok := learnJSONVolatilePaths(normalized); ok {
		return mask
	}
	return learnVolatileLines(normalized)
}

func learnJSONVolatilePaths(samples []string) (VolatileMask, bool) {
	parsed := make([]interface{}, 0, len(samples))
	for _, s := range samples {
		trimmed := strings.TrimSpace(s)
		if trimmed == "" || (trimmed[0] != '{' && trimmed[0] != '[') {
			return VolatileMask{}, false
		}
		var doc interface{}
		if err := json.Unmarshal([]byte(trimmed), &doc); err != nil {
			return VolatileMask{}, false
		}
		parsed = append(parsed, doc)
	}
	firstValues := make(map[string]map[string]struct{})
	count := 0
	collectJSONValuesByPath("", parsed[0], 0, &count, firstValues)
	volatile := make(map[string]struct{})
	for i := 1; i < len(parsed); i++ {
		nextValues := make(map[string]map[string]struct{})
		nextCount := 0
		collectJSONValuesByPath("", parsed[i], 0, &nextCount, nextValues)
		for path, vals := range firstValues {
			other, exists := nextValues[path]
			if !exists || !stringSetsEqual(vals, other) {
				volatile[path] = struct{}{}
			}
		}
		for path := range nextValues {
			if _, exists := firstValues[path]; !exists {
				volatile[path] = struct{}{}
			}
		}
	}
	if len(volatile) == 0 {
		return VolatileMask{}, true
	}
	paths := make([]string, 0, len(volatile))
	for p := range volatile {
		paths = append(paths, p)
	}
	sort.Strings(paths)
	if len(paths) > maxVolatileJSONPaths {
		paths = paths[:maxVolatileJSONPaths]
	}
	return VolatileMask{JSONPaths: paths}, true
}

func collectJSONValuesByPath(prefix string, v interface{}, depth int, count *int, out map[string]map[string]struct{}) {
	if depth >= maxJSONWalkDepth || *count >= maxJSONPaths {
		return
	}
	switch t := v.(type) {
	case map[string]interface{}:
		for k, val := range t {
			if *count >= maxJSONPaths {
				return
			}
			path := k
			if prefix != "" {
				path = prefix + "." + k
			}
			*count++
			collectJSONValuesByPath(path, val, depth+1, count, out)
		}
	case []interface{}:
		next := prefix + "[*]"
		for _, val := range t {
			if *count >= maxJSONPaths {
				return
			}
			collectJSONValuesByPath(next, val, depth+1, count, out)
		}
	default:
		if prefix == "" {
			return
		}
		raw, err := json.Marshal(t)
		if err != nil {
			return
		}
		if out[prefix] == nil {
			out[prefix] = make(map[string]struct{})
		}
		if len(out[prefix]) < 8 {
			out[prefix][string(raw)] = struct{}{}
		}
	}
}

func stringSetsEqual(a, b map[string]struct{}) bool {
	if len(a) != len(b) {
		return false
	}
	for k := range a {
		if _, ok := b[k]; !ok {
			return false
		}
	}
	return true
}

func learnVolatileLines(samples []string) VolatileMask {
	linesList := make([][]string, len(samples))
	for i, s := range samples {
		linesList[i] = strings.Split(s, "\n")
	}
	baseLines := linesList[0]
	seen := make(map[string]struct{})
	var sigs []string
	for i, line := range baseLines {
		trimmed := strings.TrimSpace(line)
		if len(trimmed) < 8 {
			continue
		}
		changed := false
		otherLine := ""
		for j := 1; j < len(linesList); j++ {
			if i >= len(linesList[j]) {
				changed = true
				break
			}
			cand := strings.TrimSpace(linesList[j][i])
			if cand != trimmed {
				changed = true
				otherLine = cand
				break
			}
		}
		if !changed || otherLine == "" {
			continue
		}
		sig := volatileLineSignature(trimmed, otherLine)
		if sig == "" {
			continue
		}
		if _, dup := seen[sig]; dup {
			continue
		}
		seen[sig] = struct{}{}
		sigs = append(sigs, sig)
		if len(sigs) >= maxVolatileLines {
			break
		}
	}
	sort.Strings(sigs)
	return VolatileMask{VolatileLines: sigs}
}

func isGenericAttrPrefix(p string) bool {
	lower := strings.ToLower(strings.TrimSpace(p))
	for _, attr := range []string{"class=", "style=", "href=", "src=", "id=", "type=", "name=", "data-"} {
		if strings.HasPrefix(lower, attr) || strings.Contains(lower, " "+attr) {
			return true
		}
	}
	return false
}

func isGenericHTMLTagPrefix(p string) bool {
	lower := strings.ToLower(strings.TrimSpace(p))
	if !strings.HasPrefix(lower, "<") {
		return false
	}
	if gt := strings.IndexByte(lower, '>'); gt >= 0 {
		after := strings.TrimSpace(lower[gt+1:])
		if idx := strings.IndexByte(after, ':'); idx >= 3 {
			return false
		}
	}
	for _, tag := range []string{"<div", "<span", "<p", "<li", "<tr", "<td", "<a ", "<section", "<article", "<main", "<form", "<input"} {
		if strings.HasPrefix(lower, tag) {
			return true
		}
	}
	return false
}

func volatileLineSignature(lineA, lineB string) string {
	for _, sep := range []string{":", "="} {
		if idx := strings.Index(lineA, sep); idx >= 3 && idx <= 48 && strings.HasPrefix(lineB, lineA[:idx+1]) {
			prefix := strings.TrimSpace(lineA[:idx+1])
			if isGenericAttrPrefix(prefix) || isGenericHTMLTagPrefix(prefix) {
				continue
			}
			return prefix
		}
	}
	minLen := len(lineA)
	if len(lineB) < minLen {
		minLen = len(lineB)
	}
	lcp := 0
	for lcp < minLen && lineA[lcp] == lineB[lcp] {
		lcp++
	}
	for lcp > 0 && !utf8.RuneStart(lineA[lcp]) {
		lcp--
	}
	if lcp < 12 {
		return ""
	}
	prefix := lineA[:lcp]
	if isGenericHTMLTagPrefix(prefix) || isGenericAttrPrefix(prefix) {
		return ""
	}
	return prefix
}

// ApplyVolatileMask applies global volatile normalization and, when available,
// scrubs endpoint-specific learned volatile JSON paths or text lines.
func ApplyVolatileMask(body string, mask *VolatileMask) string {
	if body == "" {
		return ""
	}
	if mask == nil || mask.Empty() {
		return NormalizeVolatileFields(body)
	}
	if len(mask.JSONPaths) > 0 && len(body) <= maxVolatileSampleBytes {
		trimmed := strings.TrimSpace(body)
		if trimmed != "" && (trimmed[0] == '{' || trimmed[0] == '[') {
			var doc interface{}
			if err := json.Unmarshal([]byte(trimmed), &doc); err == nil {
				pathSet := make(map[string]struct{}, len(mask.JSONPaths))
				for _, p := range mask.JSONPaths {
					pathSet[p] = struct{}{}
				}
				scrubbed := scrubJSONPaths("", doc, 0, pathSet)
				if raw, err := json.Marshal(scrubbed); err == nil {
					return NormalizeVolatileFields(string(raw))
				}
			}
		}
	}
	if len(mask.VolatileLines) > 0 {
		lines := strings.Split(body, "\n")
		changed := false
		for i, line := range lines {
			trimmed := strings.TrimSpace(line)
			if len(trimmed) < 8 {
				continue
			}
			for _, sig := range mask.VolatileLines {
				if strings.HasPrefix(trimmed, sig) {
					lines[i] = "__LEARNED_VOLATILE_LINE__"
					changed = true
					break
				}
			}
		}
		if changed {
			body = strings.Join(lines, "\n")
		}
	}
	return NormalizeVolatileFields(body)
}

func scrubJSONPaths(prefix string, v interface{}, depth int, mask map[string]struct{}) interface{} {
	if depth >= maxJSONWalkDepth {
		return v
	}
	switch t := v.(type) {
	case map[string]interface{}:
		for k, val := range t {
			path := k
			if prefix != "" {
				path = prefix + "." + k
			}
			if _, drop := mask[path]; drop {
				t[k] = "__LEARNED_VOLATILE__"
				continue
			}
			t[k] = scrubJSONPaths(path, val, depth+1, mask)
		}
		return t
	case []interface{}:
		next := prefix + "[*]"
		if _, drop := mask[next]; drop {
			out := make([]interface{}, len(t))
			for i := range out {
				out[i] = "__LEARNED_VOLATILE__"
			}
			return out
		}
		for i, val := range t {
			t[i] = scrubJSONPaths(next, val, depth+1, mask)
		}
		return t
	default:
		return v
	}
}
