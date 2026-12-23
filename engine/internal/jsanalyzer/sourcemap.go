package jsanalyzer

import (
	"encoding/base64"
	"encoding/json"
	"net/http"
	"path"
	"regexp"
	"strings"
)

const (
	sourceMapTailBytes     = 8 * 1024
	maxInlineSourceMapSize = 4 * 1024 * 1024
	maxSourceMapJSONBytes  = 8 * 1024 * 1024
	maxSourceMapFiles      = 80
	maxSourceMapFileBytes  = 256 * 1024
	maxSourceMapTotalBytes = 2 * 1024 * 1024
)

var (
	reSourceMapComment = regexp.MustCompile(`(?m)//[#@]\s*sourceMappingURL=(\S+)`)
	reSourceMapLine    = regexp.MustCompile(`(?i)sourceMappingURL=([^\s"'` + "`" + `)]+)`)
	reNextPagesAPI     = regexp.MustCompile(`(?:^|/)(?:src/)?pages/(api/.+)\.(?:[jt]sx?|mjs)$`)
	reNextAppAPI       = regexp.MustCompile(`(?:^|/)(?:src/)?app/(api/.+)/route\.(?:[jt]sx?|mjs)$`)
	reBracketParam     = regexp.MustCompile(`\[(?:\.\.\.)?([a-zA-Z_][a-zA-Z0-9_]*)\]`)
)

// SourceContentEntry holds one filtered first-party source file extracted from
// an exposed JavaScript sourcemap.
type SourceContentEntry struct {
	Name    string
	Content string
}

// ParsedSourceMap holds the decoded metadata and first-party source contents
// from a v3 JavaScript sourcemap.
type ParsedSourceMap struct {
	Version        int
	Sources        []string
	Contents       []SourceContentEntry
	RouteEndpoints []ExtractedEndpoint
}

func DetectSourceMaps(jsURL, js string) []SourceMapRef {
	var out []SourceMapRef
	seen := map[string]struct{}{}
	for _, re := range []*regexp.Regexp{reSourceMapComment, reSourceMapLine} {
		for _, m := range re.FindAllStringSubmatch(js, -1) {
			if len(m) < 2 {
				continue
			}
			ref := strings.TrimSpace(m[1])
			if ref == "" {
				continue
			}
			if _, ok := seen[ref]; ok {
				continue
			}
			seen[ref] = struct{}{}
			out = append(out, SourceMapRef{
				URL: ref, FromFile: jsURL, Exposed: false, Confidence: 0.5,
			})
		}
	}
	return out
}

// DetectSourceMapsWithContext extends DetectSourceMaps by scanning the trailing
// 8 KiB of oversized bundles and checking SourceMap / X-SourceMap headers.
func DetectSourceMapsWithContext(jsURL, content, fullBody string, headers map[string]string) []SourceMapRef {
	refs := DetectSourceMaps(jsURL, content)
	seen := make(map[string]struct{}, len(refs))
	for _, r := range refs {
		seen[r.URL] = struct{}{}
	}
	add := func(raw string, conf float64) {
		raw = strings.TrimSpace(raw)
		if raw == "" {
			return
		}
		if _, ok := seen[raw]; ok {
			return
		}
		seen[raw] = struct{}{}
		refs = append(refs, SourceMapRef{
			URL: raw, FromFile: jsURL, Exposed: false, Confidence: conf,
		})
	}
	if len(fullBody) > len(content) {
		tailStart := len(fullBody) - sourceMapTailBytes
		if tailStart < 0 {
			tailStart = 0
		}
		for _, r := range DetectSourceMaps(jsURL, fullBody[tailStart:]) {
			add(r.URL, r.Confidence)
		}
	}
	for k, v := range headers {
		if strings.EqualFold(k, "SourceMap") || strings.EqualFold(k, "X-SourceMap") {
			add(v, 0.7)
		}
	}
	return refs
}

// DecodeInlineSourceMap decodes a base64 data:application/json sourcemap URI.
func DecodeInlineSourceMap(refURL string) (string, bool) {
	lower := strings.ToLower(strings.TrimSpace(refURL))
	if !strings.HasPrefix(lower, "data:application/json") {
		return "", false
	}
	comma := strings.IndexByte(refURL, ',')
	if comma < 0 {
		return "", false
	}
	meta := strings.ToLower(refURL[:comma])
	if !strings.Contains(meta, ";base64") {
		return "", false
	}
	payload := strings.TrimSpace(refURL[comma+1:])
	if len(payload) == 0 || len(payload) > (maxInlineSourceMapSize*4/3)+64 {
		return "", false
	}
	decoded, err := base64.StdEncoding.DecodeString(payload)
	if err != nil {
		decoded, err = base64.RawStdEncoding.DecodeString(payload)
		if err != nil {
			return "", false
		}
	}
	if len(decoded) == 0 || len(decoded) > maxInlineSourceMapSize {
		return "", false
	}
	return string(decoded), true
}

// ParseSourceMap parses a v3 sourcemap JSON document, filters to first-party
// application files, enforces size caps, and extracts explicit framework API
// route conventions (pages/api/*, app/api/*/route.*).
func ParseSourceMap(rawJSON string) (*ParsedSourceMap, bool) {
	if len(rawJSON) == 0 || len(rawJSON) > maxSourceMapJSONBytes {
		return nil, false
	}
	var doc struct {
		Version        int               `json:"version"`
		Sources        []string          `json:"sources"`
		SourcesContent []json.RawMessage `json:"sourcesContent"`
	}
	if err := json.Unmarshal([]byte(rawJSON), &doc); err != nil {
		return nil, false
	}
	if doc.Version <= 0 || (len(doc.Sources) == 0 && len(doc.SourcesContent) == 0) {
		return nil, false
	}
	parsed := &ParsedSourceMap{
		Version: doc.Version,
		Sources: doc.Sources,
	}
	seenRoutes := map[string]struct{}{}
	totalBytes := 0
	for i, src := range doc.Sources {
		if !isAppOwnedSource(src) {
			continue
		}
		if route, ok := extractFrameworkAPIRoute(src); ok {
			if _, dup := seenRoutes[route]; !dup {
				seenRoutes[route] = struct{}{}
				parsed.RouteEndpoints = append(parsed.RouteEndpoints, ExtractedEndpoint{
					URL:        route,
					Method:     http.MethodGet,
					Template:   NormalizeTemplate(route),
					Source:     "sourcemap_route",
					Extraction: "heuristic",
					Confidence: 0.85,
					Why:        "framework API route (from sourcemap)",
				})
			}
		}
		if i < len(doc.SourcesContent) && len(parsed.Contents) < maxSourceMapFiles && totalBytes < maxSourceMapTotalBytes {
			var text string
			if err := json.Unmarshal(doc.SourcesContent[i], &text); err != nil || text == "" {
				continue
			}
			if len(text) > maxSourceMapFileBytes {
				text = text[:maxSourceMapFileBytes]
			}
			if totalBytes+len(text) > maxSourceMapTotalBytes {
				remaining := maxSourceMapTotalBytes - totalBytes
				if remaining <= 0 {
					continue
				}
				text = text[:remaining]
			}
			totalBytes += len(text)
			parsed.Contents = append(parsed.Contents, SourceContentEntry{Name: src, Content: text})
		}
	}
	return parsed, true
}

func isAppOwnedSource(src string) bool {
	s := strings.ToLower(strings.TrimSpace(strings.ReplaceAll(src, "\\", "/")))
	if s == "" || s == "<anonymous>" {
		return false
	}
	for _, skip := range []string{
		"node_modules/", "webpack/runtime", "webpack/bootstrap", "external ",
		"vite/preload-helper", "vite/modulepreload-polyfill", "webpack://_n_e/webpack",
	} {
		if strings.Contains(s, skip) {
			return false
		}
	}
	switch strings.ToLower(path.Ext(s)) {
	case ".css", ".scss", ".less", ".sass", ".svg", ".json", ".png", ".jpg", ".gif", ".woff", ".woff2":
		return false
	}
	return true
}

func extractFrameworkAPIRoute(src string) (string, bool) {
	clean := strings.ReplaceAll(strings.TrimSpace(src), "\\", "/")
	clean = strings.TrimPrefix(clean, "webpack://")
	clean = strings.TrimPrefix(clean, "file://")
	var rel string
	if m := reNextPagesAPI.FindStringSubmatch(clean); len(m) > 1 {
		rel = m[1]
	} else if m := reNextAppAPI.FindStringSubmatch(clean); len(m) > 1 {
		rel = m[1]
	} else {
		return "", false
	}
	rel = strings.TrimSuffix(rel, "/index")
	rel = reBracketParam.ReplaceAllString(rel, "{$1}")
	for _, skip := range []string{"_app", "_error", "_document"} {
		if strings.Contains(rel, "/"+skip) || strings.HasPrefix(rel, skip) {
			return "", false
		}
	}
	return "/" + strings.TrimPrefix(rel, "/"), true
}
