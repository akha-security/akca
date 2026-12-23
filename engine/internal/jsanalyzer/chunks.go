package jsanalyzer

import (
	"net/http"
	"regexp"
	"strings"
)

const maxBundlerChunks = 80

var (
	reWebpackPublicPath = regexp.MustCompile(`(?:__webpack_require__|[A-Za-z_$][A-Za-z0-9_$]{0,12})\.p\s*=\s*["']([^"'\s]+)["']`)

	// Webpack double map: prefix + (({0:"admin",...}[e]||e)) + "." + ({0:"abc123",...}[e]) + ".chunk.js"
	reWebpackDoubleMap = regexp.MustCompile(`(?:["']([a-zA-Z0-9_./-]*)["']\s*\+\s*)?\(\s*\{([^{}]+)\}\s*\[\s*[A-Za-z_$][\w$]*\s*\](?:\s*\|\|\s*[A-Za-z_$][\w$]*)?\s*\)\s*\+\s*["']([^"']{0,24})["']\s*\+\s*\{([^{}]+)\}\s*\[\s*[A-Za-z_$][\w$]*\s*\]\s*\+\s*["']([^"']*\.m?js)["']`)

	// Webpack single map with optional prefix: "static/chunks/" + ({0:"abc123",...}[e]||e) + ".chunk.js"
	reWebpackSingleMap = regexp.MustCompile(`(?:["']([a-zA-Z0-9_./-]*)["']\s*\+\s*)?\(?\s*\{([^{}]+)\}\s*\[\s*[A-Za-z_$][\w$]*\s*\](?:\s*\|\|\s*[A-Za-z_$][\w$]*)?\s*\)?\s*\+\s*["']([^"']*\.m?js)["']`)

	// Webpack id + "." + {0:"abc123",...}[e] + ".js"
	reWebpackIDHashMap = regexp.MustCompile(`(?:["']([a-zA-Z0-9_./-]*)["']\s*\+\s*)?[A-Za-z_$][\w$]*\s*\+\s*["']([._-])["']\s*\+\s*\{([^{}]+)\}\s*\[\s*[A-Za-z_$][\w$]*\s*\]\s*\+\s*["']([^"']*\.m?js)["']`)

	// Direct chunk path map: {0:"static/chunks/admin.js", 1:"static/js/settings.chunk.js"}[e]
	reWebpackDirectMap = regexp.MustCompile(`\{([^{}]+)\}\s*\[\s*[A-Za-z_$][\w$]*\s*\]`)

	// Key-value pairs inside JS object literal chunk maps.
	reChunkMapEntry = regexp.MustCompile(`(?:["']([a-zA-Z0-9_./-]+)["']|([0-9]+|[a-zA-Z_$][a-zA-Z0-9_$]*))\s*:\s*["']([a-zA-Z0-9_./-]{2,120})["']`)

	// Vite preload dependency arrays: __vite__mapDeps=(...) => ... ["assets/Admin-a1b2c3.js", ...]
	reViteMapDeps = regexp.MustCompile(`(?s)(?:__vite__mapDeps|vite:preloadError)[\s\S]{0,600}?\[([^\[\]]+)\]`)

	// Quoted string inside Vite preload array or static chunk reference.
	reQuotedJSPath = regexp.MustCompile(`["']([^"'\s]+\.m?js)["']`)

	// Next.js / Webpack static chunk paths anywhere in runtime bundles.
	reStaticChunkPath = regexp.MustCompile(`["']((?:/)?(?:_next/)?static/(?:chunks|js)/[a-zA-Z0-9_./-]+\.m?js)["']`)

	reHexHash = regexp.MustCompile(`^[0-9a-fA-F]{6,32}$`)
)

// ExtractBundlerChunks parses Webpack 4/5 chunk hash maps, Vite preload maps,
// and static chunk references so lazy-loaded SPA chunks are queued for
// recursive JS analysis.
func ExtractBundlerChunks(jsURL, content string) []ExtractedEndpoint {
	var out []ExtractedEndpoint
	seen := map[string]struct{}{}

	publicPath := detectWebpackPublicPath(content)

	addChunk := func(raw, source, why string) {
		if len(out) >= maxBundlerChunks {
			return
		}
		raw = strings.TrimSpace(raw)
		if raw == "" || isExcludedChunkPath(raw) {
			return
		}
		lower := strings.ToLower(strings.SplitN(raw, "?", 2)[0])
		if !strings.HasSuffix(lower, ".js") && !strings.HasSuffix(lower, ".mjs") {
			return
		}
		resolved := resolveChunkWithPublicPath(jsURL, publicPath, raw, source)
		if resolved == "" {
			return
		}
		if _, dup := seen[resolved]; dup {
			return
		}
		seen[resolved] = struct{}{}
		out = append(out, ExtractedEndpoint{
			URL:        resolved,
			Method:     http.MethodGet,
			Source:     source,
			Extraction: "heuristic",
			Confidence: 0.85,
			Why:        why,
		})
	}

	// 1. Webpack double map: prefix + (names[e]||e) + sep + hashes[e] + suffix
	doubleMapRanges := [][2]int{}
	for _, loc := range reWebpackDoubleMap.FindAllStringSubmatchIndex(content, -1) {
		doubleMapRanges = append(doubleMapRanges, [2]int{loc[0], loc[1]})
		prefix := submatch(content, loc, 1)
		nameMapRaw := submatch(content, loc, 2)
		sep := submatch(content, loc, 3)
		hashMapRaw := submatch(content, loc, 4)
		suffix := submatch(content, loc, 5)
		if !isLikelyChunkSuffix(suffix) {
			continue
		}
		names := parseChunkMapEntries(nameMapRaw)
		hashes := parseChunkMapEntries(hashMapRaw)
		if len(hashes) == 0 {
			continue
		}
		for id, hash := range hashes {
			if !isPlausibleChunkHash(hash) {
				continue
			}
			name := id
			if mapped, ok := names[id]; ok && mapped != "" {
				name = mapped
			}
			addChunk(prefix+name+sep+hash+suffix, "chunk", "webpack chunk map")
		}
	}

	// 2. Webpack id + sep + hashMap[e] + suffix
	for _, loc := range reWebpackIDHashMap.FindAllStringSubmatchIndex(content, -1) {
		if overlapsRanges(loc[0], loc[1], doubleMapRanges) {
			continue
		}
		prefix := submatch(content, loc, 1)
		sep := submatch(content, loc, 2)
		hashMapRaw := submatch(content, loc, 3)
		suffix := submatch(content, loc, 4)
		if !isLikelyChunkSuffix(suffix) {
			continue
		}
		hashes := parseChunkMapEntries(hashMapRaw)
		for id, hash := range hashes {
			if !isPlausibleChunkHash(hash) {
				continue
			}
			addChunk(prefix+id+sep+hash+suffix, "chunk", "webpack chunk map")
		}
	}

	// 3. Webpack single map: prefix + (map[e]||e) + suffix
	for _, loc := range reWebpackSingleMap.FindAllStringSubmatchIndex(content, -1) {
		if overlapsRanges(loc[0], loc[1], doubleMapRanges) {
			continue
		}
		prefix := submatch(content, loc, 1)
		mapRaw := submatch(content, loc, 2)
		suffix := submatch(content, loc, 3)
		if !isLikelyChunkSuffix(suffix) {
			continue
		}
		entries := parseChunkMapEntries(mapRaw)
		for _, val := range entries {
			if !isPlausibleChunkValue(val) {
				continue
			}
			addChunk(prefix+val+suffix, "chunk", "webpack chunk map")
		}
	}

	// 4. Direct chunk path maps: {0:"static/chunks/foo.js", ...}[e]
	for _, m := range reWebpackDirectMap.FindAllStringSubmatch(content, -1) {
		entries := parseChunkMapEntries(m[1])
		for _, val := range entries {
			lower := strings.ToLower(val)
			if (strings.HasSuffix(lower, ".js") || strings.HasSuffix(lower, ".mjs")) &&
				(strings.Contains(val, "/") || strings.HasSuffix(lower, ".chunk.js")) {
				addChunk(val, "chunk", "webpack chunk map")
			}
		}
	}

	// 5. Vite preload dependency arrays
	for _, m := range reViteMapDeps.FindAllStringSubmatch(content, -1) {
		for _, pm := range reQuotedJSPath.FindAllStringSubmatch(m[1], -1) {
			addChunk(pm[1], "vite_asset", "vite preload chunk map")
		}
	}

	// 6. Next.js / Webpack static chunk paths
	for _, m := range reStaticChunkPath.FindAllStringSubmatch(content, -1) {
		addChunk(m[1], "chunk", "static chunk reference")
	}

	return out
}

func detectWebpackPublicPath(content string) string {
	for _, m := range reWebpackPublicPath.FindAllStringSubmatch(content, -1) {
		p := strings.TrimSpace(m[1])
		if p == "" {
			continue
		}
		if strings.HasPrefix(p, "/") || strings.HasPrefix(p, "http://") || strings.HasPrefix(p, "https://") {
			if !strings.HasSuffix(p, "/") {
				p += "/"
			}
			return p
		}
	}
	return ""
}

func parseChunkMapEntries(raw string) map[string]string {
	entries := map[string]string{}
	for _, m := range reChunkMapEntry.FindAllStringSubmatch(raw, -1) {
		key := m[1]
		if key == "" {
			key = m[2]
		}
		val := strings.TrimSpace(m[3])
		if key == "" || val == "" {
			continue
		}
		entries[key] = val
		if len(entries) >= maxBundlerChunks {
			break
		}
	}
	return entries
}

func isLikelyChunkSuffix(suffix string) bool {
	lower := strings.ToLower(suffix)
	return strings.HasSuffix(lower, ".js") || strings.HasSuffix(lower, ".mjs")
}

func isPlausibleChunkHash(val string) bool {
	if reHexHash.MatchString(val) {
		return true
	}
	return len(val) >= 4 && len(val) <= 40 && !strings.Contains(val, "/") && !strings.Contains(val, " ")
}

func isPlausibleChunkValue(val string) bool {
	if len(val) < 2 || len(val) > 120 || strings.Contains(val, " ") {
		return false
	}
	lower := strings.ToLower(val)
	if strings.HasSuffix(lower, ".css") || strings.HasSuffix(lower, ".map") {
		return false
	}
	return true
}

func submatch(s string, loc []int, group int) string {
	if group < 0 || group*2+1 >= len(loc) {
		return ""
	}
	start, end := loc[group*2], loc[group*2+1]
	if start < 0 || end < start || end > len(s) {
		return ""
	}
	return s[start:end]
}

func overlapsRanges(start, end int, ranges [][2]int) bool {
	for _, r := range ranges {
		if start < r[1] && end > r[0] {
			return true
		}
	}
	return false
}

func isExcludedChunkPath(raw string) bool {
	lower := strings.ToLower(strings.TrimPrefix(strings.ReplaceAll(raw, "\\", "/"), "./"))
	for _, prefix := range []string{
		"node_modules/", "src/", "locales/", "locale/", "lang/", "languages/",
		"i18n/", "test/", "tests/",
	} {
		if strings.HasPrefix(lower, prefix) || strings.Contains(lower, "/"+prefix) {
			return true
		}
	}
	for _, excluded := range []string{"moment-", "i18n-", ".css"} {
		if strings.Contains(lower, excluded) {
			return true
		}
	}
	return false
}

func resolveChunkWithPublicPath(jsURL, publicPath, raw, source string) string {
	if strings.HasPrefix(raw, "http://") || strings.HasPrefix(raw, "https://") {
		return raw
	}
	if strings.HasPrefix(raw, "/") || strings.HasPrefix(raw, "./") || strings.HasPrefix(raw, "../") {
		resolved, err := resolveReference(jsURL, raw)
		if err == nil {
			return resolved
		}
		return raw
	}
	// Vite preload paths are relative to the app root, not Webpack's publicPath.
	if publicPath != "" && source != "vite_asset" && !strings.HasPrefix(raw, "static/chunks/") {
		joined := publicPath + strings.TrimPrefix(raw, "/")
		if resolved, err := resolveReference(jsURL, joined); err == nil {
			return resolved
		}
	}
	resolved, err := resolveReference(jsURL, raw)
	if err == nil {
		return resolved
	}
	return raw
}
