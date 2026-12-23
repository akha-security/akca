package shadowapi

import (
	"net/url"
	"path"
	"regexp"
	"sort"
	"strings"
)

// AdaptiveWordlist holds domain-specific vocabulary, candidate parameter names,
// and shadow API paths synthesized deterministically from observed target data.
type AdaptiveWordlist struct {
	Tokens          []string `json:"tokens"`
	CandidateParams []string `json:"candidate_params"`
	CandidatePaths  []string `json:"candidate_paths"`
}

var (
	reJSONKey    = regexp.MustCompile(`"([A-Za-z][A-Za-z0-9_]{2,27})"\s*:`)
	reHTMLAttr   = regexp.MustCompile(`(?i)\b(?:name|id|data-[a-z0-9_-]+)=["']([A-Za-z][A-Za-z0-9_-]{2,27})["']`)
	reJSIdent    = regexp.MustCompile(`(?:api|fetch|axios|route|endpoint|path)[^\n;]{0,60}?/([a-z][a-z0-9_-]{2,24})`)
	reHexLike    = regexp.MustCompile(`(?i)^[0-9a-f]{8,}$`)
	reVersionSeg = regexp.MustCompile(`(?i)^v[0-9]+$`)
	reAPIPrefix  = regexp.MustCompile(`(?i)^(/(?:api|internal|rest|graphql|rpc)(?:/v[0-9]+)?)`)
)

var vocabStopWords = map[string]struct{}{
	"http": {}, "https": {}, "www": {}, "com": {}, "net": {}, "org": {}, "test": {},
	"function": {}, "return": {}, "const": {}, "let": {}, "var": {}, "class": {},
	"style": {}, "script": {}, "div": {}, "span": {}, "body": {}, "head": {}, "html": {},
	"meta": {}, "link": {}, "title": {}, "button": {}, "input": {}, "form": {}, "label": {},
	"true": {}, "false": {}, "null": {}, "undefined": {}, "string": {}, "number": {},
	"object": {}, "array": {}, "boolean": {}, "default": {}, "export": {}, "import": {},
	"from": {}, "with": {}, "this": {}, "that": {}, "type": {}, "value": {}, "name": {},
	"data": {}, "error": {}, "message": {}, "status": {}, "code": {}, "success": {},
	"result": {}, "results": {}, "response": {}, "request": {}, "headers": {}, "header": {},
	"content": {}, "application": {}, "json": {}, "text": {}, "plain": {}, "utf": {},
	"width": {}, "height": {}, "color": {}, "margin": {}, "padding": {}, "border": {},
	"index": {}, "static": {}, "assets": {}, "images": {}, "img": {}, "css": {}, "fonts": {},
	"api": {}, "rest": {}, "graphql": {}, "public": {}, "click": {}, "submit": {},
	"method": {}, "length": {}, "items": {}, "item": {}, "next": {}, "prev": {},
	"page": {}, "size": {}, "limit": {}, "offset": {}, "sort": {}, "order": {},
}

func isNoiseToken(tok string) bool {
	if len(tok) < 3 || len(tok) > 28 {
		return true
	}
	if _, stop := vocabStopWords[tok]; stop {
		return true
	}
	if reHexLike.MatchString(tok) || reVersionSeg.MatchString(tok) {
		return true
	}
	hasAlpha := false
	for _, r := range tok {
		if r >= 'a' && r <= 'z' {
			hasAlpha = true
			break
		}
	}
	return !hasAlpha
}

func normalizeVocabToken(raw string) string {
	s := strings.ToLower(strings.TrimSpace(raw))
	s = strings.Trim(s, "_-./")
	if idx := strings.IndexAny(s, "._-"); idx > 0 {
		// Split camel/kebab suffixes cleanly while keeping simple snake_case
		if strings.Count(s, "_") == 1 {
			parts := strings.SplitN(s, "_", 2)
			if parts[1] == "id" || parts[1] == "uid" || parts[1] == "url" || parts[1] == "token" {
				s = parts[0]
			}
		}
	}
	s = strings.Trim(s, "_-")
	return s
}

// MineTargetVocabulary deterministically extracts domain-specific identifiers
// from observed response bodies (JS/JSON/HTML) and URLs, returning ranked
// candidate parameter names and shadow API paths.
func MineTargetVocabulary(bodies []string, urls []string, maxTokens int) AdaptiveWordlist {
	if maxTokens <= 0 {
		maxTokens = 40
	}
	if maxTokens > 100 {
		maxTokens = 100
	}

	freq := map[string]int{}
	add := func(raw string, weight int) {
		tok := normalizeVocabToken(raw)
		if isNoiseToken(tok) {
			return
		}
		freq[tok] += weight
	}

	prefixSet := map[string]struct{}{}
	for _, rawURL := range urls {
		parsed, err := url.Parse(strings.TrimSpace(rawURL))
		if err != nil {
			continue
		}
		cleaned := path.Clean("/" + strings.TrimPrefix(parsed.Path, "/"))
		if m := reAPIPrefix.FindStringSubmatch(cleaned); len(m) > 1 {
			prefixSet[strings.ToLower(m[1])] = struct{}{}
		}
		for _, seg := range strings.Split(cleaned, "/") {
			if seg == "" || numericSegment.MatchString(seg) || uuidSegment.MatchString(seg) || templateSegment.MatchString(seg) {
				continue
			}
			add(seg, 3)
		}
		for key := range parsed.Query() {
			add(key, 3)
		}
	}

	for _, body := range bodies {
		if len(body) > 256<<10 {
			body = body[:256<<10]
		}
		for _, m := range reJSONKey.FindAllStringSubmatch(body, 250) {
			add(m[1], 2)
		}
		for _, m := range reHTMLAttr.FindAllStringSubmatch(body, 150) {
			add(m[1], 2)
		}
		for _, m := range reJSIdent.FindAllStringSubmatch(body, 150) {
			add(m[1], 2)
		}
	}

	type kv struct {
		tok   string
		count int
	}
	ranked := make([]kv, 0, len(freq))
	for tok, c := range freq {
		ranked = append(ranked, kv{tok: tok, count: c})
	}
	sort.Slice(ranked, func(i, j int) bool {
		if ranked[i].count != ranked[j].count {
			return ranked[i].count > ranked[j].count
		}
		return ranked[i].tok < ranked[j].tok
	})
	if len(ranked) > maxTokens {
		ranked = ranked[:maxTokens]
	}

	tokens := make([]string, 0, len(ranked))
	for _, r := range ranked {
		tokens = append(tokens, r.tok)
	}

	// Synthesize candidate parameter names.
	const maxParams = 120
	paramSeen := map[string]struct{}{}
	var params []string
	addParam := func(p string) {
		if len(params) >= maxParams || p == "" {
			return
		}
		if _, exists := paramSeen[p]; exists {
			return
		}
		paramSeen[p] = struct{}{}
		params = append(params, p)
	}
	for _, tok := range tokens {
		addParam(tok + "_id")
		addParam(tok)
		addParam(tok + "_uid")
		addParam(tok + "_token")
		addParam("is_" + tok)
		if len(params) >= maxParams {
			break
		}
	}

	// Synthesize shadow API paths under observed API prefixes (fallback: /api/v1).
	prefixes := make([]string, 0, len(prefixSet))
	for p := range prefixSet {
		prefixes = append(prefixes, p)
	}
	sort.Strings(prefixes)
	if len(prefixes) == 0 {
		prefixes = []string{"/api/v1"}
	}
	if len(prefixes) > 3 {
		prefixes = prefixes[:3]
	}

	const maxPaths = 120
	pathSeen := map[string]struct{}{}
	var paths []string
	addPath := func(p string) {
		if len(paths) >= maxPaths {
			return
		}
		if _, exists := pathSeen[p]; exists {
			return
		}
		pathSeen[p] = struct{}{}
		paths = append(paths, p)
	}
	subActions := []string{"", "/export", "/admin", "/search", "/list", "/status"}
	for _, prefix := range prefixes {
		for _, tok := range tokens {
			for _, sub := range subActions {
				addPath(prefix + "/" + tok + sub)
				if len(paths) >= maxPaths {
					break
				}
			}
			if len(paths) >= maxPaths {
				break
			}
		}
		if len(paths) >= maxPaths {
			break
		}
	}

	return AdaptiveWordlist{
		Tokens:          tokens,
		CandidateParams: params,
		CandidatePaths:  paths,
	}
}
