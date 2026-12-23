package params

import (
	"net/http"
	"net/url"
	"regexp"
	"sort"
	"strings"
)

// PrioritizedWordlist returns parameter names with endpoint-relevant names first.
func PrioritizedWordlist(endpointURL string) []string {
	base := Wordlist()
	pathStr := strings.ToLower(endpointURL)
	if u, err := url.Parse(endpointURL); err == nil {
		pathStr = strings.ToLower(u.Path)
	}
	segSet := make(map[string]bool)
	for _, seg := range strings.FieldsFunc(pathStr, func(r rune) bool {
		return r == '/' || r == '-' || r == '_' || r == '.'
	}) {
		if seg != "" {
			segSet[seg] = true
		}
	}
	hasAnySeg := func(names ...string) bool {
		for _, n := range names {
			if segSet[n] {
				return true
			}
		}
		return false
	}

	var front, rest []string
	seen := map[string]struct{}{}
	addFront := func(names ...string) {
		for _, n := range names {
			if _, ok := seen[n]; ok {
				continue
			}
			seen[n] = struct{}{}
			front = append(front, n)
		}
	}
	if hasAnySeg("checkout", "cart", "payment", "pay", "billing", "order", "orders") {
		addFront("amount", "price", "total", "quantity", "coupon", "discount", "currency", "order_id", "refund", "voucher")
	}
	if hasAnySeg("login", "signin", "auth", "oauth", "token", "sso") {
		addFront("username", "password", "email", "token", "redirect_uri", "client_id", "state", "code", "admin", "role")
	}
	if hasAnySeg("admin", "manage", "dashboard", "internal", "staff") {
		addFront("admin", "is_admin", "role", "roles", "sudo", "impersonate", "bypass", "debug", "dev_mode", "user_id")
	}
	if hasAnySeg("proxy", "fetch", "view", "render", "preview", "import", "webhook") {
		addFront("url", "dest", "destination", "target", "proxy", "feed", "remote", "load_url", "redirect", "site")
	}
	if hasAnySeg("cloud", "s3", "bucket", "storage") {
		addFront("bucket", "s3_bucket", "s3_key", "region", "account_id", "role_arn")
	}
	if hasAnySeg("upload", "file", "files", "download", "export", "attachment") {
		addFront("file", "filename", "filepath", "path", "upload", "name", "type", "template_path")
	}
	if hasAnySeg("search", "query", "find", "filter") {
		addFront("q", "query", "search", "term", "keyword", "filter", "sort", "order_by")
	}
	if hasAnySeg("graphql", "gql") {
		addFront("query", "variables", "operationName")
	}
	if hasAnySeg("api", "rest", "rpc", "trpc", "v1", "v2", "v3") {
		addFront("id", "user_id", "token", "limit", "offset", "page")
	}
	addFront("id", "q", "debug", "admin", "file", "url", "redirect", "token", "search", "page")
	for _, n := range base {
		if _, ok := seen[n]; ok {
			continue
		}
		seen[n] = struct{}{}
		rest = append(rest, n)
	}
	out := make([]string, 0, len(front)+len(rest))
	out = append(out, front...)
	out = append(out, rest...)
	return out
}

// DifferentialWordlist returns a compact probe list for active hidden-parameter discovery.
// The full Wordlist() remains available for passive extraction elsewhere.
func DifferentialWordlist(endpointURL string, maxItems int) []string {
	full := PrioritizedWordlist(endpointURL)
	if maxItems <= 0 || len(full) <= maxItems {
		return full
	}
	return full[:maxItems]
}

// DifferentialCandidates merges endpoint-local passive hints and a small set
// of already proven names with the built-in list, then applies the cap to the
// final list. Applying the cap last is important: the former implementation
// prepended every learned name after truncation and silently bypassed it.
var numericArrayIndexHintRe = regexp.MustCompile(`\.[0-9]+(?:\.|$)`)

func DifferentialCandidates(endpointURL string, hints []DiscoveredParameter, learned []string, known map[string]struct{}, maxItems int) []string {
	orderedHints := make([]DiscoveredParameter, 0, len(hints))
	for _, h := range hints {
		if numericArrayIndexHintRe.MatchString(h.Name) {
			continue
		}
		orderedHints = append(orderedHints, h)
	}
	sort.SliceStable(orderedHints, func(i, j int) bool { return orderedHints[i].Priority > orderedHints[j].Priority })
	seen := make(map[string]struct{}, len(known)+len(orderedHints)+len(learned))
	for name := range known {
		seen[strings.TrimSpace(name)] = struct{}{}
	}
	capacity := maxItems
	if capacity < 0 {
		capacity = 0
	}
	out := make([]string, 0, capacity)
	add := func(name string) bool {
		name = strings.TrimSpace(name)
		key := name
		if !validCandidateName(name) {
			return true
		}
		if _, exists := seen[key]; exists {
			return true
		}
		seen[key] = struct{}{}
		out = append(out, name)
		return maxItems <= 0 || len(out) < maxItems
	}
	base := PrioritizedWordlist(endpointURL)
	coreCount := 8
	if maxItems > 0 && coreCount > maxItems {
		coreCount = maxItems
	}
	if coreCount > len(base) {
		coreCount = len(base)
	}
	for _, name := range base[:coreCount] {
		if !add(name) {
			return out
		}
	}
	hintLimit := len(orderedHints)
	if maxItems > 0 {
		maxHintQuota := maxItems / 4
		if maxHintQuota < 1 {
			maxHintQuota = 1
		}
		if hintLimit > maxHintQuota {
			hintLimit = maxHintQuota
		}
	}
	for _, hint := range orderedHints[:hintLimit] {
		if !add(hint.Name) {
			return out
		}
	}
	for _, name := range learned {
		if !add(name) {
			return out
		}
	}
	for _, name := range base[coreCount:] {
		if !add(name) {
			return out
		}
	}
	return out
}

func primaryProbeMethod(method string) string {
	switch strings.ToUpper(method) {
	case http.MethodPost, http.MethodPut, http.MethodPatch, http.MethodDelete:
		return strings.ToUpper(method)
	default:
		return http.MethodGet
	}
}
