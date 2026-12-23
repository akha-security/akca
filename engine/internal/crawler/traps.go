package crawler

import (
	"net/url"
	pathpkg "path"
	"regexp"
	"sort"
	"strings"
)

const (
	maxQueryLength            = 2048
	maxQueryParameters        = 64
	maxValuesPerQueryKey      = 16
	maxQueryValueLength       = 2048
	maxRouteQueryVariants     = 32
	maxPathSegments           = 12
	maxPathQueryVariants      = 48
	maxPathQueryHardCap       = 96
	maxPathPatternVariants    = 16
	maxSiblingLeavesPerPrefix = 24
	maxRootSlugVariants       = 24
)

var trapPatterns = []*regexp.Regexp{
	regexp.MustCompile(`(?i)/(?:calendar|archive|archives|events|schedule|diary)/\d{4}/\d{1,2}`),
	regexp.MustCompile(`(?i)/users?/:\w+/\d{5,}`),
}

// routeQueryVariant separates route identity from query values so the crawler
// can recognize combinatorial growth over time without treating a parameter
// name (for example category) as a trap by itself.
func routeQueryVariant(rawURL, method string) (route, variant string) {
	u, err := url.Parse(rawURL)
	if err != nil {
		return "", ""
	}
	query := u.Query()
	if len(query) == 0 {
		return "", ""
	}
	keys := make([]string, 0, len(query))
	for key := range query {
		keys = append(keys, strings.ToLower(strings.TrimSuffix(key, "[]")))
	}
	sort.Strings(keys)
	u.RawQuery, u.Fragment = "", ""
	return strings.ToUpper(method) + " " + u.String() + "?" + strings.Join(keys, "&"), query.Encode()
}

// routeBasePathAndKeys returns the method-prefixed base path (without query or
// fragment) and the deduplicated sorted lowercase query parameter names.
func routeBasePathAndKeys(rawURL, method string) (basePath string, keys []string) {
	u, err := url.Parse(rawURL)
	if err != nil {
		return "", nil
	}
	query := u.Query()
	if len(query) == 0 {
		u.RawQuery, u.Fragment = "", ""
		return strings.ToUpper(method) + " " + u.String(), nil
	}
	seen := make(map[string]struct{}, len(query))
	keys = make([]string, 0, len(query))
	for key := range query {
		k := strings.ToLower(strings.TrimSuffix(key, "[]"))
		if _, ok := seen[k]; ok {
			continue
		}
		seen[k] = struct{}{}
		keys = append(keys, k)
	}
	sort.Strings(keys)
	u.RawQuery, u.Fragment = "", ""
	return strings.ToUpper(method) + " " + u.String(), keys
}

// pathFamilyKey maps a URL to a structural route-family bucket and its sample
// limit so dynamic IDs, sibling leaf pages, and multi-word slug archives do not
// consume the crawl budget on small sites.
func pathFamilyKey(rawURL, method string) (family string, limit int, ok bool) {
	u, err := url.Parse(rawURL)
	if err != nil || u.Scheme == "" || u.Host == "" {
		return "", 0, false
	}
	originPath := strings.ToUpper(method) + " " + strings.ToLower(u.Scheme) + "://" + strings.ToLower(u.Host)
	normPath := NormalizeRESTPath(u.Path)
	if normPath != u.Path {
		return originPath + normPath, maxPathPatternVariants, true
	}
	var segs []string
	for _, s := range strings.Split(u.Path, "/") {
		if s != "" {
			segs = append(segs, s)
		}
	}
	if len(segs) >= 2 {
		parent := "/" + strings.Join(segs[:len(segs)-1], "/")
		ext := strings.ToLower(pathpkg.Ext(segs[len(segs)-1]))
		return originPath + parent + "/{leaf}" + ext, maxSiblingLeavesPerPrefix, true
	}
	if len(segs) == 1 && strings.Count(segs[0], "-") >= 2 {
		ext := strings.ToLower(pathpkg.Ext(segs[0]))
		return originPath + "/{slug}" + ext, maxRootSlugVariants, true
	}
	return "", 0, false
}

// hasPathTrap detects excessive path depth, repeated segments, and consecutive
// multi-segment cycles caused by broken relative links or rewrite loops.
func hasPathTrap(rawPath string) bool {
	var segs []string
	for _, s := range strings.Split(rawPath, "/") {
		s = strings.ToLower(strings.TrimSpace(s))
		if s != "" {
			segs = append(segs, s)
		}
	}
	if len(segs) > maxPathSegments {
		return true
	}
	counts := make(map[string]int, len(segs))
	for i, s := range segs {
		counts[s]++
		if counts[s] >= 3 {
			return true
		}
		if i > 0 && s == segs[i-1] && len(s) >= 2 {
			return true
		}
		if i >= 3 && segs[i-3] == segs[i-1] && segs[i-2] == segs[i] {
			return true
		}
		if i >= 5 && segs[i-5] == segs[i-2] && segs[i-4] == segs[i-1] && segs[i-3] == segs[i] {
			return true
		}
	}
	return false
}

var paginationParameters = map[string]struct{}{
	"cursor": {},
	"offset": {},
	"p":      {},
	"page":   {},
	"start":  {},
}

// IsCrawlerTrap detects structurally unbounded URLs. Ordinary business
// parameters such as category, filter and sort are intentionally accepted:
// their names alone are not evidence of combinatorial crawler growth.
func IsCrawlerTrap(rawURL string) bool {
	u, err := url.Parse(rawURL)
	if err != nil {
		return true
	}
	if hasPathTrap(u.Path) {
		return true
	}
	// Apply a bound before parsing the query. Apart from being a strong trap
	// signal, an ever-growing query string can otherwise cause a large
	// allocation for every discovered URL.
	if len(u.RawQuery) > maxQueryLength {
		return true
	}
	pathQuery := u.Path + "?" + u.RawQuery
	for _, re := range trapPatterns {
		if re.MatchString(pathQuery) {
			return true
		}
	}
	params, err := url.ParseQuery(u.RawQuery)
	if err != nil {
		return true
	}
	if len(params) > maxQueryParameters {
		return true
	}
	totalValues := 0
	seen := make(map[string]int, len(params))
	for k, vals := range params {
		key := strings.ToLower(strings.TrimSuffix(k, "[]"))
		seen[key] += len(vals)
		totalValues += len(vals)
		if _, pagination := paginationParameters[key]; pagination && seen[key] > 1 {
			return true
		}
		if seen[key] > maxValuesPerQueryKey {
			return true
		}
		for _, v := range vals {
			if len(v) > maxQueryValueLength {
				return true
			}
		}
	}
	if totalValues > maxQueryParameters {
		return true
	}
	return false
}
