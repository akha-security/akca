package params

import (
	"net/http"
	"net/url"
	"regexp"
	"sort"
	"strings"
	"unicode"

	"github.com/akha-security/akca/engine/internal/storage"
	"github.com/akha-security/akca/engine/internal/targeting"
	"github.com/akha-security/akca/engine/internal/urlutil"
)

type endpointSelectionStats struct {
	Inventory        int
	SkippedLowValue  int
	SkippedDuplicate int
	SkippedByLimit   int
}

// selectDiscoveryEndpoints keeps active guessing on request-shaped surfaces and
// collapses URL variants that differ only by parameter values or path IDs. The
// crawler may observe /page?id=1 and /page?id=2 as separate URLs, but probing the
// same hidden-name wordlist against both adds little coverage and multiplies the
// scan time.
func selectDiscoveryEndpoints(all []storage.DiscoveryEndpoint, limit int, overrides ...[]string) ([]storage.DiscoveryEndpoint, endpointSelectionStats) {
	var force []string
	if len(overrides) > 0 {
		force = overrides[0]
	}
	stats := endpointSelectionStats{Inventory: len(all)}
	// Visible input hints affect order, not eligibility: a queryless PHP/HTML
	// handler can accept hidden names even when its URL gives no indication.
	all = append([]storage.DiscoveryEndpoint(nil), all...)
	sort.SliceStable(all, func(i, j int) bool {
		return likelyParameterEndpoint(all[i]) && !likelyParameterEndpoint(all[j])
	})
	const maxQuerySubsetsPerRoute = 2
	eligible := make([]storage.DiscoveryEndpoint, 0, len(all))
	seenFamilies := make(map[string]struct{}, len(all))
	routeQuerySubsets := make(map[string]int, len(all))

	for _, endpoint := range all {
		forced := targeting.ForcedURL(endpoint.URL, force)
		if !discoverableResource(endpoint.URL, endpoint.Method, endpoint.RequestTemplate, forced) {
			stats.SkippedLowValue++
			continue
		}
		family := parameterEndpointFamily(endpoint)
		if _, exists := seenFamilies[family]; exists {
			stats.SkippedDuplicate++
			continue
		}
		seenFamilies[family] = struct{}{}
		if !forced {
			routeKey := parameterRouteBaseKey(endpoint)
			if routeQuerySubsets[routeKey] >= maxQuerySubsetsPerRoute {
				stats.SkippedDuplicate++
				continue
			}
			routeQuerySubsets[routeKey]++
		}
		eligible = append(eligible, endpoint)
	}
	if limit <= 0 || len(eligible) <= limit {
		return eligible, stats
	}
	selected := selectBalancedDiscoveryEndpoints(eligible, limit)
	stats.SkippedByLimit = len(eligible) - len(selected)
	return selected, stats
}

func selectBalancedDiscoveryEndpoints(all []storage.DiscoveryEndpoint, limit int) []storage.DiscoveryEndpoint {
	if limit <= 0 || len(all) <= limit {
		return all
	}
	byHost := make(map[string][]storage.DiscoveryEndpoint)
	hostOrder := make([]string, 0)
	for _, ep := range all {
		host := urlutil.CanonicalHost(ep.URL)
		if _, ok := byHost[host]; !ok {
			hostOrder = append(hostOrder, host)
		}
		byHost[host] = append(byHost[host], ep)
	}
	out := make([]storage.DiscoveryEndpoint, 0, limit)
	idx := make([]int, len(hostOrder))
	for len(out) < limit {
		added := false
		for i, host := range hostOrder {
			if idx[i] >= len(byHost[host]) {
				continue
			}
			out = append(out, byHost[host][idx[i]])
			idx[i]++
			added = true
			if len(out) >= limit {
				break
			}
		}
		if !added {
			break
		}
	}
	return out
}

func parameterRouteBaseKey(endpoint storage.DiscoveryEndpoint) string {
	method := strings.ToUpper(strings.TrimSpace(endpoint.Method))
	if method == "" {
		method = http.MethodGet
	}
	requestURL, _, _ := nativeRequest(endpoint.URL, method, endpoint.RequestTemplate)
	u, err := url.Parse(requestURL)
	if err != nil {
		return method + "|" + endpoint.URL
	}
	return method + "|" + strings.ToLower(u.Scheme) + "|" + urlutil.CanonicalHost(requestURL) + "|" + canonicalParameterPath(u.EscapedPath())
}

func likelyParameterEndpoint(endpoint storage.DiscoveryEndpoint) bool {
	method := strings.ToUpper(strings.TrimSpace(endpoint.Method))
	switch method {
	case http.MethodPost, http.MethodPut, http.MethodPatch:
		return true
	}
	if strings.TrimSpace(endpoint.RequestTemplate.Body) != "" {
		return true
	}
	requestURL, _, _ := nativeRequest(endpoint.URL, method, endpoint.RequestTemplate)
	u, err := url.Parse(requestURL)
	if err != nil {
		return false
	}
	if u.RawQuery != "" {
		return true
	}
	if u.Path == "" || u.Path == "/" {
		return responseLooksStructured(endpoint.RequestTemplate.ResponseHeaders)
	}
	if responseLooksStructured(endpoint.RequestTemplate.ResponseHeaders) {
		return true
	}
	for _, segment := range strings.FieldsFunc(strings.ToLower(u.Path), func(r rune) bool {
		return r == '/' || r == '-' || r == '_'
	}) {
		switch segment {
		case "api", "graphql", "rest", "rpc", "search", "query", "filter",
			"login", "signin", "auth", "oauth", "callback", "admin", "account",
			"profile", "user", "users", "cart", "checkout", "payment", "upload",
			"import", "export", "report", "redirect", "proxy", "fetch":
			return true
		}
		if len(segment) >= 2 && segment[0] == 'v' && allDigits(segment[1:]) {
			return true
		}
	}
	return false
}

func responseLooksStructured(headers map[string]string) bool {
	for name, value := range headers {
		if strings.EqualFold(name, "Content-Type") {
			value = strings.ToLower(value)
			return strings.Contains(value, "json") || strings.Contains(value, "graphql") || strings.Contains(value, "xml")
		}
	}
	return false
}

func parameterEndpointFamily(endpoint storage.DiscoveryEndpoint) string {
	method := strings.ToUpper(strings.TrimSpace(endpoint.Method))
	if method == "" {
		method = http.MethodGet
	}
	requestURL, _, _ := nativeRequest(endpoint.URL, method, endpoint.RequestTemplate)
	u, err := url.Parse(requestURL)
	if err != nil {
		return method + "|" + endpoint.URL
	}
	queryNames := make([]string, 0, len(u.Query()))
	for name := range u.Query() {
		queryNames = append(queryNames, name)
	}
	sort.Strings(queryNames)

	contentType := endpoint.RequestTemplate.ContentType
	if contentType == "" {
		contentType = headerValue(endpoint.RequestTemplate.Headers, "Content-Type")
	}
	bodyNames := ExtractFromTemplateBody(requestURL, method, contentType, endpoint.RequestTemplate.Body)
	bodyShape := make([]string, 0, len(bodyNames))
	for _, parameter := range bodyNames {
		bodyShape = append(bodyShape, parameter.Name+":"+string(parameter.Location))
	}
	sort.Strings(bodyShape)

	return strings.Join([]string{
		method,
		strings.ToLower(u.Scheme),
		strings.ToLower(u.Host),
		canonicalParameterPath(u.EscapedPath()),
		strings.Join(queryNames, ","),
		strings.Join(bodyShape, ","),
	}, "|")
}

func canonicalParameterPath(path string) string {
	trimmed := strings.TrimSpace(path)
	if trimmed != "/" {
		trimmed = strings.TrimRight(trimmed, "/")
	}
	if trimmed == "" {
		trimmed = "/"
	}
	parts := strings.Split(trimmed, "/")
	for i, part := range parts {
		if looksLikePathIdentifier(part) {
			parts[i] = ":id"
		}
	}
	return strings.Join(parts, "/")
}

var ulidPathRe = regexp.MustCompile(`(?i)^[0-9A-HJKMNP-TV-Z]{26}$`)

func looksLikePathIdentifier(value string) bool {
	if value == "" {
		return false
	}
	if allDigits(value) {
		return true
	}
	if ulidPathRe.MatchString(value) {
		return true
	}
	compact := strings.ReplaceAll(value, "-", "")
	if len(compact) < 16 || len(compact) > 128 {
		return false
	}
	for _, r := range compact {
		if !unicode.IsDigit(r) && (r < 'a' || r > 'f') && (r < 'A' || r > 'F') {
			return false
		}
	}
	return true
}

func allDigits(value string) bool {
	if value == "" {
		return false
	}
	for _, r := range value {
		if !unicode.IsDigit(r) {
			return false
		}
	}
	return true
}
