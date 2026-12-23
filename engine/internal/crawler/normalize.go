package crawler

import (
	"html"
	"net/url"
	"regexp"
	"sort"
	"strings"
)

var (
	dynamicRoutePatterns = []*regexp.Regexp{
		regexp.MustCompile(`/:([a-zA-Z_][a-zA-Z0-9_]*)`),
		regexp.MustCompile(`/\{([a-zA-Z_][a-zA-Z0-9_]*)\}`),
		regexp.MustCompile(`/\[([a-zA-Z_][a-zA-Z0-9_]*)\]`),
	}
	reNumericPathSegment = regexp.MustCompile(`/\d+(/|$)`)
	reUUIDPathSegment    = regexp.MustCompile(`(?i)/[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}(/|$)`)
	reHexPathSegment     = regexp.MustCompile(`(?i)/[0-9a-f]{16,64}(/|$)`)
)

// NormalizeRESTPath collapses dynamic numerical IDs, UUIDs, and hashes into canonical RESTful path templates.
func NormalizeRESTPath(path string) string {
	r := reUUIDPathSegment.ReplaceAllString(path, "/{uuid}$1")
	r = reNumericPathSegment.ReplaceAllString(r, "/{id}$1")
	r = reHexPathSegment.ReplaceAllString(r, "/{hash}$1")
	return r
}

// NormalizeURL canonicalizes a URL for deduplication.
func NormalizeURL(raw string) (string, error) {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil {
		return "", err
	}
	if u.Scheme == "" {
		u.Scheme = "https"
	}
	u.Scheme = strings.ToLower(u.Scheme)
	u.Fragment = ""
	u.Host = strings.ToLower(u.Host)
	if (u.Scheme == "http" && strings.HasSuffix(u.Host, ":80")) ||
		(u.Scheme == "https" && strings.HasSuffix(u.Host, ":443")) {
		u.Host = u.Hostname()
		if strings.Contains(u.Host, ":") {
			u.Host = "[" + u.Host + "]"
		}
	}
	if u.Path == "" {
		u.Path = "/"
	}

	q := u.Query()
	if len(q) > 0 {
		keys := make([]string, 0, len(q))
		for k := range q {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		clean := url.Values{}
		for _, k := range keys {
			vals := q[k]
			for _, v := range vals {
				clean.Add(k, v)
			}
		}
		u.RawQuery = clean.Encode()
	}
	return u.String(), nil
}

var trackingQueryParams = map[string]struct{}{
	"utm_source":   {},
	"utm_medium":   {},
	"utm_campaign": {},
	"utm_term":     {},
	"utm_content":  {},
	"utm_id":       {},
	"fbclid":       {},
	"gclid":        {},
	"dclid":        {},
	"msclkid":      {},
	"yclid":        {},
	"mc_cid":       {},
	"mc_eid":       {},
	"_ga":          {},
	"_gl":          {},
	"_hsenc":       {},
	"_hsmi":        {},
	"ref_src":      {},
	"ref_url":      {},
	"replytocom":   {},
}

// crawlDedupeKey strips pure tracking/analytics query parameters from a
// normalized URL copy so tracking variants do not trigger duplicate crawls,
// while preserving real application parameters and exact URLs for replay.
func crawlDedupeKey(method, normalized string) string {
	u, err := url.Parse(normalized)
	if err != nil || u.RawQuery == "" {
		return dedupeKey(method, normalized)
	}
	q := u.Query()
	changed := false
	for k := range q {
		if _, drop := trackingQueryParams[strings.ToLower(k)]; drop {
			delete(q, k)
			changed = true
		}
	}
	if !changed {
		return dedupeKey(method, normalized)
	}
	if len(q) == 0 {
		u.RawQuery = ""
	} else {
		keys := make([]string, 0, len(q))
		for k := range q {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		clean := url.Values{}
		for _, k := range keys {
			for _, v := range q[k] {
				clean.Add(k, v)
			}
		}
		u.RawQuery = clean.Encode()
	}
	return dedupeKey(method, u.String())
}

// NormalizeRouteTemplate converts dynamic route patterns to a canonical /{name} form while preserving parameter names.
func NormalizeRouteTemplate(route string) string {
	r := route
	for _, re := range dynamicRoutePatterns {
		r = re.ReplaceAllString(r, "/{$1}")
	}
	r = strings.ReplaceAll(r, "//", "/")
	return r
}

// StructuralRouteFingerprint converts dynamic route patterns to a structural /:param form for clustering.
func StructuralRouteFingerprint(route string) string {
	r := route
	for _, re := range dynamicRoutePatterns {
		r = re.ReplaceAllString(r, "/:param")
	}
	r = strings.ReplaceAll(r, "//", "/")
	return r
}

// ResolveReference resolves a possibly relative URL against a base page URL.
func ResolveReference(baseURL, ref string) (string, error) {
	ref = strings.TrimSpace(ref)
	ref = html.UnescapeString(ref)
	ref = strings.Trim(ref, `"'`+" \t\r\n")
	if ref == "" || strings.HasPrefix(ref, "#") || strings.HasPrefix(strings.ToLower(ref), "javascript:") || strings.HasPrefix(strings.ToLower(ref), "mailto:") || strings.HasPrefix(strings.ToLower(ref), "tel:") || strings.HasPrefix(strings.ToLower(ref), "data:") {
		return "", nil
	}
	base, err := url.Parse(baseURL)
	if err != nil {
		return "", err
	}
	rel, err := url.Parse(ref)
	if err != nil {
		return "", err
	}
	return base.ResolveReference(rel).String(), nil
}

func dedupeKey(method, normalized string) string {
	return strings.ToUpper(method) + " " + normalized
}
