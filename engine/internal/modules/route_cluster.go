package modules

import (
	"net/url"
	"path"
	"regexp"
	"sort"
	"strings"
)

var (
	routeDigitsRE = regexp.MustCompile(`^\d+$`)
	routeUUIDRE   = regexp.MustCompile(`(?i)^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)
	routeHexRE    = regexp.MustCompile(`(?i)^[0-9a-f]{16,}$`)
	routeDateRE   = regexp.MustCompile(`^\d{4}-\d{2}-\d{2}$`)
)

// StructuralRouteTemplate normalizes dynamic path segments (IDs, UUIDs, hashes,
// dates, dynamic slugs) and query values into a deterministic route signature.
func StructuralRouteTemplate(method, rawURL string) string {
	m := strings.ToUpper(strings.TrimSpace(method))
	if m == "" {
		m = "GET"
	}
	u, err := url.Parse(strings.TrimSpace(rawURL))
	if err != nil || u.Scheme == "" || u.Host == "" {
		return m + " " + strings.TrimSpace(rawURL)
	}
	u.Fragment = ""
	u.Scheme = strings.ToLower(u.Scheme)
	u.Host = strings.ToLower(u.Host)

	segments := strings.Split(u.Path, "/")
	for i, seg := range segments {
		if seg == "" {
			continue
		}
		segments[i] = normalizeRouteSegment(seg)
	}
	normPath := strings.Join(segments, "/")
	if normPath == "" {
		normPath = "/"
	}
	base := m + " " + u.Scheme + "://" + u.Host + normPath
	if u.RawQuery == "" {
		return base
	}
	q := u.Query()
	if len(q) == 0 {
		return base
	}
	keys := make([]string, 0, len(q))
	for k := range q {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return base + "?" + strings.Join(keys, "&")
}

func normalizeRouteSegment(seg string) string {
	switch {
	case routeDigitsRE.MatchString(seg):
		return "{id}"
	case routeUUIDRE.MatchString(seg):
		return "{uuid}"
	case routeHexRE.MatchString(seg):
		return "{hex}"
	case routeDateRE.MatchString(seg):
		return "{date}"
	case isDynamicRouteSlug(seg):
		return "{slug}"
	default:
		return seg
	}
}

func isDynamicRouteSlug(seg string) bool {
	if ext := path.Ext(seg); ext != "" && len(ext) <= 6 {
		return false
	}
	lower := strings.ToLower(seg)
	for _, prefix := range []string{"oauth", "auth", "api", "s3", "http"} {
		if strings.HasPrefix(lower, prefix) {
			return false
		}
	}
	if len(lower) >= 2 && lower[0] == 'v' && lower[1] >= '0' && lower[1] <= '9' {
		return false
	}
	hasLetter, hasDigit := false, false
	sepCount := 0
	for i := 0; i < len(seg); i++ {
		c := seg[i]
		switch {
		case (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z'):
			hasLetter = true
		case c >= '0' && c <= '9':
			hasDigit = true
		case c == '-' || c == '_':
			sepCount++
		}
	}
	if sepCount >= 2 && hasDigit && hasLetter {
		return true
	}
	if sepCount >= 1 && len(seg) >= 12 && hasDigit && hasLetter {
		return true
	}
	return len(seg) >= 20 && hasLetter && hasDigit
}

func routeClusteringExcluded(module string) bool {
	switch strings.ToLower(strings.TrimSpace(module)) {
	case "idor", "tenant_isolation", "bfla", "broken_auth", "route_auth_bypass":
		return true
	default:
		return false
	}
}

// ClusterRouteTargets collapses redundant targets that share the same
// structural route template, parameter, and injection location, keeping the
// top maxPerCluster representatives ordered deterministically.
func ClusterRouteTargets(module string, targets []ScanTarget, maxPerCluster int) ([]ScanTarget, int) {
	if maxPerCluster <= 0 || len(targets) <= 6 || routeClusteringExcluded(module) {
		return targets, 0
	}
	type indexedTarget struct {
		idx   int
		score int
		t     ScanTarget
	}
	groups := make(map[string][]indexedTarget)
	var order []string
	for i, t := range targets {
		key := StructuralRouteTemplate(t.Method, t.EndpointURL) + "|" +
			strings.ToLower(strings.TrimSpace(t.Parameter)) + "|" +
			strings.ToLower(strings.TrimSpace(t.Location))
		if _, exists := groups[key]; !exists {
			order = append(order, key)
		}
		score := t.Priority * 10
		if t.ObservedComplete {
			score += 5
		}
		if t.ObservedResponse != nil {
			score += 2
		}
		groups[key] = append(groups[key], indexedTarget{idx: i, score: score, t: t})
	}

	keepIndices := make(map[int]struct{}, len(targets))
	collapsed := 0
	for _, key := range order {
		items := groups[key]
		if len(items) <= maxPerCluster {
			for _, it := range items {
				keepIndices[it.idx] = struct{}{}
			}
			continue
		}
		sort.SliceStable(items, func(i, j int) bool {
			if items[i].score != items[j].score {
				return items[i].score > items[j].score
			}
			return items[i].idx < items[j].idx
		})
		for _, it := range items[:maxPerCluster] {
			keepIndices[it.idx] = struct{}{}
		}
		collapsed += len(items) - maxPerCluster
	}
	if collapsed == 0 {
		return targets, 0
	}
	kept := make([]ScanTarget, 0, len(keepIndices))
	for i, t := range targets {
		if _, ok := keepIndices[i]; ok {
			kept = append(kept, t)
		}
	}
	return kept, collapsed
}
