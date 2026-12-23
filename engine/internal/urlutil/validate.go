package urlutil

import (
	"net"
	"net/url"
	"regexp"
	"strings"
)

const MaxURLLength = 2048

// HasPathTemplate identifies JS/router placeholders that need real values
// before a request can validate the endpoint. Keep them in discovery inventory.
func HasPathTemplate(rawURL string) bool {
	u, err := url.Parse(rawURL)
	if err != nil {
		return false
	}
	if strings.ContainsAny(u.Path, "{}[]") {
		return true
	}
	for _, segment := range strings.Split(u.Path, "/") {
		if len(segment) > 1 && segment[0] == ':' {
			return true
		}
	}
	return false
}

var (
	embeddedSchemeRe = regexp.MustCompile(`(?i)(?:^|/)(?:https?://|%68%74%74%70|%48%54%54%50)`)
	templateTokenRe  = regexp.MustCompile(`[{][{]|[:]\w+[/)]|\$\{`)
	badHostRe        = regexp.MustCompile(`[\s"'<>\\]|%22|%3[Aa]%2[Ff]%2[Ff]`)
)

// IsPlausibleEndpointURL rejects javascript/data links, embedded URLs, templates, semantic garbage, and malformed hosts.
func IsPlausibleEndpointURL(raw string) bool {
	raw = strings.TrimSpace(raw)
	if raw == "" || len(raw) > MaxURLLength {
		return false
	}
	lower := strings.ToLower(raw)
	for _, prefix := range []string{"javascript:", "data:", "blob:", "mailto:", "tel:", "vbscript:"} {
		if strings.HasPrefix(lower, prefix) {
			return false
		}
	}
	u, err := url.Parse(raw)
	if err != nil {
		return false
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "http" && scheme != "https" {
		return false
	}
	host := u.Hostname()
	if host == "" || badHostRe.MatchString(host) {
		return false
	}
	if embeddedSchemeRe.MatchString(u.Path) {
		return false
	}
	pathQuery := u.Path + "?" + u.RawQuery
	if templateTokenRe.MatchString(pathQuery) {
		return false
	}
	if strings.Count(u.Path, "/") > 64 {
		return false
	}

	lowerPath := strings.ToLower(u.Path)
	// JS string extraction can accidentally capture an entire minified
	// expression. Inspect the decoded path, including URL-encoded operators;
	// punctuation in query values and valid matrix/OData paths stays valid.
	for _, fragment := range []string{"&&", "||", "=>", "function(", "function (", ".exports)", ".exports=", ".exports,", "){", ";return "} {
		if strings.Contains(lowerPath, fragment) {
			return false
		}
	}
	// Reject semantic noise and JS artifacts
	for _, noise := range []string{
		"/undefined", "/null", "/nan", "/[object object]",
		"/dd/mm/yyyy", "/mm/dd/yyyy", "/yyyy/mm/dd",
		"/node_modules/", "/bower_components/",
	} {
		if strings.Contains(lowerPath, noise) {
			return false
		}
	}

	for _, vals := range u.Query() {
		for _, v := range vals {
			if !isPlausibleQueryURLValue(v) {
				return false
			}
		}
	}
	return true
}

func isPlausibleQueryURLValue(v string) bool {
	vl := strings.ToLower(strings.TrimSpace(v))
	if !strings.Contains(v, "://") && !strings.Contains(vl, "%3a%2f%2f") && !strings.Contains(vl, "http%3") {
		return true
	}
	candidate := strings.TrimSpace(v)
	if strings.Contains(vl, "%3a%2f%2f") || strings.Contains(vl, "http%3") {
		unescaped, err := url.QueryUnescape(candidate)
		if err != nil {
			return false
		}
		candidate = strings.TrimSpace(unescaped)
	}
	lower := strings.ToLower(candidate)
	if !strings.HasPrefix(lower, "http://") && !strings.HasPrefix(lower, "https://") {
		return false
	}
	parsed, err := url.Parse(candidate)
	if err != nil {
		return false
	}
	scheme := strings.ToLower(parsed.Scheme)
	if scheme != "http" && scheme != "https" {
		return false
	}
	host := parsed.Hostname()
	if host == "" || strings.HasSuffix(host, ".") || badHostRe.MatchString(host) {
		return false
	}
	return true
}

// CanonicalHost normalizes a URL or host[:port] into a lowercase host identifier,
// stripping default ports (:80 for HTTP, :443 for HTTPS) while preserving
// non-default ports and wrapping bare IPv6 addresses cleanly.
func CanonicalHost(raw string) string {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return ""
	}
	hadScheme := strings.Contains(trimmed, "://")
	toParse := trimmed
	if !hadScheme {
		toParse = "https://" + trimmed
	}
	u, err := url.Parse(toParse)
	if err != nil {
		return ""
	}
	hostname := strings.ToLower(strings.TrimSpace(u.Hostname()))
	if hostname == "" {
		return ""
	}
	scheme := strings.ToLower(u.Scheme)
	port := strings.TrimSpace(u.Port())
	if port != "" {
		if (scheme == "http" && port == "80") || (scheme == "https" && port == "443") || (!hadScheme && (port == "80" || port == "443")) {
			port = ""
		}
	}
	if port != "" {
		return net.JoinHostPort(hostname, port)
	}
	if strings.Contains(hostname, ":") {
		return "[" + hostname + "]"
	}
	return hostname
}
