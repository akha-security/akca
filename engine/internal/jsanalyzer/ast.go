package jsanalyzer

import (
	"net/url"
	"regexp"
	"strings"
)

var stringLiteralRe = regexp.MustCompile(`"(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*'|` + "`(?:\\\\.|[^`\\\\])*`")

// ExtractASTLite walks JavaScript string literals and extracts URL-like values near API call keywords.
func ExtractASTLite(js string) []ExtractedEndpoint {
	var out []ExtractedEndpoint
	literals := stringLiteralRe.FindAllStringIndex(js, -1)
	for _, span := range literals {
		lit := js[span[0]:span[1]]
		unquoted := strings.Trim(lit, `"'`+"`")
		if !looksLikeEndpoint(unquoted) {
			continue
		}
		// A nearby word such as postMessage does not establish an HTTP method.
		// AnalyzeContent's call parser supplies the actual method and body.
		method, why := "GET", "ast string literal"
		conf := ScoreEndpoint(unquoted, "ast", method)
		out = append(out, ExtractedEndpoint{
			URL: unquoted, Method: method, Template: NormalizeTemplate(unquoted),
			Source: "ast_literal", Extraction: "ast", Confidence: conf, Why: why,
		})
	}
	return out
}

var (
	dateLikePathRe = regexp.MustCompile(`^\d{1,4}/\d{1,2}/\d{1,4}$`)
	mimePrefixes   = []string{
		"application/", "text/", "image/", "audio/", "video/", "font/", "multipart/",
	}
	allowedEndpointExts = []string{
		".js", ".mjs", ".cjs", ".json", ".php", ".asp", ".aspx", ".jsp",
	}
)

func looksLikeEndpoint(s string) bool {
	s = strings.TrimSpace(s)
	if len(s) < 2 || len(s) > 512 {
		return false
	}
	if strings.ContainsAny(s, " \t\r\n<>\"'\\") || strings.Contains(s, "</") || strings.Contains(s, "${") || strings.Contains(s, "{{") {
		return false
	}
	lower := strings.ToLower(strings.SplitN(strings.SplitN(s, "?", 2)[0], "#", 2)[0])
	if dateLikePathRe.MatchString(lower) {
		return false
	}
	for _, prefix := range mimePrefixes {
		if strings.HasPrefix(lower, prefix) {
			return false
		}
	}
	if strings.HasPrefix(lower, "http://") || strings.HasPrefix(lower, "https://") {
		u, err := url.Parse(s)
		return err == nil && u.Host != ""
	}
	if strings.HasPrefix(s, "//") {
		return false
	}
	if strings.HasPrefix(s, "/") || strings.HasPrefix(s, "./") || strings.HasPrefix(s, "../") {
		if strings.HasPrefix(s, "/^") || strings.HasSuffix(lower, "$/") {
			return false
		}
		_, err := url.Parse(s)
		return err == nil
	}
	if strings.Contains(lower, "/api/") || strings.HasPrefix(lower, "api/") || strings.Contains(lower, "graphql") {
		_, err := url.Parse(s)
		return err == nil
	}
	for _, ext := range allowedEndpointExts {
		if strings.HasSuffix(lower, ext) {
			_, err := url.Parse(s)
			return err == nil
		}
	}
	return false
}
