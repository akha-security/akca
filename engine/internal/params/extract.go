package params

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"encoding/xml"
	"io"
	"mime"
	"mime/multipart"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"github.com/akha-security/akca/engine/internal/reflection"
)

// volatileHeaders change on every response regardless of request input (dates,
// request IDs, cache validators, CDN trace IDs). Including them in the response
// fingerprint made every probe look "different" from the baseline, which flooded
// parameter discovery with false positives and starved the real parameters.
var volatileHeaders = map[string]struct{}{
	"date": {}, "set-cookie": {}, "age": {}, "expires": {},
	"last-modified": {}, "etag": {}, "keep-alive": {}, "connection": {},
	"content-length": {}, "content-security-policy": {}, "content-security-policy-report-only": {},
	"server-timing": {}, "x-ratelimit-limit": {}, "x-ratelimit-remaining": {}, "x-ratelimit-reset": {},
	"ratelimit-limit": {}, "ratelimit-remaining": {}, "ratelimit-reset": {},
	"x-request-id": {}, "x-requestid": {}, "request-id": {}, "x-correlation-id": {},
	"x-trace-id": {}, "x-amzn-trace-id": {}, "traceparent": {}, "tracestate": {},
	"cf-ray": {}, "cf-cache-status": {}, "x-amz-cf-id": {}, "x-amz-request-id": {},
	"x-vercel-id": {}, "x-fastly-request-id": {}, "x-varnish": {}, "x-cache-hits": {},
	"x-runtime": {}, "x-response-time": {}, "x-envoy-upstream-service-time": {},
	"report-to": {}, "nel": {}, "x-served-by": {}, "x-cache": {}, "x-timer": {}, "via": {},
	"x-nonce": {}, "x-csrf-token": {},
}

var (
	reInputName        = regexp.MustCompile(`(?i)<input[^>]+name=["']([^"']+)["']`)
	reInputID          = regexp.MustCompile(`(?i)<input[^>]+id=["']([^"']+)["']`)
	reHidden           = regexp.MustCompile(`(?i)<input[^>]+type=["']hidden["'][^>]+name=["']([^"']+)["']`)
	reHiddenRev        = regexp.MustCompile(`(?i)<input[^>]+name=["']([^"']+)["'][^>]+type=["']hidden["']`)
	reSelectName       = regexp.MustCompile(`(?i)<select[^>]+name=["']([^"']+)["']`)
	reTextareaName     = regexp.MustCompile(`(?i)<textarea[^>]+name=["']([^"']+)["']`)
	reButtonName       = regexp.MustCompile(`(?i)<button[^>]+name=["']([^"']+)["']`)
	reDataAttr         = regexp.MustCompile(`(?i)\sdata-([a-z0-9_-]+)=`)
	reOAuthParam       = regexp.MustCompile(`(?i)(code|state|redirect_uri|client_id|scope)=`)
	reGraphQLVar       = regexp.MustCompile(`(?i)"variables"\s*:\s*\{([^}]+)\}`)
	reJSParam          = regexp.MustCompile(`(?i)(?:params|query|data)\s*:\s*\{([^}]{1,500})\}`)
	reURLSearchParamJS = regexp.MustCompile(`(?i)(?:searchParams|URLSearchParams[^;\n]*)\.(?:get|has|set|append)\(\s*["']([^"']+)["']`)
	reRouterQueryJS    = regexp.MustCompile(`(?i)router\.query\.([A-Za-z_][A-Za-z0-9_]*)`)
	reStateBlob        = regexp.MustCompile(`(?i)__INITIAL_STATE__|window\.__STATE__|__PRELOADED_STATE__`)
)

// ExtractPassive discovers parameters from response content without active probing.
func ExtractPassive(endpointURL, method, contentType, body string, headers map[string]string) []DiscoveredParameter {
	var out []DiscoveredParameter
	add := func(name string, loc Location, priority int, source string) {
		name = strings.TrimSpace(name)
		if !validCandidateName(name) {
			return
		}
		out = append(out, DiscoveredParameter{
			Name: name, Location: loc, Priority: priority, Confidence: 0.85,
			Source: source, EndpointURL: endpointURL, EndpointMethod: method,
		})
	}

	// Parameters that literally appear in the discovered URL's query string are
	// real, attacker-controllable inputs — give them the highest priority so they
	// are never crowded out of the (limited) reflection/module budget by
	// speculative wordlist or path guesses.
	if u := parseQueryParams(endpointURL); len(u) > 0 {
		for k := range u {
			add(k, LocationQuery, 96, "url_query")
		}
	}

	// HTML controls are useful hidden-parameter candidates, but they are not
	// parameters of the page currently being viewed. The crawler separately
	// parses <form action=...> and stores a request template on the real target
	// endpoint. Keeping these as hints avoids attaching a site-wide search form
	// to every crawled article/product page.
	for _, m := range reInputName.FindAllStringSubmatch(body, -1) {
		add(m[1], LocationForm, 75, "html_form_hint")
	}
	for _, m := range reSelectName.FindAllStringSubmatch(body, -1) {
		add(m[1], LocationForm, 75, "html_form_hint")
	}
	for _, m := range reTextareaName.FindAllStringSubmatch(body, -1) {
		add(m[1], LocationForm, 75, "html_form_hint")
	}
	for _, m := range reButtonName.FindAllStringSubmatch(body, -1) {
		add(m[1], LocationForm, 70, "html_form_hint")
	}
	for _, m := range reHidden.FindAllStringSubmatch(body, -1) {
		add(m[1], LocationHidden, 80, "html_form_hint")
	}
	for _, m := range reHiddenRev.FindAllStringSubmatch(body, -1) {
		add(m[1], LocationHidden, 80, "html_form_hint")
	}
	for _, m := range reInputID.FindAllStringSubmatch(body, -1) {
		add(m[1], LocationHTMLAttr, 60, "html_id_hint")
	}
	for _, m := range reDataAttr.FindAllStringSubmatch(body, -1) {
		add("data-"+m[1], LocationDataAttr, 65, "html_data_hint")
	}

	ct := strings.ToLower(contentType)
	trimmed := strings.TrimSpace(body)
	lowerTrim := strings.ToLower(trimmed)
	if strings.Contains(ct, "json") || strings.HasPrefix(trimmed, "{") {
		for k := range extractJSONKeys(body, true) {
			add(k, LocationJSON, 75, "response_json_hint")
		}
	}
	// Only treat the body as XML for genuine XML responses. HTML documents also
	// start with "<" but parsing them as XML turned every tag (html, body, h1…)
	// into a bogus "parameter".
	looksHTML := strings.Contains(ct, "html") ||
		strings.HasPrefix(lowerTrim, "<!doctype html") || strings.HasPrefix(lowerTrim, "<html")
	if strings.Contains(ct, "xml") || (strings.HasPrefix(trimmed, "<") && !looksHTML) {
		for k := range extractXMLKeys(body) {
			add(k, LocationXML, 70, "response_xml_hint")
		}
	}
	if strings.Contains(ct, "multipart") {
		for k := range extractMultipartNames(body) {
			add(k, LocationMultipart, 70, "response_multipart_hint")
		}
	}

	for k := range headers {
		if isInterestingHeader(k) {
			add(k, LocationHeader, 55, "request_header_hint")
		}
	}
	// Universal header injection surfaces — backends and proxies often parse these.
	for _, h := range []string{"User-Agent", "Referer", "X-Forwarded-For", "X-Forwarded-Host", "X-Original-URL", "X-Custom-IP-Authorization"} {
		add(h, LocationHeader, 72, "synthetic_header")
	}

	if reGraphQLVar.MatchString(body) {
		add("variables", LocationGraphQL, 85, "graphql_hint")
	}
	if strings.Contains(strings.ToLower(endpointURL), "callback") || reOAuthParam.MatchString(endpointURL) {
		for _, p := range []string{"code", "state", "redirect_uri", "client_id", "scope"} {
			add(p, LocationOAuth, 80, "oauth_hint")
		}
	}
	if strings.HasPrefix(strings.ToLower(endpointURL), "ws://") || strings.HasPrefix(strings.ToLower(endpointURL), "wss://") {
		add("message", LocationWebSocket, 70, "websocket_hint")
	}
	for _, m := range reJSParam.FindAllStringSubmatch(body, -1) {
		for _, part := range strings.Split(m[1], ",") {
			kv := strings.Split(strings.TrimSpace(part), ":")
			if len(kv) > 0 {
				key := strings.Trim(kv[0], `"' `)
				add(key, LocationJSBuilder, 72, "js_builder_hint")
			}
		}
	}
	for _, m := range reURLSearchParamJS.FindAllStringSubmatch(body, -1) {
		add(m[1], LocationJSBuilder, 82, "js_builder_hint")
	}
	for _, m := range reRouterQueryJS.FindAllStringSubmatch(body, -1) {
		add(m[1], LocationJSBuilder, 82, "js_builder_hint")
	}
	if reStateBlob.MatchString(body) {
		add("__state__", LocationStateBlob, 68, "state_blob_hint")
	}

	if seg := extractPathParamHints(endpointURL); seg != "" {
		add(seg, LocationPath, 78, "path_hint")
	}
	return out
}

// confirmedPassiveParameter is intentionally strict. Response fields, DOM ids,
// data attributes and synthetic headers may seed active Arjun-style probing,
// but they are not accepted request parameters until differential proof exists.
func confirmedPassiveParameter(p DiscoveredParameter) bool {
	return p.Source == "url_query"
}

func activeCandidateHint(p DiscoveredParameter) bool {
	switch p.Source {
	case "html_form_hint", "response_json_hint", "response_xml_hint", "response_multipart_hint",
		"graphql_hint", "js_builder_hint":
		return true
	default:
		return false
	}
}

func validCandidateName(name string) bool {
	if name == "" || len(name) > 96 {
		return false
	}
	for _, r := range name {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9':
		case r == '_', r == '-', r == '.', r == '[', r == ']', r == '@':
		default:
			return false
		}
	}
	return true
}

func parseQueryParams(rawURL string) map[string]struct{} {
	out := map[string]struct{}{}
	u, err := url.Parse(rawURL)
	if err != nil {
		return out
	}
	for name := range u.Query() {
		if name = strings.TrimSpace(name); validCandidateName(name) {
			out[name] = struct{}{}
		}
	}
	return out
}

func extractJSONKeys(body string, includeContainers bool) map[string]struct{} {
	out := map[string]struct{}{}
	var data interface{}
	if json.Unmarshal([]byte(body), &data) != nil {
		return out
	}
	collectJSONPaths(data, "", out, includeContainers)
	return out
}

func collectJSONPaths(value interface{}, prefix string, out map[string]struct{}, includeContainers bool) {
	if includeContainers && prefix != "" {
		out[prefix] = struct{}{}
	}
	switch node := value.(type) {
	case map[string]interface{}:
		for key, child := range node {
			path := key
			if prefix != "" {
				path = prefix + "." + key
			}
			collectJSONPaths(child, path, out, includeContainers)
		}
	case []interface{}:
		for i, child := range node {
			path := strconv.Itoa(i)
			if prefix != "" {
				path = prefix + "." + path
			}
			collectJSONPaths(child, path, out, includeContainers)
			if includeContainers && prefix != "" {
				collectJSONPaths(child, prefix, out, true)
			}
			if i >= 2 {
				break
			}
		}
	default:
		if prefix != "" {
			out[prefix] = struct{}{}
		}
	}
}

func extractXMLKeys(body string) map[string]struct{} {
	out := map[string]struct{}{}
	decoder := xml.NewDecoder(strings.NewReader(body))
	var stack []string
	var children []bool
	for {
		tok, err := decoder.Token()
		if err == io.EOF {
			return out
		}
		if err != nil {
			return map[string]struct{}{}
		}
		switch element := tok.(type) {
		case xml.StartElement:
			if len(children) > 0 {
				children[len(children)-1] = true
			}
			stack = append(stack, element.Name.Local)
			children = append(children, false)
			for _, attr := range element.Attr {
				if attr.Name.Space != "xmlns" && attr.Name.Local != "xmlns" {
					out[strings.Join(stack, ".")+"@"+attr.Name.Local] = struct{}{}
				}
			}
		case xml.EndElement:
			if len(stack) > 0 {
				if !children[len(children)-1] {
					out[strings.Join(stack, ".")] = struct{}{}
				}
				stack = stack[:len(stack)-1]
				children = children[:len(children)-1]
			}
		}
	}
}

func extractMultipartNames(body string) map[string]struct{} {
	out := map[string]struct{}{}
	re := regexp.MustCompile(`(?i)name="([^"]+)"`)
	for _, m := range re.FindAllStringSubmatch(body, -1) {
		out[m[1]] = struct{}{}
	}
	return out
}

func isInterestingHeader(name string) bool {
	switch strings.ToLower(name) {
	case "x-api-key", "x-auth-token", "authorization", "cookie", "x-csrf-token", "x-requested-with",
		"user-agent", "referer", "x-forwarded-for", "x-forwarded-host", "x-original-url":
		return true
	default:
		return false
	}
}

func extractPathParamHints(rawURL string) string {
	// Inspect only the URL path. The previous version scanned the whole raw URL,
	// so a host/port that begins with a digit (e.g. 127.0.0.1:8899) produced a
	// spurious "path_segment" parameter on every single endpoint.
	u, err := url.Parse(rawURL)
	if err != nil {
		return ""
	}
	for _, p := range strings.Split(u.Path, "/") {
		if len(p) > 0 && p[0] >= '0' && p[0] <= '9' {
			return "path_segment"
		}
	}
	return ""
}

func Fingerprint(status int, body string, durationMs int64, headers map[string]string) ResponseFingerprint {
	return FingerprintWithVolatile(status, body, durationMs, headers, nil)
}

// FingerprintWithVolatile computes a ResponseFingerprint ignoring both built-in
// volatile headers and per-endpoint dynamic headers observed across baseline retries.
func FingerprintWithVolatile(status int, body string, durationMs int64, headers map[string]string, extraVolatile map[string]struct{}) ResponseFingerprint {
	keys := make([]string, 0, len(headers))
	for k := range headers {
		lk := strings.ToLower(strings.TrimSpace(k))
		if _, vol := volatileHeaders[lk]; vol {
			continue
		}
		if _, vol := extraVolatile[lk]; vol {
			continue
		}
		keys = append(keys, k)
	}
	return fingerprintWithBodyHash(status, body, durationMs, headers, keys)
}

func fingerprintWithBodyHash(status int, body string, durationMs int64, headers map[string]string, keys []string) ResponseFingerprint {
	h := sha256.Sum256([]byte(body))
	sort.Strings(keys)
	var hb strings.Builder
	for _, k := range keys {
		hb.WriteString(strings.ToLower(k))
		hb.WriteByte(':')
		hb.WriteString(headers[k])
		hb.WriteByte('\n')
	}
	hh := sha256.Sum256([]byte(hb.String()))
	return ResponseFingerprint{
		StatusCode: status,
		BodyLength: len(body),
		BodyHash:   hex.EncodeToString(h[:]),
		DurationMs: durationMs,
		HeaderHash: hex.EncodeToString(hh[:]),
	}
}

type dynamicMaskSet struct {
	extraHeaders  map[string]struct{}
	volatileLines map[string]struct{}
	active        bool
}

var (
	reDynamicUUID  = regexp.MustCompile(`(?i)[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}`)
	reDynamicISO   = regexp.MustCompile(`\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?`)
	reDynamicHex16 = regexp.MustCompile(`\b[0-9a-fA-F]{16,}\b`)
	reDynamicCSRF  = regexp.MustCompile(`(?i)(<input[^>]+name=["'][^"']*(?:csrf|xsrf|nonce|_token)[^"']*["'][^>]+value=["'])[^"']*`)
)

func learnDynamicMasks(body1, body2 string, h1, h2 map[string]string) dynamicMaskSet {
	m := dynamicMaskSet{
		extraHeaders:  make(map[string]struct{}),
		volatileLines: make(map[string]struct{}),
	}
	lowerH1 := make(map[string]string, len(h1))
	for k, v := range h1 {
		lowerH1[strings.ToLower(strings.TrimSpace(k))] = v
	}
	lowerH2 := make(map[string]string, len(h2))
	for k, v := range h2 {
		lowerH2[strings.ToLower(strings.TrimSpace(k))] = v
	}
	for k, v1 := range lowerH1 {
		if v2, ok := lowerH2[k]; !ok || v1 != v2 {
			m.extraHeaders[k] = struct{}{}
			m.active = true
		}
	}
	for k := range lowerH2 {
		if _, ok := lowerH1[k]; !ok {
			m.extraHeaders[k] = struct{}{}
			m.active = true
		}
	}
	if body1 == body2 {
		return m
	}
	m.active = true
	lines1 := strings.Split(body1, "\n")
	lines2 := strings.Split(body2, "\n")
	maxLines := len(lines1)
	if len(lines2) < maxLines {
		maxLines = len(lines2)
	}
	for i := 0; i < maxLines && len(m.volatileLines) < 200; i++ {
		if lines1[i] != lines2[i] {
			m.volatileLines[strings.TrimSpace(lines1[i])] = struct{}{}
			m.volatileLines[strings.TrimSpace(lines2[i])] = struct{}{}
		}
	}
	return m
}

func maskDynamicBody(body string, m dynamicMaskSet) string {
	if !m.active {
		return body
	}
	if len(m.volatileLines) > 0 {
		lines := strings.Split(body, "\n")
		kept := make([]string, 0, len(lines))
		for _, line := range lines {
			if _, drop := m.volatileLines[strings.TrimSpace(line)]; !drop {
				kept = append(kept, line)
			}
		}
		body = strings.Join(kept, "\n")
	}
	body = reDynamicCSRF.ReplaceAllString(body, "${1}__CSRF__")
	body = reDynamicUUID.ReplaceAllString(body, "__UUID__")
	body = reDynamicISO.ReplaceAllString(body, "__TS__")
	body = reDynamicHex16.ReplaceAllString(body, "__HEX__")
	return body
}

// Differs reports whether a probe response meaningfully differs from the
// baseline for parameter-discovery purposes. It deliberately ignores response
// timing (network jitter is not evidence of a parameter) and relies on status
// code, body, and the volatile-filtered header signature.
func Differs(a, b ResponseFingerprint) bool {
	if a.StatusCode != b.StatusCode {
		return true
	}
	lenDiff := abs(a.BodyLength - b.BodyLength)
	if lenDiff > 64 {
		return true
	}
	if a.BodyHash != b.BodyHash && a.BodyLength < 256 && lenDiff > 0 {
		return true
	}
	if a.HeaderHash != b.HeaderHash {
		return true
	}
	return false
}

func abs(x int) int {
	if x < 0 {
		return -x
	}
	return x
}

// ExtractFromTemplateBody recognizes only the captured request's native format.
func ExtractFromTemplateBody(endpointURL, method, contentType, body string) []DiscoveredParameter {
	if strings.TrimSpace(body) == "" {
		return nil
	}
	location := nativeBodyLocation(contentType, body)
	names := map[string]struct{}{}
	switch location {
	case LocationJSON:
		names = extractJSONKeys(body, false)
	case LocationXML:
		names = extractXMLKeys(body)
	case LocationGraphQLQuery:
		for _, name := range reflection.GraphQLParameterNames(body) {
			names[name] = struct{}{}
		}
	case LocationMultipart:
		_, parameters, err := mime.ParseMediaType(contentType)
		if err != nil || parameters["boundary"] == "" {
			return nil
		}
		reader := multipart.NewReader(strings.NewReader(body), parameters["boundary"])
		for {
			part, err := reader.NextPart()
			if err == io.EOF {
				break
			}
			if err != nil {
				return nil
			}
			if name := part.FormName(); name != "" {
				names[name] = struct{}{}
			}
			if err := part.Close(); err != nil {
				return nil
			}
		}
	case LocationForm:
		parsed, err := url.ParseQuery(body)
		if err != nil {
			return nil
		}
		for name := range parsed {
			names[name] = struct{}{}
		}
	default:
		return nil
	}
	ordered := make([]string, 0, len(names))
	for name := range names {
		if validCandidateName(name) {
			ordered = append(ordered, name)
		}
	}
	sort.Strings(ordered)
	out := make([]DiscoveredParameter, 0, len(ordered))
	for _, name := range ordered {
		out = append(out, DiscoveredParameter{
			Name: name, Location: location, Priority: 95, Confidence: 0.98,
			Source: "form_template", EndpointURL: endpointURL, EndpointMethod: method,
		})
	}
	return out
}
