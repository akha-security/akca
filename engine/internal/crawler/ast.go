package crawler

import (
	"encoding/json"
	"net/url"
	"regexp"
	"strconv"
	"strings"
)

var (
	reTemplateInterpolation = regexp.MustCompile(`\$\{([^}]*)\}`)
	reSimpleJSIdent         = regexp.MustCompile(`^[A-Za-z_$][A-Za-z0-9_$]*$`)
)

type clientInstanceConfig struct {
	BaseURL string
	Headers map[string]string
}

// ExtractASTFromJSBundle performs call-expression-aware endpoint extraction.
//
// Unlike the regex pass (ExtractFromJSBundle), this tokenizes the JavaScript
// (skipping comments and respecting string boundaries), tracks local baseURL
// constants, axios.defaults, and factory HTTP client instances (axios.create,
// ky.create, ofetch.create, etc.), and then matches real call sites: fetch(),
// axios()/axios.<method>(), tracked client instances, ky.<method>(),
// superagent/request chains, XMLHttpRequest .open(), jQuery $.ajax()/$.get(),
// new WebSocket(), new EventSource(), and dynamic import().
func ExtractASTFromJSBundle(baseURL, js string) []DiscoveredEndpoint {
	toks := tokenizeJS(js)
	stringConsts, axiosDefaults, clientInstances := collectJSBindings(toks)
	var out []DiscoveredEndpoint
	seen := map[string]struct{}{}

	add := func(raw, method string, source DiscoverySource, confidence float64, why string, tmpl *RequestTemplate) {
		if !looksLikeURLRef(raw) {
			return
		}
		resolved, err := ResolveReference(baseURL, NormalizeRouteTemplate(raw))
		if err != nil || resolved == "" {
			return
		}
		lower := strings.ToLower(resolved)
		if strings.Contains(lower, "graphql") {
			source = SourceGraphQL
		}
		if strings.HasPrefix(lower, "ws://") || strings.HasPrefix(lower, "wss://") {
			source = SourceWebSocket
		}
		key := method + " " + resolved
		if _, ok := seen[key]; ok {
			return
		}
		seen[key] = struct{}{}
		if tmpl != nil {
			if tmpl.URL == "" {
				tmpl.URL = resolved
			}
			if tmpl.Method == "" {
				tmpl.Method = method
			}
		}
		out = append(out, DiscoveredEndpoint{
			URL: resolved, Method: method, NormalizedURL: resolved, Kind: KindAPI, Source: source, Confidence: confidence, WhyDiscovered: why, RequestTemplate: tmpl,
		})
	}

	buildTemplate := func(method, targetURL string, headers map[string]string, body, ct string) *RequestTemplate {
		if method == "GET" && len(headers) == 0 && body == "" {
			return nil
		}
		return &RequestTemplate{
			Method:      method,
			URL:         targetURL,
			Headers:     headers,
			Body:        body,
			ContentType: ct,
		}
	}

	for k := 0; k < len(toks); k++ {
		t := toks[k]
		if t.kind != tokIdent {
			continue
		}
		id := t.val
		lid := strings.ToLower(id)

		// new WebSocket(...) / new EventSource(...)
		if k >= 1 && toks[k-1].kind == tokIdent && toks[k-1].val == "new" {
			switch lid {
			case "websocket":
				if s, ok := callFirstArgExpr(toks, k, stringConsts); ok {
					add(s, "GET", SourceWebSocket, 0.85, "new WebSocket() (ast)", nil)
				}
				continue
			case "eventsource":
				if s, ok := callFirstArgExpr(toks, k, stringConsts); ok {
					add(s, "GET", SourceEventSource, 0.7, "new EventSource() (ast)", nil)
				}
				continue
			case "xmlhttprequest":
				continue
			}
		}

		// Tracked HTTP client instance calls: api.post(...), api.request({...}), api(...)
		if inst, isInst := clientInstances[id]; isInst {
			// Skip the declaration site itself (const api = axios.create(...))
			if !(k >= 1 && toks[k-1].kind == tokIdent && (toks[k-1].val == "const" || toks[k-1].val == "let" || toks[k-1].val == "var")) {
				if isPunct(toks, k+1, ".") && k+2 < len(toks) && toks[k+2].kind == tokIdent {
					sub := strings.ToLower(toks[k+2].val)
					if sub == "request" && isPunct(toks, k+3, "(") {
						if u, m, headers, body, ct, cfgBase := objURLMethodFullEx(toks, k+2, stringConsts); u != "" {
							target := joinBaseURL(firstNonEmpty(cfgBase, inst.BaseURL), u)
							mergedH := mergeHeaders(inst.Headers, headers)
							add(target, m, SourceJSBundle, 0.82, id+".request() (ast)", buildTemplate(m, target, mergedH, body, ct))
						}
						continue
					}
					m := strings.ToUpper(sub)
					if isHTTPMethod(m) && isPunct(toks, k+3, "(") {
						target, headers, body, ct, ok := parseClientMethodCall(toks, k+3, m, inst, stringConsts)
						if ok {
							add(target, m, SourceJSBundle, 0.82, id+"."+sub+"() (ast)", buildTemplate(m, target, headers, body, ct))
						}
						continue
					}
				}
				if isPunct(toks, k+1, "(") {
					args := callArgs(toks, k+1)
					if len(args) > 0 {
						if isPunct(toks, args[0][0], "{") {
							if u, m, headers, body, ct, cfgBase := objURLMethodFullEx(toks, k, stringConsts); u != "" {
								target := joinBaseURL(firstNonEmpty(cfgBase, inst.BaseURL), u)
								mergedH := mergeHeaders(inst.Headers, headers)
								add(target, m, SourceJSBundle, 0.80, id+"({}) (ast)", buildTemplate(m, target, mergedH, body, ct))
							}
						} else if s, ok := evalStringExpr(toks, args[0][0], args[0][1], stringConsts); ok {
							method, headers, body, ct := "GET", mergeHeaders(inst.Headers, nil), "", ""
							if len(args) >= 2 {
								var optHeaders map[string]string
								var optParams map[string]string
								method, optHeaders, body, ct, optParams = parseFetchOptionsRange(toks, args[1][0], args[1][1], stringConsts)
								headers = mergeHeaders(inst.Headers, optHeaders)
								s = appendQueryParams(s, optParams)
							}
							target := joinBaseURL(inst.BaseURL, s)
							add(target, method, SourceJSBundle, 0.80, id+"() (ast)", buildTemplate(method, target, headers, body, ct))
						}
					}
					continue
				}
			}
		}

		switch lid {
		case "fetch":
			if isPunct(toks, k+1, "(") {
				args := callArgs(toks, k+1)
				if len(args) > 0 {
					if s, ok := evalStringExpr(toks, args[0][0], args[0][1], stringConsts); ok {
						method, headers, body, ct := "GET", map[string]string(nil), "", ""
						if len(args) >= 2 {
							var optParams map[string]string
							method, headers, body, ct, optParams = parseFetchOptionsRange(toks, args[1][0], args[1][1], stringConsts)
							s = appendQueryParams(s, optParams)
						}
						add(s, method, SourceJSBundle, 0.8, "fetch() (ast)", buildTemplate(method, s, headers, body, ct))
					}
				}
			}
			continue
		case "import":
			if s, ok := callFirstArgExpr(toks, k, stringConsts); ok {
				add(s, "GET", SourceJSBundle, 0.7, "dynamic import() (ast)", nil)
			}
			continue
		case "axios":
			// axios.get("...", config) / axios.post("...", data, config) ...
			if isPunct(toks, k+1, ".") && k+2 < len(toks) && toks[k+2].kind == tokIdent {
				sub := strings.ToLower(toks[k+2].val)
				if sub == "create" || sub == "defaults" {
					continue
				}
				m := strings.ToUpper(sub)
				if isHTTPMethod(m) && isPunct(toks, k+3, "(") {
					target, headers, body, ct, ok := parseClientMethodCall(toks, k+3, m, axiosDefaults, stringConsts)
					if ok {
						add(target, m, SourceJSBundle, 0.8, "axios."+sub+"() (ast)", buildTemplate(m, target, headers, body, ct))
					}
					continue
				}
			}
			// axios("...") or axios({ url, method, data, headers, params, baseURL })
			if isPunct(toks, k+1, "(") {
				args := callArgs(toks, k+1)
				if len(args) > 0 {
					if isPunct(toks, args[0][0], "{") {
						if u, m, headers, body, ct, cfgBase := objURLMethodFullEx(toks, k, stringConsts); u != "" {
							target := joinBaseURL(firstNonEmpty(cfgBase, axiosDefaults.BaseURL), u)
							mergedH := mergeHeaders(axiosDefaults.Headers, headers)
							add(target, m, SourceJSBundle, 0.75, "axios({}) (ast)", buildTemplate(m, target, mergedH, body, ct))
						}
					} else if s, ok := evalStringExpr(toks, args[0][0], args[0][1], stringConsts); ok {
						target := joinBaseURL(axiosDefaults.BaseURL, s)
						method, headers, body, ct := "GET", mergeHeaders(axiosDefaults.Headers, nil), "", ""
						if len(args) >= 2 {
							var optHeaders map[string]string
							var optParams map[string]string
							method, optHeaders, body, ct, optParams = parseFetchOptionsRange(toks, args[1][0], args[1][1], stringConsts)
							headers = mergeHeaders(axiosDefaults.Headers, optHeaders)
							target = appendQueryParams(target, optParams)
						}
						add(target, method, SourceJSBundle, 0.75, "axios() (ast)", buildTemplate(method, target, headers, body, ct))
					}
				}
			}
			continue
		case "ky":
			if isPunct(toks, k+1, ".") && k+2 < len(toks) && toks[k+2].kind == tokIdent {
				sub := strings.ToLower(toks[k+2].val)
				m := strings.ToUpper(sub)
				if isHTTPMethod(m) && isPunct(toks, k+3, "(") {
					args := callArgs(toks, k+3)
					if len(args) > 0 {
						if s, ok := evalStringExpr(toks, args[0][0], args[0][1], stringConsts); ok {
							headers, body, ct, prefixURL := map[string]string(nil), "", "", ""
							if len(args) >= 2 {
								var optParams map[string]string
								_, headers, body, ct, optParams, prefixURL = parseConfigObjectRange(toks, args[1][0], args[1][1], stringConsts)
								s = appendQueryParams(s, optParams)
							}
							target := joinBaseURL(prefixURL, s)
							add(target, m, SourceJSBundle, 0.8, "ky."+sub+"() (ast)", buildTemplate(m, target, headers, body, ct))
						}
					}
					continue
				}
			}
			continue
		case "superagent":
			if isPunct(toks, k+1, ".") && k+2 < len(toks) && toks[k+2].kind == tokIdent {
				sub := strings.ToLower(toks[k+2].val)
				m := strings.ToUpper(sub)
				if isHTTPMethod(m) && isPunct(toks, k+3, "(") {
					args := callArgs(toks, k+3)
					if len(args) > 0 {
						if s, ok := evalStringExpr(toks, args[0][0], args[0][1], stringConsts); ok {
							headers, body, ct := parseChainedSuperagent(toks, closeParenAfter(toks, k+3)+1, stringConsts)
							add(s, m, SourceJSBundle, 0.78, "superagent."+sub+"() (ast)", buildTemplate(m, s, headers, body, ct))
						}
					}
					continue
				}
			}
			continue
		case "open":
			// xhr.open("GET", "/url")
			if k >= 1 && isPunct(toks, k-1, ".") && isPunct(toks, k+1, "(") {
				args := callArgs(toks, k+1)
				if len(args) >= 2 {
					if m, okm := evalStringExpr(toks, args[0][0], args[0][1], stringConsts); okm {
						if u, oku := evalStringExpr(toks, args[1][0], args[1][1], stringConsts); oku && isHTTPMethod(strings.ToUpper(m)) {
							method := strings.ToUpper(m)
							add(u, method, SourceJSBundle, 0.8, "XMLHttpRequest.open() (ast)", buildTemplate(method, u, nil, "", ""))
						}
					}
				}
			}
			continue
		}

		// jQuery: $.ajax({url}), $.get("..."), $.post("...", data), $.getJSON("...")
		if id == "$" || lid == "jquery" {
			if isPunct(toks, k+1, ".") && k+2 < len(toks) && toks[k+2].kind == tokIdent {
				switch strings.ToLower(toks[k+2].val) {
				case "get", "getjson":
					if s, ok := callFirstArgExpr(toks, k+2, stringConsts); ok {
						add(s, "GET", SourceJSBundle, 0.7, "jQuery.get() (ast)", nil)
					}
				case "post":
					if isPunct(toks, k+3, "(") {
						args := callArgs(toks, k+3)
						if len(args) > 0 {
							if s, ok := evalStringExpr(toks, args[0][0], args[0][1], stringConsts); ok {
								body, ct := "", ""
								if len(args) >= 2 {
									body, ct = parseBodyExprRange(toks, args[1][0], args[1][1], stringConsts)
								}
								add(s, "POST", SourceJSBundle, 0.7, "jQuery.post() (ast)", &RequestTemplate{Method: "POST", URL: s, Body: body, ContentType: ct})
							}
						}
					}
				case "ajax":
					if u, m, headers, body, ct, _ := objURLMethodFullEx(toks, k+2, stringConsts); u != "" {
						add(u, m, SourceJSBundle, 0.7, "jQuery.ajax() (ast)", buildTemplate(m, u, headers, body, ct))
					}
				}
			}
			continue
		}

		// Generic HTTP client: <recv>.get/post/put/delete/patch("...", data, config)
		if lid == "get" || lid == "post" || lid == "put" || lid == "delete" || lid == "patch" {
			if k >= 2 && isPunct(toks, k-1, ".") && toks[k-2].kind == tokIdent {
				recv := strings.ToLower(toks[k-2].val)
				if recv == "http" || recv == "$http" || strings.Contains(recv, "api") ||
					strings.Contains(recv, "http") || strings.Contains(recv, "client") ||
					strings.Contains(recv, "request") || strings.Contains(recv, "service") ||
					strings.Contains(recv, "fetcher") || strings.Contains(recv, "ofetch") ||
					recv == "got" {
					if isPunct(toks, k+1, "(") {
						method := strings.ToUpper(lid)
						target, headers, body, ct, ok := parseClientMethodCall(toks, k+1, method, clientInstanceConfig{}, stringConsts)
						if ok {
							if recv == "request" && body == "" && len(headers) == 0 {
								chainH, chainB, chainCT := parseChainedSuperagent(toks, closeParenAfter(toks, k+1)+1, stringConsts)
								if len(chainH) > 0 {
									headers = chainH
								}
								if chainB != "" {
									body, ct = chainB, chainCT
								}
							}
							add(target, method, SourceJSBundle, 0.65, recv+"."+lid+"() (ast)", buildTemplate(method, target, headers, body, ct))
						}
					}
				}
			}
			continue
		}
	}
	return out
}

// collectJSBindings scans the token stream once to gather string constants
// (e.g. const API_BASE = "/api/v2"), axios.defaults, and factory client
// instances (e.g. const api = axios.create({ baseURL, headers })).
func collectJSBindings(toks []token) (map[string]string, clientInstanceConfig, map[string]clientInstanceConfig) {
	stringConsts := map[string]string{}
	axiosDefaults := clientInstanceConfig{}
	instances := map[string]clientInstanceConfig{}

	n := len(toks)
	for i := 0; i < n; i++ {
		t := toks[i]
		if t.kind != tokIdent {
			continue
		}

		// const/let/var NAME = ...
		if t.val == "const" || t.val == "let" || t.val == "var" {
			if i+3 < n && toks[i+1].kind == tokIdent && isPunct(toks, i+2, "=") {
				name := toks[i+1].val
				// Factory client: const api = axios.create({ baseURL: "...", headers: {...} })
				if i+6 < n && toks[i+3].kind == tokIdent && isPunct(toks, i+4, ".") &&
					toks[i+5].kind == tokIdent && strings.EqualFold(toks[i+5].val, "create") && isPunct(toks, i+6, "(") {
					factory := strings.ToLower(toks[i+3].val)
					if isHTTPClientFactory(factory) {
						args := callArgs(toks, i+6)
						cfg := clientInstanceConfig{}
						if len(args) > 0 && isPunct(toks, args[0][0], "{") {
							_, hdrs, _, _, _, base := parseConfigObjectRange(toks, args[0][0], args[0][1], stringConsts)
							cfg.BaseURL = base
							cfg.Headers = hdrs
						}
						instances[name] = cfg
						continue
					}
				}
				// Bare factory: const api = createClient({ baseURL: "..." })
				if i+4 < n && toks[i+3].kind == tokIdent && isPunct(toks, i+4, "(") {
					factory := strings.ToLower(toks[i+3].val)
					if factory == "createclient" || factory == "createapiclient" {
						args := callArgs(toks, i+4)
						cfg := clientInstanceConfig{}
						if len(args) > 0 && isPunct(toks, args[0][0], "{") {
							_, hdrs, _, _, _, base := parseConfigObjectRange(toks, args[0][0], args[0][1], stringConsts)
							cfg.BaseURL = base
							cfg.Headers = hdrs
						}
						instances[name] = cfg
						continue
					}
				}
				// String constant: const API_BASE = "/api/v2"
				if toks[i+3].kind == tokString {
					val := toks[i+3].val
					if len(val) > 0 && len(val) <= 512 && isUsefulConstString(val) {
						// Make sure it's not a concat right after (+ ...)
						if !(i+4 < n && isPunct(toks, i+4, "+")) {
							stringConsts[name] = val
						}
					}
				}
			}
			continue
		}

		// axios.defaults.baseURL = "..."
		if strings.EqualFold(t.val, "axios") && i+5 < n &&
			isPunct(toks, i+1, ".") && toks[i+2].kind == tokIdent && strings.EqualFold(toks[i+2].val, "defaults") &&
			isPunct(toks, i+3, ".") && toks[i+4].kind == tokIdent {
			prop := strings.ToLower(toks[i+4].val)
			if prop == "baseurl" && isPunct(toks, i+5, "=") {
				if s, ok := stringAt(toks, i+6); ok && len(s) <= 512 {
					axiosDefaults.BaseURL = s
				}
			} else if prop == "headers" {
				// axios.defaults.headers.common["Authorization"] = "Bearer ..."
				// axios.defaults.headers["X-API-Key"] = "..."
				for j := i + 5; j < n && j < i+12; j++ {
					if isPunct(toks, j, "=") {
						if j-2 >= i+5 && isPunct(toks, j-1, "]") && toks[j-2].kind == tokString {
							if v, ok := stringAt(toks, j+1); ok && v != "" {
								if axiosDefaults.Headers == nil {
									axiosDefaults.Headers = map[string]string{}
								}
								axiosDefaults.Headers[toks[j-2].val] = v
							}
						}
						break
					}
				}
			}
			continue
		}

		// Config object base URL hint: { baseURL: "https://api.example.com" }
		if t.kind == tokIdent && i+2 < n && isPunct(toks, i+1, ":") && toks[i+2].kind == tokString {
			lk := strings.ToLower(t.val)
			if lk == "baseurl" || lk == "apiurl" || lk == "apibase" || lk == "prefixurl" || lk == "endpoint" {
				val := toks[i+2].val
				if len(val) > 0 && len(val) <= 512 && isUsefulConstString(val) {
					if _, exists := stringConsts[t.val]; !exists {
						stringConsts[t.val] = val
					}
				}
			}
		}
	}
	return stringConsts, axiosDefaults, instances
}

func isHTTPClientFactory(name string) bool {
	switch name {
	case "axios", "ky", "ofetch", "$fetch", "createclient", "createapiclient", "http":
		return true
	}
	return false
}

func isUsefulConstString(s string) bool {
	s = strings.TrimSpace(s)
	if s == "" || len(s) > 512 {
		return false
	}
	lower := strings.ToLower(s)
	return strings.HasPrefix(s, "/") || strings.HasPrefix(lower, "http://") || strings.HasPrefix(lower, "https://") ||
		strings.HasPrefix(lower, "ws://") || strings.HasPrefix(lower, "wss://")
}

func parseClientMethodCall(toks []token, openParenIdx int, method string, defaults clientInstanceConfig, stringConsts map[string]string) (target string, headers map[string]string, body, ct string, ok bool) {
	args := callArgs(toks, openParenIdx)
	if len(args) == 0 {
		return "", nil, "", "", false
	}
	rawURL, ok := evalStringExpr(toks, args[0][0], args[0][1], stringConsts)
	if !ok {
		return "", nil, "", "", false
	}
	headers = mergeHeaders(defaults.Headers, nil)
	base := defaults.BaseURL

	switch method {
	case "POST", "PUT", "PATCH":
		if len(args) >= 2 {
			body, ct = parseBodyExprRange(toks, args[1][0], args[1][1], stringConsts)
		}
		if len(args) >= 3 && isPunct(toks, args[2][0], "{") {
			_, optHeaders, _, _, optParams, cfgBase := parseConfigObjectRange(toks, args[2][0], args[2][1], stringConsts)
			headers = mergeHeaders(headers, optHeaders)
			rawURL = appendQueryParams(rawURL, optParams)
			if cfgBase != "" {
				base = cfgBase
			}
		}
	default: // GET, DELETE, HEAD, OPTIONS
		if len(args) >= 2 && isPunct(toks, args[1][0], "{") {
			_, optHeaders, optBody, optCT, optParams, cfgBase := parseConfigObjectRange(toks, args[1][0], args[1][1], stringConsts)
			headers = mergeHeaders(headers, optHeaders)
			rawURL = appendQueryParams(rawURL, optParams)
			if optBody != "" && method != "GET" {
				body, ct = optBody, optCT
			}
			if cfgBase != "" {
				base = cfgBase
			}
		}
	}
	target = joinBaseURL(base, rawURL)
	return target, headers, body, ct, true
}

func parseChainedSuperagent(toks []token, start int, stringConsts map[string]string) (headers map[string]string, body, ct string) {
	i := start
	for i+2 < len(toks) && isPunct(toks, i, ".") && toks[i+1].kind == tokIdent && isPunct(toks, i+2, "(") {
		m := strings.ToLower(toks[i+1].val)
		closeIdx := closeParenAfter(toks, i+2)
		args := callArgs(toks, i+2)
		switch m {
		case "send":
			if len(args) > 0 {
				b, c := parseBodyExprRange(toks, args[0][0], args[0][1], stringConsts)
				if b != "" {
					body, ct = b, c
				}
			}
		case "set":
			if len(args) >= 2 {
				k, okk := evalStringExpr(toks, args[0][0], args[0][1], stringConsts)
				v, okv := evalStringExpr(toks, args[1][0], args[1][1], stringConsts)
				if okk && k != "" {
					if !okv {
						v = "test"
					}
					if headers == nil {
						headers = map[string]string{}
					}
					headers[k] = v
					if strings.EqualFold(k, "Content-Type") && ct == "" {
						ct = v
					}
				}
			} else if len(args) == 1 && isPunct(toks, args[0][0], "{") {
				parsedH, _ := parseObjectLiteralKeyValue(toks, args[0][0])
				headers = mergeHeaders(headers, parsedH)
				for hk, hv := range parsedH {
					if strings.EqualFold(hk, "Content-Type") && ct == "" {
						ct = hv
					}
				}
			}
		case "type":
			if len(args) > 0 {
				if v, ok := evalStringExpr(toks, args[0][0], args[0][1], stringConsts); ok {
					if strings.EqualFold(v, "json") {
						ct = "application/json"
					} else if strings.EqualFold(v, "form") {
						ct = "application/x-www-form-urlencoded"
					} else if v != "" {
						ct = v
					}
				}
			}
		default:
			if m != "query" && m != "withcredentials" && m != "accept" && m != "timeout" {
				return headers, body, ct
			}
		}
		if closeIdx <= i+2 {
			break
		}
		i = closeIdx + 1
	}
	return headers, body, ct
}

func isHTTPMethod(m string) bool {
	switch m {
	case "GET", "POST", "PUT", "DELETE", "PATCH", "HEAD", "OPTIONS":
		return true
	}
	return false
}

// looksLikeURLRef keeps only string args that plausibly reference a URL/path.
func looksLikeURLRef(s string) bool {
	s = strings.TrimSpace(s)
	if len(s) < 2 || strings.HasPrefix(s, "</") {
		return false
	}
	lower := strings.ToLower(s)
	for _, mimePrefix := range []string{"application/", "text/", "image/", "audio/", "video/", "font/", "multipart/"} {
		if strings.HasPrefix(lower, mimePrefix) {
			return false
		}
	}
	if strings.Contains(lower, "dd/mm/yyyy") || strings.Contains(lower, "mm/dd/yyyy") || strings.Contains(lower, "yyyy/mm/dd") {
		return false
	}
	switch {
	case strings.HasPrefix(lower, "http://"), strings.HasPrefix(lower, "https://"):
		return true
	case strings.HasPrefix(lower, "ws://"), strings.HasPrefix(lower, "wss://"):
		return true
	}
	if strings.ContainsAny(s, "^$\\*+()|") {
		return false
	}
	switch {
	case strings.HasPrefix(s, "/"):
		return true
	case strings.HasPrefix(s, "./"), strings.HasPrefix(s, "../"):
		return true
	case strings.Contains(s, "/") && !strings.Contains(s, " "):
		return true
	}
	return false
}

// --- token & expression helpers ---

func stringAt(toks []token, k int) (string, bool) {
	if k < 0 || k >= len(toks) || toks[k].kind != tokString {
		return "", false
	}
	return toks[k].val, true
}

func isPunct(toks []token, k int, s string) bool {
	return k >= 0 && k < len(toks) && toks[k].kind == tokPunct && toks[k].val == s
}

func callFirstArgExpr(toks []token, k int, stringConsts map[string]string) (string, bool) {
	if !isPunct(toks, k+1, "(") {
		return "", false
	}
	args := callArgs(toks, k+1)
	if len(args) == 0 {
		return "", false
	}
	return evalStringExpr(toks, args[0][0], args[0][1], stringConsts)
}

func closeParenAfter(toks []token, openParenIdx int) int {
	if !isPunct(toks, openParenIdx, "(") {
		return openParenIdx
	}
	depth := 0
	for i := openParenIdx; i < len(toks); i++ {
		if toks[i].kind == tokPunct {
			if toks[i].val == "(" {
				depth++
			} else if toks[i].val == ")" {
				depth--
				if depth == 0 {
					return i
				}
			}
		}
	}
	return len(toks) - 1
}

// callArgs returns [start, end) slices for top-level comma-separated arguments
// inside the parentheses starting at openParenIdx.
func callArgs(toks []token, openParenIdx int) [][2]int {
	if !isPunct(toks, openParenIdx, "(") {
		return nil
	}
	var args [][2]int
	depthParen, depthBrace, depthBracket := 0, 0, 0
	argStart := openParenIdx + 1
	for i := openParenIdx + 1; i < len(toks); i++ {
		if toks[i].kind == tokPunct {
			switch toks[i].val {
			case "(":
				depthParen++
			case ")":
				if depthParen == 0 && depthBrace == 0 && depthBracket == 0 {
					if i > argStart {
						args = append(args, [2]int{argStart, i})
					}
					return args
				}
				if depthParen > 0 {
					depthParen--
				}
			case "{":
				depthBrace++
			case "}":
				if depthBrace > 0 {
					depthBrace--
				}
			case "[":
				depthBracket++
			case "]":
				if depthBracket > 0 {
					depthBracket--
				}
			case ",":
				if depthParen == 0 && depthBrace == 0 && depthBracket == 0 {
					if i > argStart {
						args = append(args, [2]int{argStart, i})
					}
					argStart = i + 1
				}
			}
		}
	}
	return args
}

// evalStringExpr evaluates a string literal, template literal (resolving known
// stringConsts before replacing unknown ${...} with {param}), or a `+`
// concatenation expression such as API_BASE + "/users/" + id.
func evalStringExpr(toks []token, start, end int, stringConsts map[string]string) (string, bool) {
	if start >= end || start < 0 || end > len(toks) {
		return "", false
	}
	resolveTemplate := func(t token) string {
		if !t.isTemplate || t.raw == "" {
			return t.val
		}
		return reTemplateInterpolation.ReplaceAllStringFunc(t.raw, func(match string) string {
			expr := strings.TrimSpace(strings.TrimSuffix(strings.TrimPrefix(match, "${"), "}"))
			if reSimpleJSIdent.MatchString(expr) {
				if val, ok := stringConsts[expr]; ok {
					return val
				}
			}
			return "{param}"
		})
	}
	if end-start == 1 {
		t := toks[start]
		if t.kind == tokString {
			return resolveTemplate(t), true
		}
		if t.kind == tokIdent {
			if v, ok := stringConsts[t.val]; ok {
				return v, true
			}
		}
		return "", false
	}
	// Check for `+` concatenation chain
	var sb strings.Builder
	expectOperand := true
	hasString := false
	for i := start; i < end; i++ {
		t := toks[i]
		if expectOperand {
			switch t.kind {
			case tokString:
				sb.WriteString(resolveTemplate(t))
				hasString = true
			case tokIdent:
				if v, ok := stringConsts[t.val]; ok {
					sb.WriteString(v)
					hasString = true
				} else {
					sb.WriteString("{param}")
				}
			default:
				return "", false
			}
			expectOperand = false
		} else {
			if t.kind == tokPunct && t.val == "+" {
				expectOperand = true
			} else {
				return "", false
			}
		}
	}
	if expectOperand || !hasString {
		return "", false
	}
	return sb.String(), true
}

func joinBaseURL(baseURL, rawPath string) string {
	rawPath = strings.TrimSpace(rawPath)
	baseURL = strings.TrimSpace(baseURL)
	if rawPath == "" || baseURL == "" {
		return rawPath
	}
	lower := strings.ToLower(rawPath)
	if strings.HasPrefix(lower, "http://") || strings.HasPrefix(lower, "https://") ||
		strings.HasPrefix(lower, "ws://") || strings.HasPrefix(lower, "wss://") {
		return rawPath
	}
	if strings.HasPrefix(rawPath, baseURL) {
		return rawPath
	}
	if strings.HasSuffix(baseURL, "/") && strings.HasPrefix(rawPath, "/") {
		return baseURL + strings.TrimPrefix(rawPath, "/")
	}
	if !strings.HasSuffix(baseURL, "/") && !strings.HasPrefix(rawPath, "/") {
		return baseURL + "/" + rawPath
	}
	return baseURL + rawPath
}

func mergeHeaders(base, override map[string]string) map[string]string {
	if len(base) == 0 && len(override) == 0 {
		return nil
	}
	out := make(map[string]string, len(base)+len(override))
	for k, v := range base {
		if k != "" && v != "" {
			out[k] = v
		}
	}
	for k, v := range override {
		if k != "" && v != "" {
			out[k] = v
		}
	}
	return out
}

func firstNonEmpty(values ...string) string {
	for _, v := range values {
		if strings.TrimSpace(v) != "" {
			return v
		}
	}
	return ""
}

func appendQueryParams(rawURL string, params map[string]string) string {
	if len(params) == 0 || rawURL == "" {
		return rawURL
	}
	u, err := url.Parse(rawURL)
	if err != nil {
		return rawURL
	}
	q := u.Query()
	changed := false
	for k, v := range params {
		if k == "" || q.Has(k) {
			continue
		}
		if v == "" {
			v = "test"
		}
		q.Set(k, v)
		changed = true
	}
	if !changed {
		return rawURL
	}
	u.RawQuery = q.Encode()
	return u.String()
}

// objURLMethod parses a config object argument like ({ url: "...", method: "..." })
// starting where toks[k] is the call's identifier and toks[k+1] == "(".
func objURLMethod(toks []token, k int) (url, method string) {
	u, m, _, _, _ := objURLMethodFull(toks, k)
	return u, m
}

func objURLMethodFull(toks []token, k int) (rawURL, method string, headers map[string]string, body string, ct string) {
	u, m, h, b, c, _ := objURLMethodFullEx(toks, k, nil)
	return u, m, h, b, c
}

func objURLMethodFullEx(toks []token, k int, stringConsts map[string]string) (rawURL, method string, headers map[string]string, body string, ct string, baseURL string) {
	method = "GET"
	if !isPunct(toks, k+1, "(") || !isPunct(toks, k+2, "{") {
		return "", method, nil, "", "", ""
	}
	args := callArgs(toks, k+1)
	if len(args) == 0 {
		return "", method, nil, "", "", ""
	}
	u, m, h, b, c, params, base := parseConfigObjectFull(toks, args[0][0], args[0][1], stringConsts)
	u = appendQueryParams(u, params)
	return u, m, h, b, c, base
}

func parseFetchOptionsRange(toks []token, start, end int, stringConsts map[string]string) (method string, headers map[string]string, body, ct string, params map[string]string) {
	m, h, b, c, p, _ := parseConfigObjectRange(toks, start, end, stringConsts)
	return m, h, b, c, p
}

func parseConfigObjectRange(toks []token, start, end int, stringConsts map[string]string) (method string, headers map[string]string, body, ct string, params map[string]string, baseURL string) {
	_, m, h, b, c, p, base := parseConfigObjectFull(toks, start, end, stringConsts)
	return m, h, b, c, p, base
}

func parseConfigObjectFull(toks []token, start, end int, stringConsts map[string]string) (rawURL, method string, headers map[string]string, body, ct string, params map[string]string, baseURL string) {
	method = "GET"
	braceIdx := -1
	for i := start; i < end && i < start+4; i++ {
		if isPunct(toks, i, "{") {
			braceIdx = i
			break
		}
	}
	if braceIdx == -1 {
		return "", method, nil, "", "", nil, ""
	}
	depth := 0
	for i := braceIdx; i < end && i < len(toks); i++ {
		switch {
		case toks[i].kind == tokPunct && toks[i].val == "{":
			depth++
		case toks[i].kind == tokPunct && toks[i].val == "}":
			depth--
			if depth == 0 {
				return rawURL, method, headers, body, ct, params, baseURL
			}
		case depth == 1:
			key := ""
			if toks[i].kind == tokIdent {
				key = strings.ToLower(strings.Trim(toks[i].val, `"'`))
			} else if toks[i].kind == tokString {
				key = strings.ToLower(toks[i].val)
			}
			if !isPunct(toks, i+1, ":") {
				continue
			}
			valStart := i + 2
			valEnd := findPropertyValueEnd(toks, valStart, end)
			switch key {
			case "url", "uri", "endpoint":
				if s, ok := evalStringExpr(toks, valStart, valEnd, stringConsts); ok {
					rawURL = s
				}
			case "baseurl", "prefixurl":
				if s, ok := evalStringExpr(toks, valStart, valEnd, stringConsts); ok {
					baseURL = s
				}
			case "method", "type":
				if s, ok := evalStringExpr(toks, valStart, valEnd, stringConsts); ok && isHTTPMethod(strings.ToUpper(s)) {
					method = strings.ToUpper(s)
				}
			case "data", "body", "json":
				b, c := parseBodyExprRange(toks, valStart, valEnd, stringConsts)
				if b != "" {
					body = b
					if c != "" {
						ct = c
					} else if key == "json" && ct == "" {
						ct = "application/json"
					}
				}
			case "params", "searchparams":
				if isPunct(toks, valStart, "{") {
					parsedP, _ := parseObjectLiteralKeyValue(toks, valStart)
					if len(parsedP) > 0 {
						params = parsedP
					}
				}
			case "headers", "header":
				if isPunct(toks, valStart, "{") {
					parsedH, _ := parseObjectLiteralKeyValue(toks, valStart)
					headers = mergeHeaders(headers, parsedH)
					for hk, hv := range parsedH {
						if strings.EqualFold(hk, "Content-Type") && ct == "" {
							ct = hv
						}
					}
				}
			}
		}
	}
	return rawURL, method, headers, body, ct, params, baseURL
}

func findPropertyValueEnd(toks []token, start, limit int) int {
	if limit > len(toks) {
		limit = len(toks)
	}
	depthBrace, depthParen, depthBracket := 0, 0, 0
	for i := start; i < limit; i++ {
		if toks[i].kind == tokPunct {
			switch toks[i].val {
			case "{":
				depthBrace++
			case "}":
				if depthBrace == 0 && depthParen == 0 && depthBracket == 0 {
					return i
				}
				depthBrace--
			case "(":
				depthParen++
			case ")":
				if depthParen > 0 {
					depthParen--
				}
			case "[":
				depthBracket++
			case "]":
				if depthBracket > 0 {
					depthBracket--
				}
			case ",":
				if depthBrace == 0 && depthParen == 0 && depthBracket == 0 {
					return i
				}
			}
		}
	}
	return limit
}

func parseBodyExprRange(toks []token, start, end int, stringConsts map[string]string) (body, ct string) {
	if start >= end || start < 0 || end > len(toks) {
		return "", ""
	}
	// JSON.stringify({ ... })
	if start+4 < end && toks[start].kind == tokIdent && toks[start].val == "JSON" &&
		isPunct(toks, start+1, ".") && toks[start+2].val == "stringify" &&
		isPunct(toks, start+3, "(") && isPunct(toks, start+4, "{") {
		if obj, _ := parseObjectLiteralValue(toks, start+4, 0); obj != nil {
			if encoded, err := json.Marshal(obj); err == nil {
				return string(encoded), "application/json"
			}
		}
	}
	// new URLSearchParams({ ... })
	if start+3 < end && toks[start].kind == tokIdent && toks[start].val == "new" &&
		toks[start+1].kind == tokIdent && toks[start+1].val == "URLSearchParams" &&
		isPunct(toks, start+2, "(") && isPunct(toks, start+3, "{") {
		kv, _ := parseObjectLiteralKeyValue(toks, start+3)
		if len(kv) > 0 {
			vals := url.Values{}
			for k, v := range kv {
				if v == "" {
					v = synthesizeDefaultStringForKey(k)
				}
				vals.Set(k, v)
			}
			return vals.Encode(), "application/x-www-form-urlencoded"
		}
	}
	// Plain object literal { ... }
	if isPunct(toks, start, "{") {
		if obj, _ := parseObjectLiteralValue(toks, start, 0); len(obj) > 0 {
			if encoded, err := json.Marshal(obj); err == nil {
				return string(encoded), "application/json"
			}
		}
		return "", ""
	}
	// String literal or concat expression
	if s, ok := evalStringExpr(toks, start, end, stringConsts); ok && s != "" {
		return s, ""
	}
	return "", ""
}

// parseObjectLiteralValue parses a JS object literal up to depth 3 into a JSON-serializable map.
// Shorthand or variable-valued properties receive type-aware placeholder defaults while
// concrete literal values (strings, numbers, booleans, arrays, nested objects) are preserved.
func parseObjectLiteralValue(toks []token, braceIdx, nesting int) (map[string]interface{}, int) {
	if !isPunct(toks, braceIdx, "{") || nesting > 3 {
		return nil, braceIdx
	}
	out := map[string]interface{}{}
	i := braceIdx + 1
	for i < len(toks) {
		if isPunct(toks, i, "}") {
			return out, i
		}
		if isPunct(toks, i, ",") {
			i++
			continue
		}
		// Skip spread ...expr
		if isPunct(toks, i, ".") {
			i = findPropertyValueEnd(toks, i+1, len(toks))
			continue
		}
		var key string
		if toks[i].kind == tokIdent && !isReservedJSKeyword(toks[i].val) {
			key = strings.TrimSpace(toks[i].val)
		} else if toks[i].kind == tokString {
			key = strings.TrimSpace(toks[i].val)
		} else {
			i = findPropertyValueEnd(toks, i+1, len(toks))
			continue
		}
		// Shorthand property: { token } or { token, ... }
		if isPunct(toks, i+1, ",") || isPunct(toks, i+1, "}") {
			if key != "" {
				out[key] = synthesizeDefaultValueForKey(key)
			}
			i++
			continue
		}
		if !isPunct(toks, i+1, ":") {
			i = findPropertyValueEnd(toks, i+1, len(toks))
			continue
		}
		valStart := i + 2
		valEnd := findPropertyValueEnd(toks, valStart, len(toks))
		if key != "" {
			out[key] = parseJSValue(toks, valStart, valEnd, key, nesting)
		}
		i = valEnd
	}
	return out, len(toks)
}

func parseJSValue(toks []token, start, end int, key string, nesting int) interface{} {
	if start < 0 || start >= end || start >= len(toks) || end > len(toks) {
		return synthesizeDefaultValueForKey(key)
	}
	t := toks[start]
	if isPunct(toks, start, "{") && nesting < 3 {
		if nested, _ := parseObjectLiteralValue(toks, start, nesting+1); len(nested) > 0 {
			return nested
		}
		return map[string]interface{}{}
	}
	if isPunct(toks, start, "[") && nesting < 3 {
		return parseJSArray(toks, start, end, nesting+1)
	}
	if end-start == 1 {
		switch t.kind {
		case tokString:
			if t.val != "" {
				return t.val
			}
			return synthesizeDefaultValueForKey(key)
		case tokIdent:
			switch t.val {
			case "true":
				return true
			case "false":
				return false
			case "null":
				return nil
			default:
				if n, err := strconv.ParseInt(t.val, 10, 64); err == nil {
					return n
				}
				if f, err := strconv.ParseFloat(t.val, 64); err == nil {
					return f
				}
				return synthesizeDefaultValueForKey(key)
			}
		}
	}
	return synthesizeDefaultValueForKey(key)
}

func parseJSArray(toks []token, bracketIdx, limit, nesting int) []interface{} {
	var arr []interface{}
	i := bracketIdx + 1
	for i < limit && i < len(toks) {
		if isPunct(toks, i, "]") {
			break
		}
		if isPunct(toks, i, ",") {
			i++
			continue
		}
		end := findPropertyValueEnd(toks, i, limit)
		// Trim trailing ] inside slice
		for j := i; j < end; j++ {
			if isPunct(toks, j, "]") {
				end = j
				break
			}
		}
		if end > i {
			arr = append(arr, parseJSValue(toks, i, end, "", nesting))
		}
		if end <= i {
			i++
		} else {
			i = end
		}
		if isPunct(toks, i, "]") {
			break
		}
	}
	if arr == nil {
		return []interface{}{}
	}
	return arr
}

func synthesizeDefaultValueForKey(key string) interface{} {
	lower := strings.ToLower(key)
	switch {
	case strings.Contains(lower, "email"):
		return "user@example.com"
	case strings.Contains(lower, "url") || strings.Contains(lower, "uri") ||
		strings.Contains(lower, "callback") || strings.Contains(lower, "redirect"):
		return "https://example.com"
	case strings.HasPrefix(lower, "is") || strings.HasPrefix(lower, "has") ||
		lower == "enabled" || lower == "active" || lower == "verified":
		return false
	case strings.HasSuffix(lower, "id") || lower == "count" || lower == "limit" ||
		lower == "page" || lower == "qty" || lower == "quantity" ||
		lower == "amount" || lower == "price" || lower == "port":
		return 1
	default:
		return "test"
	}
}

func synthesizeDefaultStringForKey(key string) string {
	switch v := synthesizeDefaultValueForKey(key).(type) {
	case string:
		return v
	case int:
		return strconv.Itoa(v)
	case bool:
		return strconv.FormatBool(v)
	default:
		return "test"
	}
}

func parseObjectLiteralKeyValue(toks []token, braceIdx int) (map[string]string, int) {
	if !isPunct(toks, braceIdx, "{") {
		return nil, braceIdx
	}
	m := make(map[string]string)
	i := braceIdx + 1
	for i < len(toks) {
		if isPunct(toks, i, "}") {
			return m, i
		}
		if isPunct(toks, i, ",") {
			i++
			continue
		}
		var key string
		if toks[i].kind == tokString || toks[i].kind == tokIdent {
			key = strings.TrimSpace(strings.Trim(toks[i].val, `"'`))
		} else {
			i = findPropertyValueEnd(toks, i+1, len(toks))
			continue
		}
		if isPunct(toks, i+1, ",") || isPunct(toks, i+1, "}") {
			if key != "" && !isReservedJSKeyword(key) {
				m[key] = synthesizeDefaultStringForKey(key)
			}
			i++
			continue
		}
		if !isPunct(toks, i+1, ":") {
			i = findPropertyValueEnd(toks, i+1, len(toks))
			continue
		}
		valStart := i + 2
		valEnd := findPropertyValueEnd(toks, valStart, len(toks))
		if key != "" {
			if s, ok := evalHeaderValue(toks, valStart, valEnd); ok {
				m[key] = s
			}
		}
		i = valEnd
	}
	return m, len(toks)
}

func evalHeaderValue(toks []token, start, end int) (string, bool) {
	if start < 0 || start >= end || end > len(toks) {
		return "", false
	}
	if end-start == 1 {
		if toks[start].kind == tokString {
			return toks[start].val, true
		}
		if toks[start].kind == tokIdent {
			return toks[start].val, true
		}
		return "", false
	}
	// Resolve simple string concatenations like "Bearer " + token
	var sb strings.Builder
	hasStr := false
	expectOp := true
	for i := start; i < end; i++ {
		if expectOp {
			if toks[i].kind == tokString {
				sb.WriteString(toks[i].val)
				hasStr = true
			} else if toks[i].kind == tokIdent {
				sb.WriteString("test")
			} else {
				return "", false
			}
			expectOp = false
		} else if isPunct(toks, i, "+") {
			expectOp = true
		} else {
			return "", false
		}
	}
	if !hasStr || expectOp {
		return "", false
	}
	return sb.String(), true
}

func isReservedJSKeyword(s string) bool {
	switch s {
	case "var", "let", "const", "function", "return", "if", "else", "for", "while", "class", "import", "export", "true", "false", "null", "undefined":
		return true
	}
	return false
}

// --- minimal JS tokenizer ---

type tokKind int

const (
	tokIdent tokKind = iota
	tokString
	tokPunct
	tokOther
)

type token struct {
	kind       tokKind
	val        string
	isTemplate bool
	raw        string
}

func tokenizeJS(src string) []token {
	var toks []token
	n := len(src)
	for i := 0; i < n; {
		c := src[i]
		// comments
		if c == '/' && i+1 < n {
			if src[i+1] == '/' {
				j := i + 2
				for j < n && src[j] != '\n' {
					j++
				}
				i = j
				continue
			}
			if src[i+1] == '*' {
				j := i + 2
				for j+1 < n && !(src[j] == '*' && src[j+1] == '/') {
					j++
				}
				i = j + 2
				continue
			}
		}
		// string / template literals
		if c == '"' || c == '\'' || c == '`' {
			val, raw, j := readJSString(src, i)
			tok := token{kind: tokString, val: val}
			if c == '`' && strings.Contains(raw, "${") {
				tok.isTemplate = true
				tok.raw = raw
			}
			toks = append(toks, tok)
			i = j
			continue
		}
		// numeric literals (so JSON body templates preserve numbers like 123 / 1.5)
		if c >= '0' && c <= '9' {
			j := i + 1
			for j < n && ((src[j] >= '0' && src[j] <= '9') || src[j] == '.') {
				j++
			}
			toks = append(toks, token{kind: tokIdent, val: src[i:j]})
			i = j
			continue
		}
		// identifiers / keywords
		if isIdentStart(c) {
			j := i + 1
			for j < n && isIdentPart(src[j]) {
				j++
			}
			toks = append(toks, token{kind: tokIdent, val: src[i:j]})
			i = j
			continue
		}
		// punctuation of interest
		switch c {
		case '(', ')', '.', ',', '{', '}', ':', '[', ']', '=', '+':
			toks = append(toks, token{kind: tokPunct, val: string(c)})
		}
		i++
	}
	return toks
}

// readJSString reads a quoted string starting at i. For template literals it
// replaces ${...} interpolation expressions with {param} placeholders in val
// while also returning the raw un-normalized template content in raw.
func readJSString(src string, i int) (string, string, int) {
	quote := src[i]
	n := len(src)
	var sb strings.Builder
	var rawSB strings.Builder
	j := i + 1
	for j < n {
		c := src[j]
		if c == '\\' && j+1 < n {
			sb.WriteByte(src[j+1])
			rawSB.WriteByte(src[j+1])
			j += 2
			continue
		}
		if quote == '`' && c == '$' && j+1 < n && src[j+1] == '{' {
			sb.WriteString("{param}")
			rawSB.WriteString("${")
			// skip expression inside ${...}
			k := j + 2
			depth := 1
			for k < n && depth > 0 {
				if src[k] == '\\' && k+1 < n {
					rawSB.WriteByte(src[k])
					rawSB.WriteByte(src[k+1])
					k += 2
					continue
				}
				if src[k] == '{' {
					depth++
				} else if src[k] == '}' {
					depth--
				}
				rawSB.WriteByte(src[k])
				k++
			}
			j = k
			continue
		}
		if c == quote {
			return sb.String(), rawSB.String(), j + 1
		}
		sb.WriteByte(c)
		rawSB.WriteByte(c)
		j++
	}
	return sb.String(), rawSB.String(), n
}

func isIdentStart(c byte) bool {
	return c == '_' || c == '$' || (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')
}

func isIdentPart(c byte) bool {
	return isIdentStart(c) || (c >= '0' && c <= '9')
}
