package crawler

import (
	"html"
	"net/url"
	"regexp"
	"strings"
	"unicode"

	"github.com/akha-security/akca/engine/internal/urlutil"
	nethtml "golang.org/x/net/html"
)

var (
	reHref               = regexp.MustCompile(`(?i)<a[^>]+href=(?:"([^"]+)"|'([^']+)'|([^\s>]+))`)
	reMetaRefresh        = regexp.MustCompile(`(?i)<meta[^>]+http-equiv=["']refresh["'][^>]+content=["'][^"']*url=([^"';]+)`)
	reMetaRefreshContent = regexp.MustCompile(`(?i)url\s*=\s*["']?([^"';\s]+)`)
	reCanonical          = regexp.MustCompile(`(?i)<link[^>]+rel=["']canonical["'][^>]+href=["']([^"']+)["']`)
	reScriptSrc          = regexp.MustCompile(`(?i)<script[^>]+src=["']([^"']+)["']`)
	reInlineURL          = regexp.MustCompile(`(?i)(?:fetch|axios|XMLHttpRequest|\.open)\s*\(\s*["']([^"']+)["']`)
	reCSSUrl             = regexp.MustCompile(`(?i)url\(["']?([^"')]+)["']?\)`)
	reLinkCSS            = regexp.MustCompile(`(?i)<link[^>]+rel=["']stylesheet["'][^>]+href=["']([^"']+)["']`)
	reWindowState        = regexp.MustCompile(`(?i)window\.(?:__INITIAL_STATE__|__NEXT_DATA__|ENV|AppConfig|config)\s*=\s*(\{[\s\S]*?\});`)
	reAPIBaseURL         = regexp.MustCompile(`(?i)(?:baseURL|apiUrl|apiEndpoint|apiHost|serverUrl|endpointUrl)\s*[:=]\s*["']([^"']+)["']`)
	reAxiosBase          = regexp.MustCompile(`(?i)axios\.create\s*\(\s*\{[^}]*baseURL\s*:\s*["']([^"']+)["']`)
	reEnvConfig          = regexp.MustCompile(`(?i)(?:REACT_APP_API_URL|VITE_API_URL|NEXT_PUBLIC_API_URL|API_BASE_URL|API_HOST)\s*[:=]\s*["']([^"']+)["']`)
	reAPISpec            = regexp.MustCompile(`(?i)["']([^"']*(?:swagger|openapi|asyncapi|api-docs)[^"']*\.(?:json|yaml|yml))["']`)
	reWorkerScript       = regexp.MustCompile(`(?i)new\s+Worker\s*\(\s*["']([^"']+)["']`)
	reRobotsLine         = regexp.MustCompile(`(?i)^(?:allow|disallow|sitemap):\s*(\S+)`)
	reSitemapLoc         = regexp.MustCompile(`(?i)<loc>([^<]+)</loc>`)
	reImgSrc             = regexp.MustCompile(`(?i)<img[^>]+src=["']([^"']+)["']`)
	reIframeSrc          = regexp.MustCompile(`(?i)<iframe[^>]+src=["']([^"']+)["']`)
	reAreaHref           = regexp.MustCompile(`(?i)<area[^>]+href=["']([^"']+)["']`)
	reBaseHref           = regexp.MustCompile(`(?i)<base[^>]+href=["']([^"']+)["']`)
	reJSONQuotedURL      = regexp.MustCompile(`"(https?://[^"\\\s<>]+|/[a-zA-Z0-9_./?&=%-]+)"`)
	reCodeFullURL        = regexp.MustCompile(`https?://[^\s"'<>` + "`" + `\\]+`)
	reCodeQuotedPath     = regexp.MustCompile(`["'](/[a-zA-Z0-9_./?&=%-]+)["']`)
)

func ExtractFromHTML(baseURL, htmlContent string) []DiscoveredEndpoint {
	doc, err := nethtml.Parse(strings.NewReader(htmlContent))
	if err != nil {
		doc = nil
	}
	endpoints, _, _ := ExtractFromHTMLDoc(baseURL, htmlContent, doc)
	return endpoints
}

// ExtractFromHTMLDoc extracts endpoints, script references, and inline JS
// blocks in a single DOM pass so passive security checks and form extraction
// do not re-parse the HTML document repeatedly.
func ExtractFromHTMLDoc(baseURL, htmlContent string, doc *nethtml.Node) (endpoints []DiscoveredEndpoint, scripts []scriptReference, inlineScripts []string) {
	seen := make(map[string]struct{})
	currentBaseURL := baseURL

	add := func(rawURL string, source DiscoverySource, confidence float64, why string) {
		rawURL = html.UnescapeString(strings.TrimSpace(rawURL))
		rawURL = strings.Trim(rawURL, `"'`+" \t\r\n")
		resolved, err := ResolveReference(currentBaseURL, rawURL)
		if err != nil || resolved == "" || !urlutil.IsPlausibleEndpointURL(resolved) {
			return
		}
		key := "GET " + resolved
		if _, ok := seen[key]; ok {
			return
		}
		seen[key] = struct{}{}
		endpoints = append(endpoints, DiscoveredEndpoint{
			URL:           resolved,
			Method:        "GET",
			Source:        source,
			Confidence:    confidence,
			WhyDiscovered: why,
		})
	}

	if doc != nil {
		var walk func(*nethtml.Node)
		walk = func(n *nethtml.Node) {
			if n.Type == nethtml.CommentNode {
				for _, u := range extractURLsFromComment(n.Data) {
					add(u, SourceHTMLComment, 0.5, "url in html comment")
				}
				return
			}
			if n.Type != nethtml.ElementNode {
				for child := n.FirstChild; child != nil; child = child.NextSibling {
					walk(child)
				}
				return
			}

			tag := strings.ToLower(n.Data)
			switch tag {
			case "base":
				if href := strings.TrimSpace(nodeAttr(n, "href")); href != "" {
					if res, err := ResolveReference(baseURL, href); err == nil && res != "" {
						currentBaseURL = res
					}
					add(href, SourceCanonical, 0.7, "base href")
				}
			case "script":
				src := strings.TrimSpace(nodeAttr(n, "src"))
				hasIntegrity := strings.TrimSpace(nodeAttr(n, "integrity")) != ""
				if src != "" {
					scripts = append(scripts, scriptReference{src: src, hasIntegrity: hasIntegrity})
					add(src, SourceScript, 0.9, "script src")
				} else {
					scriptType := strings.ToLower(strings.TrimSpace(nodeAttr(n, "type")))
					scriptID := strings.TrimSpace(nodeAttr(n, "id"))
					text := nodeTextContent(n)
					if strings.TrimSpace(text) != "" {
						if scriptType == "application/json" || strings.EqualFold(scriptID, "__NEXT_DATA__") {
							srcKind, conf, why := SourceInlineJS, 0.8, "embedded json state script"
							if strings.EqualFold(scriptID, "__NEXT_DATA__") {
								srcKind, conf, why = SourceSPARoute, 0.85, "__NEXT_DATA__ json state"
							}
							for _, u := range extractJSONStateURLs(text) {
								add(u, srcKind, conf, why)
							}
						} else if scriptType == "" || strings.Contains(scriptType, "javascript") ||
							strings.Contains(scriptType, "ecmascript") || scriptType == "module" {
							inlineScripts = append(inlineScripts, text)
							for _, m := range reInlineURL.FindAllStringSubmatch(text, -1) {
								add(m[1], SourceInlineJS, 0.75, "inline js url reference")
							}
							for _, m := range reWindowState.FindAllStringSubmatch(text, -1) {
								for _, u := range extractJSONStateURLs(m[1]) {
									add(u, SourceInlineJS, 0.8, "window state object")
								}
							}
							for _, m := range reAPIBaseURL.FindAllStringSubmatch(text, -1) {
								add(m[1], SourceAPIDoc, 0.85, "api base url configuration")
							}
							for _, m := range reAxiosBase.FindAllStringSubmatch(text, -1) {
								add(m[1], SourceAPIDoc, 0.85, "axios baseURL configuration")
							}
							for _, m := range reEnvConfig.FindAllStringSubmatch(text, -1) {
								add(m[1], SourceAPIDoc, 0.85, "environment api url configuration")
							}
							for _, m := range reAPISpec.FindAllStringSubmatch(text, -1) {
								add(m[1], SourceAPIDoc, 0.9, "OpenAPI/AsyncAPI specification reference")
							}
							for _, m := range reWorkerScript.FindAllStringSubmatch(text, -1) {
								add(m[1], SourceScript, 0.75, "web worker script")
							}
						}
					}
				}
				return
			case "style":
				text := nodeTextContent(n)
				for _, m := range reCSSUrl.FindAllStringSubmatch(text, -1) {
					add(m[1], SourceCSS, 0.6, "css url() reference")
				}
				return
			case "meta":
				if strings.EqualFold(strings.TrimSpace(nodeAttr(n, "http-equiv")), "refresh") {
					if m := reMetaRefreshContent.FindStringSubmatch(nodeAttr(n, "content")); len(m) == 2 {
						add(m[1], SourceMetaRefresh, 0.85, "meta refresh redirect")
					}
				}
			}

			for _, a := range n.Attr {
				key := strings.ToLower(a.Key)
				val := strings.TrimSpace(a.Val)
				if val == "" {
					continue
				}
				switch key {
				case "href":
					switch tag {
					case "a", "area":
						add(val, SourceLink, 0.95, "html anchor/area href")
					case "link":
						rel := strings.ToLower(nodeAttr(n, "rel"))
						if shouldSkipLinkRel(rel) {
							continue
						}
						switch {
						case hasRelToken(rel, "canonical"):
							add(val, SourceCanonical, 0.8, "canonical link")
						case hasRelToken(rel, "stylesheet"):
							add(val, SourceCSS, 0.7, "stylesheet href")
						case hasRelToken(rel, "manifest"):
							add(val, SourceJSBundle, 0.75, "web manifest")
						default:
							add(val, SourceLink, 0.85, "html link href")
						}
					}
				case "src":
					if tag == "script" {
						continue
					}
					if tag == "iframe" || tag == "frame" {
						add(val, SourceIframe, 0.8, "frame src")
					} else if tag == "video" || tag == "audio" || tag == "source" || tag == "embed" || tag == "object" {
						add(val, SourceMedia, 0.5, "media src")
					} else {
						add(val, SourceImage, 0.5, "media src")
					}
				case "data":
					if tag == "object" {
						add(val, SourceMedia, 0.5, "media src")
					}
				case "formaction":
					add(val, SourceForm, 0.9, "formaction attribute")
				case "data-href", "data-url", "data-target", "data-action", "data-endpoint", "data-api", "data-src", "data-route":
					if looksLikeAttrURL(key, val) {
						add(val, SourceDataAttr, 0.8, "html "+key+" attribute")
					}
				case "onclick", "onchange", "onmouseover", "onmousedown":
					for _, u := range extractURLsFromCode(val) {
						add(u, SourceInlineJS, 0.75, "dom event handler url")
					}
				case "style":
					for _, m := range reCSSUrl.FindAllStringSubmatch(val, -1) {
						add(m[1], SourceCSS, 0.6, "css url() reference")
					}
				case "value":
					if tag == "option" && looksLikeOptionURL(val) {
						add(val, SourceLink, 0.7, "option value url")
					}
				}
			}

			for child := n.FirstChild; child != nil; child = child.NextSibling {
				walk(child)
			}
		}
		walk(doc)

		for _, f := range extractFormsFromDoc(currentBaseURL, doc) {
			key := f.Method + " " + f.URL
			if _, ok := seen[key]; ok {
				for i := range endpoints {
					if endpoints[i].Method+" "+endpoints[i].URL == key && endpoints[i].RequestTemplate == nil {
						endpoints[i] = f
						break
					}
				}
			} else {
				seen[key] = struct{}{}
				endpoints = append(endpoints, f)
			}
		}
		return endpoints, scripts, inlineScripts
	}

	// Fallback regex pass used only if HTML parsing failed completely.
	for _, m := range reHref.FindAllStringSubmatch(htmlContent, -1) {
		val := m[1]
		if val == "" {
			val = m[2]
		}
		if val == "" {
			val = m[3]
		}
		if val != "" {
			add(val, SourceLink, 0.9, "anchor href regex")
		}
	}
	for _, m := range reMetaRefresh.FindAllStringSubmatch(htmlContent, -1) {
		add(m[1], SourceMetaRefresh, 0.85, "meta refresh redirect")
	}
	for _, m := range reCanonical.FindAllStringSubmatch(htmlContent, -1) {
		add(m[1], SourceCanonical, 0.8, "canonical link")
	}
	for _, m := range reScriptSrc.FindAllStringSubmatch(htmlContent, -1) {
		add(m[1], SourceScript, 0.9, "script src regex")
	}
	for _, m := range reAPISpec.FindAllStringSubmatch(htmlContent, -1) {
		add(m[1], SourceAPIDoc, 0.9, "OpenAPI/AsyncAPI specification reference")
	}
	for _, m := range reLinkCSS.FindAllStringSubmatch(htmlContent, -1) {
		add(m[1], SourceCSS, 0.7, "stylesheet href")
	}
	for _, m := range reImgSrc.FindAllStringSubmatch(htmlContent, -1) {
		add(m[1], SourceImage, 0.55, "img src")
	}
	for _, m := range reIframeSrc.FindAllStringSubmatch(htmlContent, -1) {
		add(m[1], SourceIframe, 0.65, "iframe src")
	}
	for _, m := range reAreaHref.FindAllStringSubmatch(htmlContent, -1) {
		add(m[1], SourceLink, 0.55, "area href")
	}
	for _, m := range reBaseHref.FindAllStringSubmatch(htmlContent, -1) {
		add(m[1], SourceCanonical, 0.7, "base href")
	}
	return endpoints, nil, nil
}

func hasRelToken(rel, target string) bool {
	for _, tok := range strings.Fields(rel) {
		if tok == target {
			return true
		}
	}
	return false
}

func shouldSkipLinkRel(rel string) bool {
	for _, tok := range strings.Fields(rel) {
		switch tok {
		case "preconnect", "dns-prefetch", "icon", "shortcut", "apple-touch-icon", "mask-icon", "fluid-icon":
			return true
		}
	}
	return false
}

func looksLikeAttrURL(attrKey, val string) bool {
	val = strings.TrimSpace(val)
	if val == "" || len(val) > 1024 {
		return false
	}
	lower := strings.ToLower(val)
	if strings.HasPrefix(val, "#") || strings.HasPrefix(val, "[") || strings.HasPrefix(val, "*") || strings.HasPrefix(val, ">") {
		return false
	}
	if strings.HasPrefix(val, ".") && !strings.HasPrefix(val, "./") && !strings.HasPrefix(val, "../") {
		return false
	}
	if strings.Contains(val, "->") || strings.Contains(val, "=>") || strings.ContainsAny(val, "(){}") {
		return false
	}
	if strings.ContainsAny(val, " \t\r\n") && !strings.HasPrefix(lower, "http://") && !strings.HasPrefix(lower, "https://") {
		return false
	}
	if attrKey == "data-target" || attrKey == "data-action" {
		if strings.HasPrefix(lower, "http://") || strings.HasPrefix(lower, "https://") ||
			strings.HasPrefix(val, "/") || strings.HasPrefix(val, "./") ||
			strings.HasPrefix(val, "../") || strings.HasPrefix(val, "?") {
			return looksLikeExtractedPath(val)
		}
		if strings.Contains(val, "/") {
			return true
		}
		for _, ext := range []string{".php", ".asp", ".aspx", ".jsp", ".html", ".htm", ".json", ".xml", ".do", ".action"} {
			if strings.HasSuffix(lower, ext) {
				return true
			}
		}
		return false
	}
	if strings.HasPrefix(val, "/") {
		return looksLikeExtractedPath(val)
	}
	return true
}

func looksLikeOptionURL(val string) bool {
	val = strings.TrimSpace(val)
	if val == "" || strings.ContainsAny(val, " \t\r\n") {
		return false
	}
	lower := strings.ToLower(val)
	if strings.HasPrefix(lower, "http://") || strings.HasPrefix(lower, "https://") ||
		strings.HasPrefix(val, "/") || strings.HasPrefix(val, "./") ||
		strings.HasPrefix(val, "../") || strings.HasPrefix(val, "?") {
		return looksLikeExtractedPath(val)
	}
	for _, ext := range []string{".php", ".asp", ".aspx", ".jsp", ".html", ".htm"} {
		if strings.HasSuffix(lower, ext) {
			return true
		}
	}
	return false
}

var nonPathClosingTags = map[string]struct{}{
	"a": {}, "abbr": {}, "address": {}, "area": {}, "article": {}, "aside": {}, "audio": {},
	"b": {}, "base": {}, "bdi": {}, "bdo": {}, "blockquote": {}, "body": {}, "br": {}, "button": {},
	"canvas": {}, "caption": {}, "cite": {}, "code": {}, "col": {}, "colgroup": {},
	"data": {}, "datalist": {}, "dd": {}, "del": {}, "details": {}, "dfn": {}, "dialog": {}, "div": {}, "dl": {}, "dt": {},
	"em": {}, "embed": {}, "fieldset": {}, "figcaption": {}, "figure": {}, "footer": {}, "form": {},
	"h1": {}, "h2": {}, "h3": {}, "h4": {}, "h5": {}, "h6": {}, "head": {}, "header": {}, "hgroup": {}, "hr": {}, "html": {},
	"i": {}, "iframe": {}, "img": {}, "input": {}, "ins": {}, "kbd": {}, "label": {}, "legend": {}, "li": {}, "link": {},
	"main": {}, "map": {}, "mark": {}, "menu": {}, "meta": {}, "meter": {}, "nav": {}, "noscript": {},
	"object": {}, "ol": {}, "optgroup": {}, "option": {}, "output": {}, "p": {}, "param": {}, "path": {}, "picture": {}, "pre": {}, "progress": {},
	"q": {}, "rp": {}, "rt": {}, "ruby": {}, "s": {}, "samp": {}, "script": {}, "section": {}, "select": {}, "slot": {}, "small": {}, "source": {}, "span": {}, "strong": {}, "style": {}, "sub": {}, "summary": {}, "sup": {}, "svg": {},
	"table": {}, "tbody": {}, "td": {}, "template": {}, "textarea": {}, "tfoot": {}, "th": {}, "thead": {}, "time": {}, "title": {}, "tr": {}, "track": {},
	"u": {}, "ul": {}, "var": {}, "video": {}, "wbr": {},
}

var nonPathMIMESubtypes = map[string]struct{}{
	"json": {}, "html": {}, "xml": {}, "plain": {}, "css": {}, "javascript": {}, "ecmascript": {},
	"octet-stream": {}, "png": {}, "jpeg": {}, "jpg": {}, "gif": {}, "webp": {}, "svg+xml": {},
	"x-www-form-urlencoded": {}, "form-data": {}, "pdf": {}, "zip": {}, "gzip": {},
	"ld+json": {}, "problem+json": {}, "vnd.api+json": {},
}

func looksLikeExtractedPath(raw string) bool {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return false
	}
	lower := strings.ToLower(raw)
	if strings.HasPrefix(lower, "http://") || strings.HasPrefix(lower, "https://") {
		u, err := url.Parse(raw)
		return err == nil && u.Hostname() != ""
	}
	if strings.HasPrefix(raw, "./") || strings.HasPrefix(raw, "../") || strings.HasPrefix(raw, "?") {
		return len(raw) >= 2
	}
	if !strings.HasPrefix(raw, "/") || strings.HasPrefix(raw, "//") {
		return false
	}
	if len(raw) < 3 && !strings.ContainsAny(raw, "?=") {
		return false
	}
	pathPart := lower
	if i := strings.IndexAny(pathPart, "?#"); i >= 0 {
		pathPart = pathPart[:i]
	}
	trimmed := strings.Trim(pathPart, "/")
	if trimmed == "" {
		return strings.Contains(raw, "?")
	}
	if !strings.Contains(trimmed, "/") && !strings.Contains(raw, "?") {
		if _, isTag := nonPathClosingTags[trimmed]; isTag {
			return false
		}
		if _, isMIME := nonPathMIMESubtypes[trimmed]; isMIME {
			return false
		}
	}
	hasLetter := false
	for _, r := range pathPart {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (unicode.IsLetter(r)) {
			hasLetter = true
			break
		}
	}
	return hasLetter || strings.Contains(raw, "?")
}

func extractJSONStateURLs(text string) []string {
	var out []string
	seen := make(map[string]struct{})
	for _, m := range reJSONQuotedURL.FindAllStringSubmatch(text, -1) {
		cand := m[1]
		if !looksLikeExtractedPath(cand) {
			continue
		}
		if _, ok := seen[cand]; !ok {
			seen[cand] = struct{}{}
			out = append(out, cand)
		}
	}
	return out
}

func extractURLsFromCode(text string) []string {
	var out []string
	seen := make(map[string]struct{})
	add := func(cand string) {
		if !looksLikeExtractedPath(cand) {
			return
		}
		if _, ok := seen[cand]; !ok {
			seen[cand] = struct{}{}
			out = append(out, cand)
		}
	}
	for _, cand := range reCodeFullURL.FindAllString(text, -1) {
		add(cand)
	}
	for _, m := range reCodeQuotedPath.FindAllStringSubmatch(text, -1) {
		add(m[1])
	}
	return out
}

func extractURLsFromComment(text string) []string {
	return extractURLsFromCode(text)
}

func ExtractFromRobots(baseURL, body string) []DiscoveredEndpoint {
	var out []DiscoveredEndpoint
	for _, line := range strings.Split(body, "\n") {
		if hash := strings.IndexByte(line, '#'); hash >= 0 {
			line = line[:hash]
		}
		line = strings.TrimSpace(line)
		m := reRobotsLine.FindStringSubmatch(line)
		if len(m) < 2 {
			continue
		}
		target := strings.TrimSuffix(strings.TrimSpace(m[1]), "$")
		if target == "" || target == "/" {
			continue
		}
		source := SourceRobots
		why := "robots.txt entry"
		if strings.HasPrefix(strings.ToLower(line), "sitemap:") {
			source = SourceSitemap
			why = "robots sitemap directive"
		} else if idx := strings.IndexByte(target, '*'); idx >= 0 {
			prefix := target[:idx]
			slash := strings.LastIndexByte(prefix, '/')
			if slash <= 0 {
				continue
			}
			target = prefix[:slash+1]
		}
		resolved, err := ResolveReference(baseURL, target)
		if err != nil || resolved == "" {
			continue
		}
		out = append(out, DiscoveredEndpoint{
			URL: resolved, Method: "GET", Source: source, Confidence: 0.85, WhyDiscovered: why,
		})
	}
	return out
}

func ExtractFromSitemap(body string) []DiscoveredEndpoint {
	var out []DiscoveredEndpoint
	for _, m := range reSitemapLoc.FindAllStringSubmatch(body, -1) {
		loc := strings.TrimSpace(html.UnescapeString(m[1]))
		if loc == "" {
			continue
		}
		out = append(out, DiscoveredEndpoint{
			URL: loc, Method: "GET", Source: SourceSitemap, Confidence: 0.9, WhyDiscovered: "sitemap loc",
		})
	}
	return out
}
