package reflection

import (
	"html"
	"io"
	"net/url"
	"strings"

	nethtml "golang.org/x/net/html"
)

var contextPriority = map[ContextType]int{
	ContextJavaScript: 5,
	ContextCSS:        4,
	ContextAttribute:  3,
	ContextURL:        2,
	ContextHTML:       1,
	ContextJSON:       1,
	ContextXML:        1,
	ContextComment:    0,
	ContextUnknown:    -1,
}

var uriAttributeSet = map[string]struct{}{
	"href": {}, "src": {}, "action": {}, "formaction": {},
	"xlink:href": {}, "srcdoc": {}, "data": {}, "poster": {}, "cite": {},
}

var rcdataRawtextTags = map[string]struct{}{
	"title": {}, "textarea": {}, "xmp": {}, "noscript": {},
	"noembed": {}, "noframes": {}, "plaintext": {},
}

var voidHTMLTags = map[string]struct{}{
	"area": {}, "base": {}, "br": {}, "col": {}, "embed": {},
	"hr": {}, "img": {}, "input": {}, "link": {}, "meta": {},
	"param": {}, "source": {}, "track": {}, "wbr": {},
}

// ClassifyContext inspects body for canary occurrences and returns the highest
// priority reflection context and quote delimiter.
func ClassifyContext(body, canary, contentType string) (ContextType, string) {
	if canary == "" || body == "" {
		return classifyNonReflected(contentType)
	}
	occurrences := ClassifyAllOccurrences(body, canary, contentType)
	if len(occurrences) == 0 {
		return classifyNonReflected(contentType)
	}
	best := occurrences[0]
	bestPri := contextPriority[best.Context]
	for _, occ := range occurrences[1:] {
		if contextPriority[occ.Context] > bestPri {
			best = occ
			bestPri = contextPriority[occ.Context]
		}
	}
	quote := best.QuoteType
	if quote == "" {
		quote = "none"
	}
	return best.Context, quote
}

// ClassifyAllOccurrences performs single-pass HTML5 tokenization and structured
// content-type dispatch to capture every reflection location in body.
func ClassifyAllOccurrences(body, canary, contentType string) []ReflectionOccurrence {
	if canary == "" || body == "" {
		return nil
	}
	needle := findMatchedNeedle(body, canary)
	if needle == "" {
		return nil
	}

	lowerCT := strings.ToLower(strings.TrimSpace(contentType))
	switch {
	case strings.Contains(lowerCT, "json"):
		return classifyJSONOccurrences(body, needle)
	case strings.Contains(lowerCT, "javascript") || strings.Contains(lowerCT, "ecmascript"):
		return classifyJSOccurrences(body, needle, "")
	case strings.Contains(lowerCT, "css"):
		return classifyCSSOccurrences(body, needle)
	case strings.Contains(lowerCT, "xml") && !strings.Contains(lowerCT, "html") && !strings.Contains(lowerCT, "xhtml"):
		return classifyXMLOccurrences(body, needle)
	}

	if lowerCT == "" {
		trimmed := strings.TrimSpace(body)
		if looksLikeJSON(trimmed) {
			return classifyJSONOccurrences(body, needle)
		}
		if looksLikeXML(trimmed) && !strings.HasPrefix(strings.ToLower(trimmed), "<!doctype html") && !strings.HasPrefix(strings.ToLower(trimmed), "<html") {
			return classifyXMLOccurrences(body, needle)
		}
	}

	return classifyHTMLOccurrences(body, needle)
}

func findMatchedNeedle(body, canary string) string {
	lowerBody := strings.ToLower(body)
	lowerCanary := strings.ToLower(canary)
	if strings.Contains(lowerBody, lowerCanary) {
		return canary
	}
	if esc := html.EscapeString(canary); esc != canary && strings.Contains(lowerBody, strings.ToLower(esc)) {
		return esc
	}
	if uesc := url.QueryEscape(canary); uesc != canary && strings.Contains(lowerBody, strings.ToLower(uesc)) {
		return uesc
	}
	partial := canary
	for len(partial) > 4 {
		partial = partial[:len(partial)-1]
		if strings.Contains(lowerBody, strings.ToLower(partial)) {
			return partial
		}
	}
	return ""
}

func classifyHTMLOccurrences(body, needle string) []ReflectionOccurrence {
	type tagFrame struct {
		name       string
		scriptType string
	}
	var stack []tagFrame
	var out []ReflectionOccurrence
	lowerNeedle := strings.ToLower(needle)

	z := nethtml.NewTokenizer(strings.NewReader(body))
	for {
		tt := z.Next()
		if tt == nethtml.ErrorToken {
			if z.Err() == io.EOF {
				break
			}
			break
		}
		switch tt {
		case nethtml.StartTagToken, nethtml.SelfClosingTagToken:
			raw := string(z.Raw())
			tagName, attrs := parseRawTagAttrs(raw)
			scriptType := ""
			for _, attr := range attrs {
				if tagName == "script" && attr.name == "type" {
					scriptType = strings.ToLower(strings.TrimSpace(attr.val))
				}
				if !strings.Contains(strings.ToLower(attr.val), lowerNeedle) && !strings.Contains(strings.ToLower(attr.name), lowerNeedle) {
					continue
				}
				occ := classifyAttrOccurrence(tagName, attr.name, attr.val, attr.quote, lowerNeedle)
				out = append(out, occ)
			}
			if tt == nethtml.StartTagToken {
				if _, isVoid := voidHTMLTags[tagName]; !isVoid {
					stack = append(stack, tagFrame{name: tagName, scriptType: scriptType})
				}
			}

		case nethtml.EndTagToken:
			tn, _ := z.TagName()
			endName := strings.ToLower(string(tn))
			for i := len(stack) - 1; i >= 0; i-- {
				if stack[i].name == endName {
					stack = stack[:i]
					break
				}
			}

		case nethtml.CommentToken:
			raw := string(z.Raw())
			if strings.Contains(strings.ToLower(raw), lowerNeedle) {
				out = append(out, ReflectionOccurrence{
					Context:   ContextComment,
					QuoteType: "none",
				})
			}

		case nethtml.TextToken:
			rawText := string(z.Raw())
			indices := allIndicesCaseInsensitive(rawText, lowerNeedle)
			if len(indices) == 0 {
				continue
			}
			var active tagFrame
			if len(stack) > 0 {
				active = stack[len(stack)-1]
			}
			switch {
			case active.name == "script":
				if scriptTypeIsData(active.scriptType) {
					for _, idx := range indices {
						out = append(out, ReflectionOccurrence{
							Context:    ContextJSON,
							SubContext: "script_json",
							Tag:        "script",
							QuoteType:  detectJSONQuoteAt(rawText, idx),
						})
					}
				} else {
					for _, idx := range indices {
						subCtx, quote := classifyJSPosition(rawText, idx)
						out = append(out, ReflectionOccurrence{
							Context:    ContextJavaScript,
							SubContext: subCtx,
							Tag:        "script",
							QuoteType:  quote,
						})
					}
				}
			case active.name == "style":
				for _, idx := range indices {
					out = append(out, ReflectionOccurrence{
						Context:   ContextCSS,
						Tag:       "style",
						QuoteType: detectCSSQuoteAt(rawText, idx),
					})
				}
			default:
				subCtx := ""
				if _, isRC := rcdataRawtextTags[active.name]; isRC {
					subCtx = "rcdata"
				}
				for range indices {
					out = append(out, ReflectionOccurrence{
						Context:    ContextHTML,
						SubContext: subCtx,
						Tag:        active.name,
						QuoteType:  "none",
					})
				}
			}
		}
	}
	return out
}

func classifyAttrOccurrence(tagName, attrName, attrVal, quote, lowerNeedle string) ReflectionOccurrence {
	if quote == "" {
		quote = "none"
	}
	if strings.HasPrefix(attrName, "on") && len(attrName) > 2 {
		jsQuote := quote
		if idx := strings.Index(strings.ToLower(attrVal), lowerNeedle); idx >= 0 {
			_, innerQuote := classifyJSPosition(attrVal, idx)
			if innerQuote != "none" {
				jsQuote = innerQuote
			}
		}
		return ReflectionOccurrence{
			Context:    ContextJavaScript,
			SubContext: "event_handler",
			Tag:        tagName,
			AttrName:   attrName,
			QuoteType:  jsQuote,
		}
	}
	if _, isURI := uriAttributeSet[attrName]; isURI {
		trimmedLower := strings.ToLower(strings.TrimSpace(attrVal))
		return ReflectionOccurrence{
			Context:        ContextURL,
			Tag:            tagName,
			AttrName:       attrName,
			QuoteType:      quote,
			SchemePosition: strings.HasPrefix(trimmedLower, lowerNeedle),
		}
	}
	if attrName == "style" {
		return ReflectionOccurrence{
			Context:    ContextCSS,
			SubContext: "inline_style",
			Tag:        tagName,
			AttrName:   attrName,
			QuoteType:  quote,
		}
	}
	return ReflectionOccurrence{
		Context:   ContextAttribute,
		Tag:       tagName,
		AttrName:  attrName,
		QuoteType: quote,
	}
}

type parsedTagAttr struct {
	name  string
	val   string
	quote string
}

func parseRawTagAttrs(raw string) (string, []parsedTagAttr) {
	n := len(raw)
	if n < 2 || raw[0] != '<' {
		return "", nil
	}
	i := 1
	for i < n && isHTMLSpace(raw[i]) {
		i++
	}
	start := i
	for i < n && !isHTMLSpace(raw[i]) && raw[i] != '>' && raw[i] != '/' {
		i++
	}
	tagName := strings.ToLower(raw[start:i])
	var attrs []parsedTagAttr

	for i < n {
		for i < n && (isHTMLSpace(raw[i]) || raw[i] == '/') {
			i++
		}
		if i >= n || raw[i] == '>' {
			break
		}
		nameStart := i
		for i < n && !isHTMLSpace(raw[i]) && raw[i] != '=' && raw[i] != '>' && raw[i] != '/' {
			i++
		}
		attrName := strings.ToLower(raw[nameStart:i])
		for i < n && isHTMLSpace(raw[i]) {
			i++
		}
		if i >= n || raw[i] != '=' {
			if attrName != "" {
				attrs = append(attrs, parsedTagAttr{name: attrName, quote: "none"})
			}
			continue
		}
		i++ // skip '='
		for i < n && isHTMLSpace(raw[i]) {
			i++
		}
		if i >= n || raw[i] == '>' {
			break
		}
		quote := "none"
		var val string
		if raw[i] == '"' || raw[i] == '\'' {
			delim := raw[i]
			if delim == '"' {
				quote = "double"
			} else {
				quote = "single"
			}
			i++
			valStart := i
			for i < n && raw[i] != delim {
				i++
			}
			val = raw[valStart:i]
			if i < n && raw[i] == delim {
				i++
			}
		} else {
			valStart := i
			for i < n && !isHTMLSpace(raw[i]) && raw[i] != '>' {
				i++
			}
			val = raw[valStart:i]
		}
		if attrName != "" {
			attrs = append(attrs, parsedTagAttr{name: attrName, val: html.UnescapeString(val), quote: quote})
		}
	}
	return tagName, attrs
}

func isHTMLSpace(b byte) bool {
	return b == ' ' || b == '\t' || b == '\n' || b == '\r' || b == '\f'
}

func scriptTypeIsData(scriptType string) bool {
	if scriptType == "" {
		return false
	}
	return strings.Contains(scriptType, "json") ||
		scriptType == "importmap" ||
		scriptType == "speculationrules" ||
		scriptType == "text/template" ||
		scriptType == "text/html"
}

func classifyJSONOccurrences(body, needle string) []ReflectionOccurrence {
	indices := allIndicesCaseInsensitive(body, strings.ToLower(needle))
	out := make([]ReflectionOccurrence, 0, len(indices))
	for _, idx := range indices {
		out = append(out, ReflectionOccurrence{
			Context:   ContextJSON,
			QuoteType: detectJSONQuoteAt(body, idx),
		})
	}
	return out
}

func classifyJSOccurrences(body, needle, tag string) []ReflectionOccurrence {
	indices := allIndicesCaseInsensitive(body, strings.ToLower(needle))
	out := make([]ReflectionOccurrence, 0, len(indices))
	for _, idx := range indices {
		subCtx, quote := classifyJSPosition(body, idx)
		out = append(out, ReflectionOccurrence{
			Context:    ContextJavaScript,
			SubContext: subCtx,
			Tag:        tag,
			QuoteType:  quote,
		})
	}
	return out
}

func classifyCSSOccurrences(body, needle string) []ReflectionOccurrence {
	indices := allIndicesCaseInsensitive(body, strings.ToLower(needle))
	out := make([]ReflectionOccurrence, 0, len(indices))
	for _, idx := range indices {
		out = append(out, ReflectionOccurrence{
			Context:   ContextCSS,
			QuoteType: detectCSSQuoteAt(body, idx),
		})
	}
	return out
}

func classifyXMLOccurrences(body, needle string) []ReflectionOccurrence {
	indices := allIndicesCaseInsensitive(body, strings.ToLower(needle))
	out := make([]ReflectionOccurrence, 0, len(indices))
	for _, idx := range indices {
		before := body[:idx]
		quote := "none"
		if detectJSONQuoteAt(before, len(before)) == "double" {
			quote = "double"
		} else if countUnescapedQuotes(before, '\'')%2 == 1 {
			quote = "single"
		}
		out = append(out, ReflectionOccurrence{
			Context:   ContextXML,
			QuoteType: quote,
		})
	}
	return out
}

func detectJSONQuoteAt(body string, pos int) string {
	// Walk only a bounded window or track quotes from start on JSON.
	inStr := false
	esc := false
	for i := 0; i < pos && i < len(body); i++ {
		ch := body[i]
		if esc {
			esc = false
			continue
		}
		if ch == '\\' && inStr {
			esc = true
			continue
		}
		if ch == '"' {
			inStr = !inStr
		}
	}
	if inStr {
		return "double"
	}
	return "none"
}

func countUnescapedQuotes(s string, q byte) int {
	count := 0
	esc := false
	for i := 0; i < len(s); i++ {
		if esc {
			esc = false
			continue
		}
		if s[i] == '\\' {
			esc = true
			continue
		}
		if s[i] == q {
			count++
		}
	}
	return count
}

func detectCSSQuoteAt(body string, pos int) string {
	if pos < 0 {
		pos = 0
	}
	if pos > len(body) {
		pos = len(body)
	}
	var quote byte
	inComment := false
	esc := false
	for i := 0; i < pos && i < len(body); i++ {
		ch := body[i]
		if inComment {
			if ch == '*' && i+1 < pos && i+1 < len(body) && body[i+1] == '/' {
				inComment = false
				i++
			}
			continue
		}
		if esc {
			esc = false
			continue
		}
		if quote != 0 {
			if ch == '\\' {
				esc = true
			} else if ch == quote {
				quote = 0
			}
			continue
		}
		if ch == '/' && i+1 < pos && i+1 < len(body) && body[i+1] == '*' {
			inComment = true
			i++
			continue
		}
		if ch == '"' || ch == '\'' {
			quote = ch
		}
	}
	switch quote {
	case '"':
		return "double"
	case '\'':
		return "single"
	default:
		return "none"
	}
}

func classifyJSPosition(src string, pos int) (subCtx, quote string) {
	if pos < 0 {
		pos = 0
	}
	if pos > len(src) {
		pos = len(src)
	}
	const (
		stateCode = iota
		stateSingle
		stateDouble
		stateBacktick
		stateLineComment
		stateBlockComment
	)
	state := stateCode
	esc := false
	for i := 0; i < pos && i < len(src); i++ {
		ch := src[i]
		switch state {
		case stateLineComment:
			if ch == '\n' {
				state = stateCode
			}
		case stateBlockComment:
			if ch == '*' && i+1 < pos && i+1 < len(src) && src[i+1] == '/' {
				state = stateCode
				i++
			}
		case stateSingle, stateDouble, stateBacktick:
			if esc {
				esc = false
				continue
			}
			if ch == '\\' {
				esc = true
				continue
			}
			if (state == stateSingle && ch == '\'') ||
				(state == stateDouble && ch == '"') ||
				(state == stateBacktick && ch == '`') {
				state = stateCode
			}
		case stateCode:
			if ch == '/' && i+1 < pos && i+1 < len(src) {
				if src[i+1] == '/' {
					state = stateLineComment
					i++
					continue
				}
				if src[i+1] == '*' {
					state = stateBlockComment
					i++
					continue
				}
			}
			switch ch {
			case '\'':
				state = stateSingle
			case '"':
				state = stateDouble
			case '`':
				state = stateBacktick
			}
		}
	}
	switch state {
	case stateSingle:
		return "js_string", "single"
	case stateDouble:
		return "js_string", "double"
	case stateBacktick:
		return "js_template", "backtick"
	case stateLineComment, stateBlockComment:
		return "js_comment", "none"
	default:
		return "js_code", "none"
	}
}

func classifyNonReflected(contentType string) (ContextType, string) {
	lower := strings.ToLower(contentType)
	if strings.Contains(lower, "json") {
		return ContextJSON, "none"
	}
	if strings.Contains(lower, "xml") {
		return ContextXML, "none"
	}
	return ContextUnknown, "none"
}

func allIndices(s, substr string) []int {
	if substr == "" {
		return nil
	}
	var indices []int
	offset := 0
	for {
		idx := strings.Index(s[offset:], substr)
		if idx < 0 {
			break
		}
		indices = append(indices, offset+idx)
		offset += idx + len(substr)
		if offset >= len(s) {
			break
		}
	}
	return indices
}

func allIndicesCaseInsensitive(s, lowerSubstr string) []int {
	if lowerSubstr == "" {
		return nil
	}
	return allIndices(strings.ToLower(s), lowerSubstr)
}

func ClassifyReflectionKind(body, canary string) ReflectionKind {
	if strings.Contains(body, canary) {
		return ReflectionRaw
	}
	if strings.Contains(body, html.EscapeString(canary)) && html.EscapeString(canary) != canary {
		return ReflectionEncoded
	}
	if strings.Contains(body, url.QueryEscape(canary)) && url.QueryEscape(canary) != canary {
		return ReflectionEncoded
	}
	partial := canary
	for len(partial) > 4 {
		partial = partial[:len(partial)-1]
		if strings.Contains(body, partial) {
			return ReflectionPartial
		}
	}
	return ReflectionRemoved
}

func DetectCharAvailability(body, canary string) (available, blocked []string) {
	probes := []string{"<", ">", "\"", "'", "`", "(", ")", "{", "}", "/", "\\", "&", ";"}
	for _, ch := range probes {
		if strings.Contains(body, canary+ch) || strings.Contains(body, ch+canary) {
			available = append(available, ch)
		} else {
			blocked = append(blocked, ch)
		}
	}
	return available, blocked
}

func looksLikeXML(s string) bool {
	s = strings.TrimSpace(s)
	return strings.HasPrefix(s, "<?xml") || strings.HasPrefix(s, "<root") || strings.HasPrefix(s, "<item>")
}

func looksLikeJSON(s string) bool {
	s = strings.TrimSpace(s)
	return (strings.HasPrefix(s, "{") && strings.Contains(s, ":")) ||
		(strings.HasPrefix(s, "[") && strings.Contains(s, `"`))
}
