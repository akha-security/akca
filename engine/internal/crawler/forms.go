package crawler

import (
	"bytes"
	"encoding/json"
	"mime/multipart"
	"net/http"
	"net/url"
	"strings"

	"github.com/akha-security/akca/engine/internal/urlutil"
	"golang.org/x/net/html"
)

func extractForms(baseURL, rawHTML string) []DiscoveredEndpoint {
	doc, err := html.Parse(strings.NewReader(rawHTML))
	if err != nil {
		return nil
	}
	return extractFormsFromDoc(baseURL, doc)
}

func extractFormsFromDoc(baseURL string, doc *html.Node) []DiscoveredEndpoint {
	if doc == nil {
		return nil
	}
	var out []DiscoveredEndpoint
	var walk func(*html.Node)
	walk = func(n *html.Node) {
		if n.Type == html.ElementNode && n.Data == "form" {
			action := strings.TrimSpace(nodeAttr(n, "action"))
			if action == "" {
				action = baseURL
			}
			resolved, resolveErr := ResolveReference(baseURL, action)
			if resolveErr == nil && resolved != "" && urlutil.IsPlausibleEndpointURL(resolved) {
				method := strings.ToUpper(strings.TrimSpace(nodeAttr(n, "method")))
				if method == "" {
					method = http.MethodGet
				}
				switch method {
				case http.MethodGet, http.MethodPost, http.MethodPut, http.MethodPatch, http.MethodDelete:
				default:
					method = http.MethodGet
				}
				enctype := strings.ToLower(strings.TrimSpace(nodeAttr(n, "enctype")))
				fields := url.Values{}
				collectFormControls(n, fields)
				tmpl := buildFormRequestTemplate(resolved, method, enctype, fields)
				if method == http.MethodGet {
					resolved = tmpl.URL
				}
				out = append(out, DiscoveredEndpoint{URL: resolved, Method: method, Source: SourceForm, Confidence: 0.98, WhyDiscovered: "parsed html form action", RequestTemplate: tmpl})
			}
		}
		for child := n.FirstChild; child != nil; child = child.NextSibling {
			walk(child)
		}
	}
	walk(doc)
	return out
}

func collectFormControls(form *html.Node, values url.Values) {
	var walk func(*html.Node)
	walk = func(n *html.Node) {
		if n.Type == html.ElementNode && !hasNodeAttr(n, "disabled") {
			name := strings.TrimSpace(nodeAttr(n, "name"))
			switch n.Data {
			case "input":
				inputType := strings.ToLower(nodeAttr(n, "type"))
				if inputType == "" {
					inputType = "text"
				}
				if name != "" && inputType != "submit" && inputType != "button" && inputType != "image" && inputType != "reset" {
					if (inputType == "checkbox" || inputType == "radio") && !hasNodeAttr(n, "checked") {
						break
					}
					if inputType == "file" {
						addFormValue(values, name, "test.png")
					} else {
						value := nodeAttr(n, "value")
						if !hasNodeAttr(n, "value") {
							if inputType == "checkbox" || inputType == "radio" {
								value = "on"
							} else {
								value = smartFormValue(name, inputType, "")
							}
						}
						addFormValue(values, name, value)
					}
				}
			case "textarea":
				if name != "" {
					addFormValue(values, name, nodeTextContent(n))
				}
			case "select":
				if name != "" {
					addSelectValues(values, name, n)
				}
			}
		}
		for child := n.FirstChild; child != nil; child = child.NextSibling {
			walk(child)
		}
	}
	walk(form)
}

func nodeAttr(n *html.Node, name string) string {
	for _, attr := range n.Attr {
		if strings.EqualFold(attr.Key, name) {
			return attr.Val
		}
	}
	return ""
}

func hasNodeAttr(n *html.Node, name string) bool {
	for _, attr := range n.Attr {
		if strings.EqualFold(attr.Key, name) {
			return true
		}
	}
	return false
}

func nodeTextContent(n *html.Node) string {
	var b strings.Builder
	var walk func(*html.Node)
	walk = func(cur *html.Node) {
		if cur.Type == html.TextNode {
			b.WriteString(cur.Data)
		}
		for child := cur.FirstChild; child != nil; child = child.NextSibling {
			walk(child)
		}
	}
	walk(n)
	return b.String()
}

func addFormValue(values url.Values, name, value string) {
	values.Add(name, value)
}

func smartFormValue(name, inputType, defaultValue string) string {
	if strings.TrimSpace(defaultValue) != "" {
		return defaultValue
	}
	lowerName := strings.ToLower(name)
	lowerType := strings.ToLower(inputType)

	switch {
	case lowerType == "email" || strings.Contains(lowerName, "email") || strings.Contains(lowerName, "mail"):
		return "test@example.com"
	case lowerType == "number" || lowerType == "range" || strings.Contains(lowerName, "qty") ||
		strings.Contains(lowerName, "quantity") || strings.Contains(lowerName, "age") || lowerName == "id" || strings.HasSuffix(lowerName, "_id"):
		return "1"
	case lowerType == "date" || lowerType == "datetime-local" || strings.Contains(lowerName, "date") || strings.Contains(lowerName, "time"):
		return "2026-01-01"
	case lowerType == "tel" || strings.Contains(lowerName, "phone") || strings.Contains(lowerName, "tel") || strings.Contains(lowerName, "mobile"):
		return "+15550199"
	case lowerType == "url" || strings.Contains(lowerName, "url") || strings.Contains(lowerName, "site") || strings.Contains(lowerName, "link"):
		return "http://example.com"
	case strings.Contains(lowerName, "user") || strings.Contains(lowerName, "login") || strings.Contains(lowerName, "author"):
		return "admin"
	case strings.Contains(lowerName, "pass") || strings.Contains(lowerName, "secret"):
		return "Password123!"
	case strings.Contains(lowerName, "search") || strings.Contains(lowerName, "query") || lowerName == "q":
		return "test"
	default:
		return "akca"
	}
}

func addSelectValues(values url.Values, name string, selectNode *html.Node) {
	var options []*html.Node
	var walkOptions func(*html.Node, bool)
	walkOptions = func(n *html.Node, disabled bool) {
		for child := n.FirstChild; child != nil; child = child.NextSibling {
			if child.Type == html.ElementNode && child.Data == "optgroup" {
				walkOptions(child, disabled || hasNodeAttr(child, "disabled"))
				continue
			}
			if child.Type != html.ElementNode || child.Data != "option" || disabled || hasNodeAttr(child, "disabled") {
				continue
			}
			options = append(options, child)
		}
	}
	walkOptions(selectNode, false)
	multiple := hasNodeAttr(selectNode, "multiple")
	var selected []*html.Node
	for _, option := range options {
		if hasNodeAttr(option, "selected") {
			if !multiple {
				selected = nil
			}
			selected = append(selected, option)
		}
	}
	if len(selected) == 0 && !multiple && len(options) > 0 {
		selected = options[:1]
	}
	for _, option := range selected {
		value := nodeAttr(option, "value")
		if !hasNodeAttr(option, "value") {
			value = strings.Join(strings.Fields(nodeTextContent(option)), " ")
		}
		addFormValue(values, name, value)
	}
}

func buildFormRequestTemplate(rawURL, method, enctype string, fields url.Values) *RequestTemplate {
	tmpl := &RequestTemplate{Method: method, URL: rawURL}
	if len(fields) == 0 {
		return tmpl
	}
	if method == http.MethodGet {
		u, err := url.Parse(rawURL)
		if err != nil {
			return tmpl
		}
		q := url.Values{}
		for key, vals := range fields {
			for _, value := range vals {
				q.Add(key, value)
			}
		}
		u.RawQuery = q.Encode()
		tmpl.URL = u.String()
		return tmpl
	}

	if strings.Contains(enctype, "multipart") {
		var buf bytes.Buffer
		mw := multipart.NewWriter(&buf)
		for key, vals := range fields {
			for _, value := range vals {
				_ = mw.WriteField(key, value)
			}
		}
		_ = mw.Close()
		tmpl.Body = buf.String()
		tmpl.ContentType = mw.FormDataContentType()
	} else if strings.Contains(enctype, "json") {
		doc := make(map[string]interface{})
		for key, vals := range fields {
			if len(vals) == 1 {
				doc[key] = vals[0]
			} else {
				doc[key] = vals
			}
		}
		raw, _ := json.Marshal(doc)
		tmpl.Body = string(raw)
		tmpl.ContentType = "application/json"
	} else {
		tmpl.Body = fields.Encode()
		tmpl.ContentType = "application/x-www-form-urlencoded"
	}
	tmpl.Headers = map[string]string{"Content-Type": tmpl.ContentType}
	return tmpl
}
