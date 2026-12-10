package verification

import (
	"strings"

	"golang.org/x/net/html"
)

func CheckDOMPresence(html, payload string) bool {
	return strings.Contains(html, payload)
}

// CheckDOMExecution checks rendered markup for a DOM marker. Text, comments
// and inert subtrees do not count. The marker alone does not establish that
// the browser executed code; callers must compare it with their controls.
func CheckDOMExecution(markup string) bool {
	lower := strings.ToLower(markup)
	for _, marker := range domXSSMarkers {
		if strings.Contains(lower, marker) {
			doc, err := html.Parse(strings.NewReader(markup))
			return err == nil && hasDOMExecutionMarker(doc)
		}
	}
	return false
}

func hasDOMExecutionMarker(node *html.Node) bool {
	if node.Type == html.ElementNode {
		switch node.Data {
		case "template", "noscript", "script", "style", "textarea", "title":
			return false
		}
		for _, attr := range node.Attr {
			if attr.Namespace != "" {
				continue
			}
			value := strings.ToLower(attr.Val)
			switch attr.Key {
			case "data-akca-xss":
				if value == "executed" {
					return true
				}
			case "id", "class":
				if value == "akca-xss-confirmed" {
					return true
				}
			}
		}
	}
	for child := node.FirstChild; child != nil; child = child.NextSibling {
		if hasDOMExecutionMarker(child) {
			return true
		}
	}
	return false
}

var domXSSMarkers = []string{
	`data-akca-xss="executed"`,
	`data-akca-xss='executed'`,
	`class="akca-xss-confirmed"`,
	`id="akca-xss-confirmed"`,
}

// DOMXSSPayloads returns the primary payload and alternative payloads that
// use different DOM mutation techniques to handle various CSP configurations.
func DOMXSSPayloads() []string {
	return []string{
		`<script>document.documentElement.setAttribute('data-akca-xss','executed')</script>`,
		`<img src=x onerror="document.documentElement.setAttribute('data-akca-xss','executed')">`,
		`<svg/onload="document.documentElement.className='akca-xss-confirmed'">`,
		`<details open ontoggle="document.documentElement.id='akca-xss-confirmed'">`,
	}
}

// DOMXSSPayload returns the primary DOM XSS verification payload.
// Kept for backward compatibility.
func DOMXSSPayload() string {
	return DOMXSSPayloads()[0]
}

func SeparateDOMExecution(present, executed bool) (ConfidenceLevel, DowngradeReason) {
	if executed {
		return Confirmed, ""
	}
	if present {
		return Potential, ReasonDOMPresenceOnly
	}
	return NeedsManualReview, ""
}
