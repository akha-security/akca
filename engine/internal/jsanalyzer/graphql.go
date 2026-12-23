package jsanalyzer

import (
	"encoding/json"
	"net/http"
	"net/url"
	"regexp"
	"strings"

	"github.com/akha-security/akca/engine/internal/storage"
)

const (
	maxGraphQLOpsPerBundle = 15
	maxGraphQLQueryBytes   = 8 * 1024
)

var (
	reGraphQLOpHeader = regexp.MustCompile(`\b(query|mutation)\s+([A-Za-z_][A-Za-z0-9_]*)\s*(\([^)]{0,1000}\))?\s*\{`)
	reGraphQLVarDecl  = regexp.MustCompile(`\$([A-Za-z_][A-Za-z0-9_]*)\s*:\s*(\[?\s*[A-Za-z_][A-Za-z0-9_]*!?\]?!?)`)
	reGraphQLField    = regexp.MustCompile(`[A-Za-z_][A-Za-z0-9_]*`)
)

// ExtractGraphQLOperations discovers named GraphQL queries and mutations
// embedded inside JavaScript bundles (template literals, raw strings, or
// JSON-escaped strings) and attaches ready-to-probe POST JSON RequestTemplates.
func ExtractGraphQLOperations(jsURL, content string, existing []ExtractedEndpoint) []ExtractedEndpoint {
	type rawOp struct {
		kind string
		name string
		vars string
		body string
	}
	var ops []rawOp
	seen := map[string]struct{}{}

	scan := func(text string) {
		for _, loc := range reGraphQLOpHeader.FindAllStringSubmatchIndex(text, -1) {
			if len(ops) >= maxGraphQLOpsPerBundle {
				return
			}
			if len(loc) < 8 ||
				loc[0] < 0 || loc[1] <= 0 || loc[1] > len(text) ||
				loc[2] < 0 || loc[3] < loc[2] || loc[3] > len(text) ||
				loc[4] < 0 || loc[5] < loc[4] || loc[5] > len(text) {
				continue
			}
			kind := text[loc[2]:loc[3]]
			name := text[loc[4]:loc[5]]
			varsRaw := ""
			if loc[6] >= 0 && loc[7] >= loc[6] && loc[7] <= len(text) {
				varsRaw = text[loc[6]:loc[7]]
			}
			key := strings.ToLower(kind) + ":" + name
			if _, dup := seen[key]; dup {
				continue
			}
			openBrace := loc[1] - 1
			if openBrace < 0 || openBrace >= len(text) {
				continue
			}
			closeBrace := findBalancedBrace(text, openBrace, maxGraphQLQueryBytes)
			if closeBrace <= openBrace || closeBrace >= len(text) {
				continue
			}
			selection := strings.TrimSpace(text[openBrace+1 : closeBrace])
			if selection == "" || !reGraphQLField.MatchString(selection) {
				continue
			}
			// Reject obvious JS code blocks that happen to contain "query Foo() {"
			if !looksLikeGraphQLSelection(selection) {
				continue
			}
			query := strings.TrimSpace(text[loc[0] : closeBrace+1])
			seen[key] = struct{}{}
			ops = append(ops, rawOp{kind: kind, name: name, vars: varsRaw, body: query})
		}
	}

	scan(content)
	if len(ops) < maxGraphQLOpsPerBundle && (strings.Contains(content, `\"`) || strings.Contains(content, `\n`)) {
		unescaped := strings.ReplaceAll(content, `\n`, "\n")
		unescaped = strings.ReplaceAll(unescaped, `\t`, " ")
		unescaped = strings.ReplaceAll(unescaped, `\"`, `"`)
		unescaped = strings.ReplaceAll(unescaped, `\\`, `\`)
		scan(unescaped)
	}

	if len(ops) == 0 {
		return nil
	}

	gqlURL := resolveGraphQLTargetURL(jsURL, existing)
	out := make([]ExtractedEndpoint, 0, len(ops))
	for i, op := range ops {
		targetURL := gqlURL
		if i > 0 {
			sep := "?"
			if strings.Contains(targetURL, "?") {
				sep = "&"
			}
			targetURL = targetURL + sep + "operationName=" + url.QueryEscape(op.name)
		}
		vars := synthesizeGraphQLVariables(op.vars)
		payload := map[string]interface{}{
			"operationName": op.name,
			"query":         op.body,
		}
		if len(vars) > 0 {
			payload["variables"] = vars
		} else {
			payload["variables"] = map[string]interface{}{}
		}
		bodyBytes, err := json.Marshal(payload)
		if err != nil {
			continue
		}
		out = append(out, ExtractedEndpoint{
			URL:        targetURL,
			Method:     http.MethodPost,
			Template:   targetURL,
			Source:     "graphql_operation",
			Extraction: "ast",
			Confidence: 0.88,
			Why:        "embedded GraphQL " + strings.ToLower(op.kind) + " " + op.name,
			RequestTemplate: &storage.DiscoveryRequestTemplate{
				Method:      http.MethodPost,
				URL:         targetURL,
				ContentType: "application/json",
				Body:        string(bodyBytes),
				Headers:     map[string]string{"Content-Type": "application/json"},
			},
		})
	}
	return out
}

func findBalancedBrace(src string, openIdx, maxBytes int) int {
	if openIdx < 0 || openIdx >= len(src) || src[openIdx] != '{' {
		return -1
	}
	limit := openIdx + maxBytes
	if limit > len(src) {
		limit = len(src)
	}
	depth := 0
	for i := openIdx; i < limit; i++ {
		switch src[i] {
		case '{':
			depth++
		case '}':
			depth--
			if depth == 0 {
				return i
			}
		}
	}
	return -1
}

func looksLikeGraphQLSelection(selection string) bool {
	// JS control-flow keywords or semicolons indicate a JS function body, not GraphQL.
	for _, reject := range []string{";", "return ", "const ", "let ", "var ", "=>", "function(", "function (", "this."} {
		if strings.Contains(selection, reject) {
			return false
		}
	}
	return true
}

func resolveGraphQLTargetURL(jsURL string, existing []ExtractedEndpoint) string {
	for _, ep := range existing {
		lower := strings.ToLower(ep.URL)
		if strings.Contains(lower, "graphql") && !strings.HasSuffix(lower, ".js") {
			if resolved, err := resolveReference(jsURL, ep.URL); err == nil && resolved != "" {
				return resolved
			}
		}
	}
	if u, err := url.Parse(jsURL); err == nil && u.Scheme != "" && u.Host != "" {
		return u.Scheme + "://" + u.Host + "/graphql"
	}
	return "/graphql"
}

func synthesizeGraphQLVariables(varsDecl string) map[string]interface{} {
	if varsDecl == "" {
		return nil
	}
	out := map[string]interface{}{}
	for _, m := range reGraphQLVarDecl.FindAllStringSubmatch(varsDecl, -1) {
		name := m[1]
		gqlType := strings.TrimSpace(strings.TrimSuffix(m[2], "!"))
		if strings.HasPrefix(gqlType, "[") {
			out[name] = []interface{}{}
			continue
		}
		switch strings.ToLower(gqlType) {
		case "id":
			out[name] = "1"
		case "int":
			out[name] = 1
		case "float":
			out[name] = 1.0
		case "boolean":
			out[name] = false
		case "string":
			out[name] = synthesizeStringForVarName(name)
		default:
			out[name] = map[string]interface{}{}
		}
	}
	return out
}

func synthesizeStringForVarName(name string) string {
	lower := strings.ToLower(name)
	switch {
	case strings.Contains(lower, "email"):
		return "user@example.com"
	case strings.Contains(lower, "url") || strings.Contains(lower, "uri") || strings.Contains(lower, "redirect") || strings.Contains(lower, "callback"):
		return "https://example.com"
	case strings.Contains(lower, "uuid"):
		return "00000000-0000-0000-0000-000000000001"
	case strings.Contains(lower, "name") || strings.Contains(lower, "title"):
		return "test"
	default:
		return "test"
	}
}
