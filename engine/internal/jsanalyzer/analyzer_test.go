package jsanalyzer

import (
	"strings"
	"testing"

	"github.com/akha-security/akca/engine/internal/testfixtures"
)

func TestASTAndHeuristicExtraction(t *testing.T) {
	js := `
fetch("/api/v1/users");
axios.post("/graphql");
const x = "/internal/only-ast";
`
	ast := ExtractASTLite(js)
	heur := ExtractHeuristic(js)
	if len(ast) == 0 {
		t.Fatal("expected ast extraction")
	}
	if len(heur) == 0 {
		t.Fatal("expected heuristic extraction")
	}
}

func TestMinifiedFallbackExtraction(t *testing.T) {
	minified := `!function(){fetch("/api/x");new WebSocket("wss://example.com/live")}();`
	eps := ExtractHeuristic(minified)
	if len(eps) < 2 {
		t.Fatalf("expected minified endpoints, got %d", len(eps))
	}
}

func TestRouteManifestExtraction(t *testing.T) {
	js := `__NEXT_DATA__ = {"props":{},"pathname":"/dashboard"}; window.__NUXT__={};`
	eps := ExtractHeuristic(js)
	found := false
	for _, ep := range eps {
		if strings.Contains(ep.URL, "dashboard") || strings.Contains(ep.Source, "nuxt") {
			found = true
		}
	}
	if !found {
		t.Fatalf("expected manifest routes, got %v", eps)
	}
}

func TestSecretRedaction(t *testing.T) {
	awsKey := testfixtures.AWSDetectableAccessKey()
	js := `const key = "` + awsKey + `"; const token = "` + testfixtures.GitHubToken() + `";`
	secrets := DetectSecrets(js)
	if len(secrets) < 2 {
		t.Fatalf("expected secrets, got %d", len(secrets))
	}
	for _, s := range secrets {
		if s.Redacted != s.Value {
			t.Fatalf("secret was unexpectedly masked: got %q want %q", s.Redacted, s.Value)
		}
	}
}

func TestExpandedSecretDetection(t *testing.T) {
	js := `
const google = "` + testfixtures.GoogleAPIKey() + `";
const stripe = "` + testfixtures.StripeSecretKey() + `";
const slack = "` + testfixtures.SlackWebhook() + `";
const dbURL = "https://admin:secretPass123@db.internal.example.com";
const openai = "` + testfixtures.OpenAIKey() + `";
const placeholder = { api_key: "your_api_key_here_value" };
`
	secrets := DetectSecrets(js)
	got := map[string]bool{}
	for _, s := range secrets {
		got[s.Kind] = true
		if s.Redacted != s.Value {
			t.Fatalf("credential was unexpectedly masked: %s", s.Redacted)
		}
	}
	for _, want := range []string{"google_api_key", "stripe_secret_key", "slack_webhook", "basic_auth_url", "openai_key"} {
		if !got[want] {
			t.Fatalf("expected secret kind %q, got %v", want, got)
		}
	}
	if got["api_key"] {
		t.Fatal("placeholder api_key should have been filtered out")
	}
}

func TestConfigURLAndInternalPathExtraction(t *testing.T) {
	js := `
const cfg = { baseURL: "https://api.internal.example.com/v2", apiUrl: "/api/v3" };
import("./secret-internal-module.js");
`
	heur := ExtractHeuristic(js)
	foundConfig := false
	for _, ep := range heur {
		if ep.Source == "config" {
			foundConfig = true
		}
	}
	if !foundConfig {
		t.Fatalf("expected config-style API URL endpoint, got %v", heur)
	}
	paths := DetectInternalPaths(js)
	if len(paths) == 0 || paths[0].Kind != "internal" {
		t.Fatalf("expected internal path detection, got %v", paths)
	}
}

func TestConfidenceFiltering(t *testing.T) {
	eps := []ExtractedEndpoint{
		{URL: "/api/users", Method: "GET", Confidence: 0.9},
		{URL: "x", Method: "GET", Confidence: 0.2},
	}
	filtered := FilterByConfidence(eps, MinConfidence)
	if len(filtered) != 1 {
		t.Fatalf("expected 1 endpoint after filter, got %d", len(filtered))
	}
}

func TestSemanticDeduplication(t *testing.T) {
	eps := []ExtractedEndpoint{
		{URL: "/users/123", Method: "GET", Confidence: 0.7},
		{URL: "/users/456", Method: "GET", Confidence: 0.8},
	}
	deduped := DeduplicateSemantic(eps)
	if len(deduped) != 1 {
		t.Fatalf("expected semantic dedupe to 1, got %d", len(deduped))
	}
	if deduped[0].Confidence != 0.8 {
		t.Fatalf("expected highest confidence kept, got %v", deduped[0].Confidence)
	}
}

func TestLargeFilePreviewHandling(t *testing.T) {
	huge := strings.Repeat("a", DefaultMaxJSBytes+1000) + `fetch("/api/huge");`
	content, truncated, previewOnly := PrepareContent(huge, DefaultMaxJSBytes, DefaultPreviewBytes)
	if !truncated || !previewOnly {
		t.Fatalf("expected truncated preview, truncated=%v previewOnly=%v", truncated, previewOnly)
	}
	if len(content) != DefaultMaxJSBytes {
		t.Fatalf("expected full analysis budget %d, got %d", DefaultMaxJSBytes, len(content))
	}
}

func TestSourceMapDetection(t *testing.T) {
	js := `//# sourceMappingURL=app.js.map`
	maps := DetectSourceMaps("https://example.com/app.js", js)
	if len(maps) != 1 || maps[0].URL != "app.js.map" {
		t.Fatalf("unexpected source maps: %v", maps)
	}
}

func TestASTLiteRejectsMIMEAndNonDependencyJSNoise(t *testing.T) {
	js := `
const mimes = ["application/json", "text/html", "image/png"];
const dates = ["2026/04/17", "America/New_York", "<div></div", "foo/bar"];
const real = ["/api/v1/users", "https://app.test/graphql", "./chunk.js"];
`
	ast := ExtractASTLite(js)
	got := make(map[string]bool, len(ast))
	for _, ep := range ast {
		got[ep.URL] = true
	}
	for _, noise := range []string{"application/json", "text/html", "image/png", "2026/04/17", "America/New_York", "<div></div", "foo/bar"} {
		if got[noise] {
			t.Fatalf("ExtractASTLite must reject noise literal %q; got=%v", noise, got)
		}
	}
	for _, want := range []string{"/api/v1/users", "https://app.test/graphql", "./chunk.js"} {
		if !got[want] {
			t.Fatalf("ExtractASTLite must accept endpoint %q; got=%v", want, got)
		}
	}

	if javascriptDependency(ExtractedEndpoint{URL: "/node_modules/pkg/index.js", Source: "ast_literal"}) {
		t.Fatal("node_modules asset must not be scheduled as recursive JS dependency")
	}
	if javascriptDependency(ExtractedEndpoint{URL: "/locales/en.js", Source: "ast_literal"}) {
		t.Fatal("locale asset must not be scheduled as recursive JS dependency")
	}
	if javascriptDependency(ExtractedEndpoint{URL: "foo.js", Source: "ast_literal"}) {
		t.Fatal("bare filename ast literal must not be treated as a JS dependency")
	}
	if !javascriptDependency(ExtractedEndpoint{URL: "/assets/app.js", Source: "ast_literal"}) {
		t.Fatal("expected root-relative /assets/app.js to be treated as a JS dependency")
	}
	if !javascriptDependency(ExtractedEndpoint{URL: "./lazy.js", Source: "dynamic_import"}) {
		t.Fatal("expected explicit dynamic_import source to be treated as a JS dependency")
	}
}
