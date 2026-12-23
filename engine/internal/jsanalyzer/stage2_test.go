package jsanalyzer

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/akha-security/akca/engine/internal/config"
	"github.com/akha-security/akca/engine/internal/httpclient"
	"github.com/akha-security/akca/engine/internal/queue"
	"github.com/akha-security/akca/engine/internal/ratelimit"
	"github.com/akha-security/akca/engine/internal/scope"
	"github.com/akha-security/akca/engine/internal/storage"
	"github.com/akha-security/akca/engine/internal/testfixtures"
	"github.com/akha-security/akca/engine/internal/urlutil"
)

func TestHeuristicTemplateRouteExtractionRegression(t *testing.T) {
	js := "const route = `/api/v1/users/${userId}/orders`; const r2 = `/api/v2/items/${item.id}`;"
	eps := ExtractHeuristic(js)
	var foundUser, foundItem bool
	for _, ep := range eps {
		if ep.Source != "template_literal" {
			continue
		}
		if ep.URL == "/api/v1/users/{userId}/orders" {
			foundUser = true
		}
		if ep.URL == "/api/v2/items/{param}" {
			foundItem = true
		}
		if !urlutil.IsPlausibleEndpointURL("https://example.test" + ep.URL) {
			t.Fatalf("extracted template literal URL rejected by urlutil: %q", ep.URL)
		}
	}
	if !foundUser || !foundItem {
		t.Fatalf("expected template literal routes to be extracted (foundUser=%v foundItem=%v), got %+v", foundUser, foundItem, eps)
	}
}

func TestBundlerChunkMapAndViteExtraction(t *testing.T) {
	webpackRuntime := `
		__webpack_require__.p = "/static/js/";
		__webpack_require__.u = function(e) {
			return ({0:"admin",1:"billing"}[e]||e) + "." + {0:"a1b2c3d4",1:"e5f6a7b8"}[e] + ".chunk.js";
		};
		const __vite__mapDeps = (i, m=__vite__mapDeps, d=(m.f||(m.f=["assets/SecretPanel-12ab34cd.js","assets/style.css","node_modules/lib/index.js"]))) => i.map(i=>d[i]);
	`
	chunks := ExtractBundlerChunks("https://example.test/runtime.js", webpackRuntime)
	got := map[string]string{}
	for _, c := range chunks {
		got[c.URL] = c.Source
	}
	for _, want := range []string{
		"https://example.test/static/js/admin.a1b2c3d4.chunk.js",
		"https://example.test/static/js/billing.e5f6a7b8.chunk.js",
		"https://example.test/assets/SecretPanel-12ab34cd.js",
	} {
		if _, ok := got[want]; !ok {
			t.Fatalf("missing expected bundler chunk %q in %+v", want, got)
		}
	}
	for u := range got {
		if strings.Contains(u, ".css") || strings.Contains(u, "node_modules") {
			t.Fatalf("excluded asset leaked into chunk list: %q", u)
		}
	}
}

func TestAnalyzerTraversesWebpackChunkMapEndToEnd(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/runtime.js":
			_, _ = w.Write([]byte(`__webpack_require__.p="/chunks/";__webpack_require__.u=e=>({7:"hidden-admin"}[e]||e)+"."+{7:"deadbeef"}[e]+".chunk.js";`))
		case "/chunks/hidden-admin.deadbeef.chunk.js":
			_, _ = w.Write([]byte(`fetch("/api/v2/admin/audit-logs", {method:"POST", body:JSON.stringify({days:7})});`))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	cfg := config.DefaultScanConfig()
	cfg.IncludeDomains = []string{"127.0.0.1"}
	sc := scope.NewEngine(cfg)
	client, err := httpclient.New(cfg, sc, ratelimit.New(1000, 1000))
	if err != nil {
		t.Fatal(err)
	}
	db, err := storage.Open(t.TempDir() + "/webpack.db")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	_ = db.Migrate()
	_ = db.EnsureScan("webpack-e2e")

	a := New("webpack-e2e", client, sc, db, queue.NewRequestQueue(), nil)
	if err := a.Run(context.Background(), []string{srv.URL + "/runtime.js"}); err != nil {
		t.Fatal(err)
	}
	eps, err := db.ListJSDiscoveredAPIEndpoints("webpack-e2e", 0)
	if err != nil {
		t.Fatal(err)
	}
	for _, ep := range eps {
		if ep.URL == srv.URL+"/api/v2/admin/audit-logs" && ep.Method == "POST" && strings.Contains(ep.Body, "days") {
			return
		}
	}
	t.Fatalf("expected endpoint from webpack lazy chunk, got %+v", eps)
}

func TestSourceMapDeepExtractionRemoteInlineHeaderAndTail(t *testing.T) {
	secret := testfixtures.GitHubToken()
	remoteMap := map[string]interface{}{
		"version": 3,
		"sources": []string{
			"node_modules/react/index.js",
			"src/pages/api/admin/users/[id].ts",
			"src/api/client.ts",
		},
		"sourcesContent": []interface{}{
			`fetch("/api/should-skip-node-modules")`,
			`export default function handler() {}`,
			`fetch("/api/v2/internal-export", {method:"POST", body:JSON.stringify({format:"json"})}); const tok="` + secret + `";`,
		},
	}
	remoteMapJSON, _ := json.Marshal(remoteMap)

	inlineMap := map[string]interface{}{
		"version":        3,
		"sources":        []string{"src/inline.ts"},
		"sourcesContent": []string{`fetch("/api/v2/inline-secret-route");`},
	}
	inlineMapJSON, _ := json.Marshal(inlineMap)
	inlineURI := "data:application/json;charset=utf-8;base64," + base64.StdEncoding.EncodeToString(inlineMapJSON)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/big.js":
			w.Header().Set("Content-Type", "application/javascript")
			w.Header().Set("X-SourceMap", "/big.js.map")
			// Exceeds Analyzer.maxBytes (4096 in this test) so trailing inline
			// sourceMappingURL sits strictly in the tail window beyond PrepareContent.
			body := strings.Repeat("var a=1;", 1024) + "\n//# sourceMappingURL=" + inlineURI
			_, _ = w.Write([]byte(body))
		case "/big.js.map":
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write(remoteMapJSON)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	cfg := config.DefaultScanConfig()
	cfg.IncludeDomains = []string{"127.0.0.1"}
	sc := scope.NewEngine(cfg)
	client, err := httpclient.New(cfg, sc, ratelimit.New(1000, 1000))
	if err != nil {
		t.Fatal(err)
	}
	db, err := storage.Open(t.TempDir() + "/sourcemap.db")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	_ = db.Migrate()
	_ = db.EnsureScan("sm-deep")

	a := New("sm-deep", client, sc, db, nil, nil)
	a.maxBytes = 4096
	res, err := a.DownloadAndAnalyze(context.Background(), srv.URL+"/big.js")
	if err != nil {
		t.Fatal(err)
	}
	if len(res.SourceMaps) != 2 {
		t.Fatalf("expected both header remote map and trailing inline map, got %+v", res.SourceMaps)
	}

	var foundExport, foundInline, foundRoute, leakedNodeModules bool
	for _, ep := range res.Endpoints {
		if strings.Contains(ep.URL, "internal-export") && ep.Method == "POST" {
			foundExport = true
		}
		if strings.Contains(ep.URL, "inline-secret-route") {
			foundInline = true
		}
		if ep.URL == "/api/admin/users/{id}" {
			foundRoute = true
		}
		if strings.Contains(ep.URL, "should-skip-node-modules") {
			leakedNodeModules = true
		}
	}
	if !foundExport || !foundInline || !foundRoute || leakedNodeModules {
		t.Fatalf("unexpected sourcemap endpoints (export=%v inline=%v route=%v leaked=%v): %+v",
			foundExport, foundInline, foundRoute, leakedNodeModules, res.Endpoints)
	}

	foundSecret := false
	for _, s := range res.Secrets {
		if s.Value == secret {
			foundSecret = true
		}
	}
	if !foundSecret {
		t.Fatalf("expected secret extracted from sourcemap sourcesContent, got %+v", res.Secrets)
	}
}

func TestEmbeddedGraphQLOperationExtractionAndDedupeTemplateMerge(t *testing.T) {
	js := `
		const endpoint = "/api/graphql";
		const q1 = gql` + "`query GetUser($id: ID!, $withPosts: Boolean) { user(id: $id) { id email posts @include(if: $withPosts) { title } } }`" + `;
		const m1 = "{\"query\":\"mutation UpdateProfile($email: String!, $age: Int) { updateProfile(email: $email, age: $age) { ok } }\"}";
		function query FakeJS() { const x = 1; return x; }
	`
	eps := ExtractGraphQLOperations("https://example.test/app.js", js, []ExtractedEndpoint{{URL: "/api/graphql", Method: "POST"}})
	if len(eps) != 2 {
		t.Fatalf("expected 2 GraphQL operations (skipping fake JS block), got %+v", eps)
	}
	if eps[0].URL != "https://example.test/api/graphql" || !strings.Contains(eps[1].URL, "?operationName=UpdateProfile") {
		t.Fatalf("expected distinct GraphQL URLs with operationName, got %q and %q", eps[0].URL, eps[1].URL)
	}
	var payload map[string]interface{}
	if err := json.Unmarshal([]byte(eps[1].RequestTemplate.Body), &payload); err != nil {
		t.Fatalf("invalid GraphQL JSON body: %v", err)
	}
	vars := payload["variables"].(map[string]interface{})
	if vars["email"] != "user@example.com" || vars["age"] != float64(1) {
		t.Fatalf("unexpected synthesized GraphQL variables: %+v", vars)
	}

	// Verify DeduplicateSemantic preserves RequestTemplate when higher-confidence duplicate lacks one.
	merged := DeduplicateSemantic([]ExtractedEndpoint{
		{
			URL: "https://example.test/api/orders", Method: "POST", Confidence: 0.7,
			RequestTemplate: &storage.DiscoveryRequestTemplate{
				Method: "POST", URL: "https://example.test/api/orders",
				Body: `{"item":"book"}`, ContentType: "application/json",
				Headers: map[string]string{"X-Test": "1"},
			},
		},
		{URL: "https://example.test/api/orders", Method: "POST", Confidence: 0.9},
	})
	if len(merged) != 1 || merged[0].RequestTemplate == nil || merged[0].RequestTemplate.Body != `{"item":"book"}` || merged[0].RequestTemplate.Headers["X-Test"] != "1" {
		t.Fatalf("DeduplicateSemantic dropped RequestTemplate: %+v", merged)
	}
}

func TestJSAnalyzerPrefixTruncationAndNilGuardsNeverPanic(t *testing.T) {
	sample := `
		__webpack_require__.p = "/assets/";
		__webpack_require__.u = e => "" + ({12:"chunkA",34:"chunkB"}[e]||e) + "." + {12:"deadbeef",34:"cafebabe"}[e] + ".js";
		const q = gql` + "`query GetUser($id: ID!) { user(id: $id) { id email } }`" + `;
		const route = ` + "`/api/v1/users/${userId}/orders`" + `;
		//# sourceMappingURL=app.js.map
		{"version":3,"sources":["src/pages/api/users/[id].ts"],"sourcesContent":["export default function h(){ fetch('/api/x'); }"]}
	`
	for i := 0; i <= len(sample); i++ {
		prefix := sample[:i]
		_ = ExtractBundlerChunks("https://example.test/app.js", prefix)
		_ = ExtractGraphQLOperations("https://example.test/app.js", prefix, nil)
		_ = ExtractHeuristic(prefix)
		_, _ = ParseSourceMap(prefix)
	}

	if got := submatch("abc", []int{0, 10}, 0); got != "" {
		t.Fatalf("expected empty string for out-of-bounds end, got %q", got)
	}
	if got := submatch("abc", []int{0, 1}, 5); got != "" {
		t.Fatalf("expected empty string for out-of-bounds group, got %q", got)
	}
	if got := submatch("abc", []int{0, 1}, -1); got != "" {
		t.Fatalf("expected empty string for negative group, got %q", got)
	}

	a := &Analyzer{}
	res := a.AnalyzeContent("https://example.test/app.js", sample)
	if _, err := a.DownloadAndAnalyze(context.Background(), "https://example.test/app.js"); err != nil {
		t.Fatalf("unexpected error with zero-value Analyzer: %v", err)
	}
	if err := a.Run(context.Background(), []string{"https://example.test/app.js"}); err != nil {
		t.Fatalf("unexpected Run error with zero-value Analyzer: %v", err)
	}
	if err := a.publishResult(res); err != nil {
		t.Fatalf("unexpected publishResult error with zero-value Analyzer: %v", err)
	}
}
