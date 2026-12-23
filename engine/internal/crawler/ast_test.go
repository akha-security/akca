package crawler

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestASTJSONBodyKeepsPropertyNamesWithoutValuesAsParameters(t *testing.T) {
	eps := ExtractASTFromJSBundle("https://example.test/app.js", `fetch("/api/save", {method:"POST", body:JSON.stringify({name:"alice", tags:["one","two"], meta:{role:"member"}, token})});`)
	if len(eps) != 1 || eps[0].RequestTemplate == nil {
		t.Fatalf("missing JSON request: %+v", eps)
	}
	var body map[string]interface{}
	if err := json.Unmarshal([]byte(eps[0].RequestTemplate.Body), &body); err != nil {
		t.Fatal(err)
	}
	if len(body) != 4 {
		t.Fatalf("values were invented as parameter names: %+v", body)
	}
	for _, key := range []string{"name", "tags", "meta", "token"} {
		if _, ok := body[key]; !ok {
			t.Fatalf("property %q was lost: %+v", key, body)
		}
	}
}

func astURLs(eps []DiscoveredEndpoint) map[string]string {
	out := map[string]string{}
	for _, ep := range eps {
		out[ep.URL] = ep.Method
	}
	return out
}

func TestASTExtractionCallSites(t *testing.T) {
	js := `
		fetch(
			"/api/v1/users"
		);
		axios.post("/api/v1/orders", {});
		axios({ url: "/api/v1/config", method: "PUT" });
		const xhr = new XMLHttpRequest();
		xhr.open("DELETE", "/api/v1/items/42");
		const ws = new WebSocket("wss://example.com/live");
		new EventSource("/api/v1/stream");
		import("/chunks/lazy.js");
		$.ajax({ url: "/api/v1/jq", method: "POST" });
	`
	eps := ExtractASTFromJSBundle("https://example.com/app.js", js)
	got := astURLs(eps)

	checks := []struct {
		urlSuffix string
		method    string
	}{
		{"/api/v1/users", "GET"},
		{"/api/v1/orders", "POST"},
		{"/api/v1/config", "PUT"},
		{"/api/v1/items/42", "DELETE"},
		{"/live", "GET"},
		{"/api/v1/stream", "GET"},
		{"/chunks/lazy.js", "GET"},
		{"/api/v1/jq", "POST"},
	}
	for _, c := range checks {
		found := false
		for u, m := range got {
			if strings.HasSuffix(u, c.urlSuffix) && m == c.method {
				found = true
				break
			}
		}
		if !found {
			t.Errorf("expected %s %s in AST extraction, got %v", c.method, c.urlSuffix, got)
		}
	}
}

func TestASTTemplateLiteralPrefix(t *testing.T) {
	js := "fetch(`/api/v1/users/${id}/profile`);"
	eps := ExtractASTFromJSBundle("https://example.com/app.js", js)
	if len(eps) == 0 {
		t.Fatal("expected template-literal endpoint to be extracted")
	}
	if !strings.HasSuffix(eps[0].URL, "/api/v1/users/%7Bparam%7D/profile") && !strings.HasSuffix(eps[0].URL, "/api/v1/users/{param}/profile") {
		t.Fatalf("expected preserved template literal route, got %s", eps[0].URL)
	}
}

func TestASTIgnoresComments(t *testing.T) {
	js := `
		// fetch("/api/should-be-ignored");
		/* axios.get("/api/also-ignored"); */
		fetch("/api/real");
	`
	eps := ExtractASTFromJSBundle("https://example.com/app.js", js)
	for _, ep := range eps {
		if strings.Contains(ep.URL, "ignored") {
			t.Fatalf("commented-out call should be ignored, got %s", ep.URL)
		}
	}
	if len(eps) != 1 {
		t.Fatalf("expected exactly 1 real endpoint, got %v", eps)
	}
}

func TestASTExtractsHeaders(t *testing.T) {
	js := `
		fetch("/api/v1/secure", {
			method: "POST",
			headers: {
				"Authorization": "Bearer token123",
				"Content-Type": "application/json"
			},
			body: "{}"
		});
	`
	eps := ExtractASTFromJSBundle("https://example.com/app.js", js)
	if len(eps) != 1 {
		t.Fatalf("expected 1 endpoint, got %d", len(eps))
	}
	tmpl := eps[0].RequestTemplate
	if tmpl == nil {
		t.Fatal("expected request template to be populated")
	}
	if tmpl.Headers["Authorization"] != "Bearer token123" {
		t.Fatalf("expected Authorization header, got: %v", tmpl.Headers)
	}
	if tmpl.ContentType != "application/json" {
		t.Fatalf("expected Content-Type application/json, got: %q", tmpl.ContentType)
	}
}

func TestASTClientInstanceConstantsAndSchemas(t *testing.T) {
	js := `
		const API_BASE = "/api/v2";
		const api = axios.create({
			baseURL: "/internal/v3",
			headers: { "X-Tenant-Id": "acme" }
		});
		api.post("/orders", { itemId, qty: 2, email: userEmail, isUrgent: true }, {
			headers: { "X-CSRF-Token": "tok123" }
		});
		fetch(API_BASE + "/users/" + userId + "/settings", {
			method: "PATCH",
			body: new URLSearchParams({ theme: "dark", locale: lang })
		});
		fetch(` + "`${API_BASE}/projects/${projectId}`" + `);
		axios.defaults.baseURL = "/legacy";
		axios.get("/reports", { params: { format: "csv", year: 2026 } });
		ky.post("/api/v2/webhooks", {
			json: { callbackUrl: target, active: false },
			headers: { "X-Hook-Version": "2" }
		});
	`
	eps := ExtractASTFromJSBundle("https://example.test/app.js", js)
	find := func(method, contains string) *DiscoveredEndpoint {
		for i := range eps {
			if eps[i].Method == method && strings.Contains(eps[i].URL, contains) {
				return &eps[i]
			}
		}
		return nil
	}

	orders := find("POST", "/internal/v3/orders")
	if orders == nil || orders.RequestTemplate == nil {
		t.Fatalf("expected axios.create POST /internal/v3/orders with template, got %+v", eps)
	}
	if orders.RequestTemplate.Headers["X-Tenant-Id"] != "acme" || orders.RequestTemplate.Headers["X-CSRF-Token"] != "tok123" {
		t.Fatalf("expected merged instance + call headers, got %+v", orders.RequestTemplate.Headers)
	}
	var orderBody map[string]interface{}
	if err := json.Unmarshal([]byte(orders.RequestTemplate.Body), &orderBody); err != nil {
		t.Fatalf("invalid order JSON body %q: %v", orders.RequestTemplate.Body, err)
	}
	if orderBody["qty"] != float64(2) || orderBody["isUrgent"] != true || orderBody["email"] != "user@example.com" || orderBody["itemId"] != float64(1) {
		t.Fatalf("unexpected type-aware body values: %+v", orderBody)
	}

	settings := find("PATCH", "/api/v2/users/")
	if settings == nil || settings.RequestTemplate == nil {
		t.Fatalf("expected folded concat PATCH /api/v2/users/{param}/settings, got %+v", eps)
	}
	if settings.RequestTemplate.ContentType != "application/x-www-form-urlencoded" || !strings.Contains(settings.RequestTemplate.Body, "theme=dark") {
		t.Fatalf("expected URLSearchParams body, got %+v", settings.RequestTemplate)
	}

	projects := find("GET", "/api/v2/projects/")
	if projects == nil {
		t.Fatalf("expected template literal constant folding /api/v2/projects/{param}, got %+v", eps)
	}

	reports := find("GET", "/legacy/reports")
	if reports == nil || !strings.Contains(reports.URL, "format=csv") || !strings.Contains(reports.URL, "year=2026") {
		t.Fatalf("expected axios.defaults GET /legacy/reports with params, got %+v", eps)
	}

	webhooks := find("POST", "/api/v2/webhooks")
	if webhooks == nil || webhooks.RequestTemplate == nil || !strings.Contains(webhooks.RequestTemplate.Body, "callbackUrl") {
		t.Fatalf("expected ky.post JSON body, got %+v", eps)
	}
}

func TestASTHandlesTruncatedAndMalformedBundlesWithoutPanic(t *testing.T) {
	cases := []string{
		`foo:`,
		`const x = { baseURL:`,
		`baseURL:`,
		`const x =`,
		`axios.defaults.`,
		`fetch("/api", {a:`,
		`fetch("/api", {a:[}`,
		`fetch("/api", {method:"POST", body:JSON.stringify({items:[}`,
		`fetch("/api", {headers:{a:`,
	}
	for _, src := range cases {
		_ = ExtractASTFromJSBundle("https://example.test/app.js", src)
	}
}

func TestASTPrefixTruncationNeverPanics(t *testing.T) {
	sample := `
	/* leading block comment */
	// leading line comment
	const API = "/api/v2";
	const tok = "secret";
	axios.defaults.baseURL = "/v1";
	axios.defaults.headers.common["X-Key"] = "abc";
	const api = axios.create({ baseURL: API, headers: { Authorization: "Bearer " + tok } });
	api.post("/users", { id: 1, tags: ["a", "b"], nested: { ok: true } });
	fetch(` + "`${API}/items/${id}`" + `, { method: "POST", body: JSON.stringify({ email }) });
	ky.put("/orders", { json: { qty: 2 } });
	superagent.post("/submit").set("X-Test", "1").send({ a: 1 });
	new WebSocket("/ws");
	const hint = { baseURL: "/hint" };
	`
	for i := 0; i <= len(sample); i++ {
		_ = ExtractASTFromJSBundle("https://example.test/app.js", sample[:i])
	}
}
