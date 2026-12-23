package params

import (
	"context"
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"

	"github.com/akha-security/akca/engine/internal/config"
	"github.com/akha-security/akca/engine/internal/httpclient"
	"github.com/akha-security/akca/engine/internal/scope"
	"github.com/akha-security/akca/engine/internal/storage"
)

func TestHarvestPoolExtractsJSONHTMLAndURLValues(t *testing.T) {
	pool := NewHarvestPool()
	pool.HarvestResponse("application/json", `{"items":[{"tenant_id":"org-77","status":"published","password":"secret-value","access_token":"tok-123"}]}`)
	pool.HarvestResponse("text/html", `<html><body><select name="country"><option value="TR">Turkey</option></select><input type="text" name="department" value="engineering"><input type="password" name="user_pass" value="nope"><a href="/list?category=news">News</a></body></html>`)

	if v, ok := pool.LookupValue("tenant_id"); !ok || v != "org-77" {
		t.Fatalf("expected tenant_id=org-77, got %q (%v)", v, ok)
	}
	if v, ok := pool.LookupValue("tenantId"); !ok || v != "org-77" {
		t.Fatalf("expected normalized camelCase lookup tenantId=org-77, got %q (%v)", v, ok)
	}
	if v, ok := pool.LookupValue("country"); !ok || v != "TR" {
		t.Fatalf("expected HTML select option country=TR, got %q (%v)", v, ok)
	}
	if v, ok := pool.LookupValue("category"); !ok || v != "news" {
		t.Fatalf("expected URL query harvest category=news, got %q (%v)", v, ok)
	}
	for _, secret := range []string{"password", "access_token", "user_pass"} {
		if v, ok := pool.LookupValue(secret); ok {
			t.Fatalf("secret field %q must not be harvested, got %q", secret, v)
		}
	}
}

type repairTestDoer struct {
	fn func(method, rawURL string, body []byte, headers map[string]string) (int, string, string)
}

func (d repairTestDoer) Do(_ context.Context, method, rawURL string, body []byte, headers map[string]string) (httpclient.RequestResponse, error) {
	status, ct, respBody := d.fn(method, rawURL, body, headers)
	return httpclient.RequestResponse{
		Request:  httpclient.RequestRecord{Method: method, URL: rawURL, Headers: headers, Body: string(body)},
		Response: httpclient.ResponseRecord{StatusCode: status, Body: respBody, Headers: map[string]string{"Content-Type": ct}},
	}, nil
}

func TestDiscovererErrorDrivenSchemaRepairUnlocks422Endpoint(t *testing.T) {
	db, err := storage.Open(filepath.Join(t.TempDir(), "akca.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if err := db.Migrate(); err != nil {
		t.Fatal(err)
	}
	scanID := "scan-repair"
	if err := db.EnsureScan(scanID); err != nil {
		t.Fatal(err)
	}
	epURL := "https://example.com/api/orders"
	if err := db.SaveDiscoveredEndpoint(scanID, map[string]interface{}{
		"url": epURL, "method": "POST", "source": "crawl", "confidence": 1.0,
	}); err != nil {
		t.Fatal(err)
	}
	eps, err := db.ListDiscoveryEndpoints(scanID, 10)
	if err != nil || len(eps) != 1 {
		t.Fatalf("expected 1 endpoint, got %d (%v)", len(eps), err)
	}

	repairedEvents := 0
	client := repairTestDoer{fn: func(method, rawURL string, body []byte, _ map[string]string) (int, string, string) {
		var doc map[string]interface{}
		_ = json.Unmarshal(body, &doc)
		if doc["email"] == nil {
			return 422, "application/json", `{"detail":[{"loc":["body","email"],"msg":"field required","type":"value_error.missing"}]}`
		}
		if doc["plan"] != "pro" {
			return 422, "application/json", `{"detail":[{"loc":["body","plan"],"msg":"must be one of [pro, free]","type":"value_error.const"}]}`
		}
		return 200, "application/json", `{"order_id":99,"status":"created"}`
	}}

	cfg := config.DefaultScanConfig()
	cfg.Targets = []string{"https://example.com"}
	d := NewDiscoverer(scanID, client, scope.NewEngine(cfg), db, func(ev, _ string, _ map[string]interface{}) error {
		if ev == "schema_repaired" {
			repairedEvents++
		}
		return nil
	})
	d.SetMaxProbes(20)

	discovered, err := d.DiscoverEndpoint(context.Background(), eps[0].ID, epURL, "POST", storage.DiscoveryRequestTemplate{
		Method: "POST", URL: epURL, Body: "{}", ContentType: "application/json",
	})
	if err != nil {
		t.Fatalf("DiscoverEndpoint failed: %v", err)
	}
	if repairedEvents < 2 {
		t.Fatalf("expected 2 schema_repaired events for multi-round repair, got %d", repairedEvents)
	}
	foundEmail, foundPlan := false, false
	for _, p := range discovered {
		if p.Name == "email" {
			foundEmail = true
		}
		if p.Name == "plan" {
			foundPlan = true
		}
	}
	if !foundEmail || !foundPlan {
		t.Fatalf("expected email and plan parameters discovered, got %+v", discovered)
	}
	updated, err := db.ListDiscoveryEndpoints(scanID, 10)
	if err != nil || len(updated) != 1 {
		t.Fatalf("reload endpoint failed: %v", err)
	}
	if !strings.Contains(updated[0].RequestTemplate.Body, `"email":"akca.probe@example.com"`) ||
		!strings.Contains(updated[0].RequestTemplate.Body, `"plan":"pro"`) {
		t.Fatalf("repaired template was not persisted: %q", updated[0].RequestTemplate.Body)
	}
}

func TestDiscovererHarvestedValuesUsedInSchemaRepair(t *testing.T) {
	db, err := storage.Open(filepath.Join(t.TempDir(), "akca.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if err := db.Migrate(); err != nil {
		t.Fatal(err)
	}
	if err := db.EnsureScan("scan-harvest-repair"); err != nil {
		t.Fatal(err)
	}
	for _, ep := range []struct{ u, m string }{
		{"https://example.com/api/workspaces", "GET"},
		{"https://example.com/api/projects", "POST"},
	} {
		if err := db.SaveDiscoveredEndpoint("scan-harvest-repair", map[string]interface{}{
			"url": ep.u, "method": ep.m, "source": "crawl", "confidence": 1.0,
		}); err != nil {
			t.Fatal(err)
		}
	}
	eps, err := db.ListDiscoveryEndpoints("scan-harvest-repair", 10)
	if err != nil || len(eps) != 2 {
		t.Fatalf("expected 2 endpoints, got %d (%v)", len(eps), err)
	}
	var wsID, projID int64
	for _, ep := range eps {
		if strings.Contains(ep.URL, "/workspaces") {
			wsID = ep.ID
		} else {
			projID = ep.ID
		}
	}

	cfg := config.DefaultScanConfig()
	cfg.Targets = []string{"https://example.com"}
	client := repairTestDoer{fn: func(method, rawURL string, body []byte, _ map[string]string) (int, string, string) {
		if strings.Contains(rawURL, "/workspaces") {
			return 200, "application/json", `{"workspace_slug":"acme-prod"}`
		}
		var doc map[string]interface{}
		_ = json.Unmarshal(body, &doc)
		if doc["workspace_slug"] == "acme-prod" {
			return 200, "application/json", `{"ok":true}`
		}
		return 400, "application/json", `{"errors":{"workspace_slug":["The workspace_slug field is required."]}}`
	}}
	d := NewDiscoverer("scan-harvest-repair", client, scope.NewEngine(cfg), db, nil)
	d.SetMaxProbes(10)

	// Step A: harvest workspace_slug from GET /workspaces
	if _, err := d.DiscoverEndpoint(context.Background(), wsID, "https://example.com/api/workspaces", "GET"); err != nil {
		t.Fatalf("workspace discovery failed: %v", err)
	}
	// Step B: POST /projects fails 400 without harvested workspace_slug="acme-prod"
	repaired := false
	d.emit = func(ev, _ string, data map[string]interface{}) error {
		if ev == "schema_repaired" && data["status_code"] == 200 {
			repaired = true
		}
		return nil
	}
	if _, err := d.DiscoverEndpoint(context.Background(), projID, "https://example.com/api/projects", "POST", storage.DiscoveryRequestTemplate{
		Method: "POST", URL: "https://example.com/api/projects", Body: "{}", ContentType: "application/json",
	}); err != nil {
		t.Fatalf("project repair failed: %v", err)
	}
	if !repaired {
		t.Fatal("expected harvested workspace_slug='acme-prod' to repair POST /api/projects to HTTP 200")
	}
}
