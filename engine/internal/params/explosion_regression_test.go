package params

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/akha-security/akca/engine/internal/config"
	"github.com/akha-security/akca/engine/internal/httpclient"
	"github.com/akha-security/akca/engine/internal/scope"
	"github.com/akha-security/akca/engine/internal/storage"
)

func TestWAF403And429NeverConfirmedAsHiddenParams(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("debug") != "" {
			w.WriteHeader(http.StatusForbidden)
			_, _ = w.Write([]byte("Request blocked by Web Application Firewall"))
			return
		}
		if r.URL.Query().Get("admin") != "" {
			w.WriteHeader(http.StatusTooManyRequests)
			_, _ = w.Write([]byte("rate limit exceeded"))
			return
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok"))
	}))
	defer srv.Close()

	cfg := config.DefaultScanConfig()
	cfg.IncludeDomains = []string{"127.0.0.1"}
	scopeEngine := scope.NewEngine(cfg)
	client, err := httpclient.New(cfg, scopeEngine, nil)
	if err != nil {
		t.Fatal(err)
	}
	db, err := storage.Open(t.TempDir() + "/waf.db")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	_ = db.Migrate()
	_ = db.EnsureScan("scan-waf-fp")

	endpointURL := srv.URL + "/items"
	_ = db.SaveDiscoveredEndpoint("scan-waf-fp", map[string]interface{}{
		"url": endpointURL, "method": "GET", "normalized_url": endpointURL, "source": "seed",
	})
	epID, _ := db.GetEndpointID("scan-waf-fp", endpointURL, "GET")

	d := NewDiscoverer("scan-waf-fp", client, scopeEngine, db, nil)
	d.SetWordlistCap(16)
	d.SetMaxProbes(24)

	found, err := d.DiscoverEndpoint(context.Background(), epID, endpointURL, "GET")
	if err != nil {
		t.Fatal(err)
	}
	if len(found) != 0 {
		t.Fatalf("expected WAF 403 / 429 responses not to be confirmed as parameters, got %+v", found)
	}
}

func TestSingleCharParamDoesNotMangleNormalizedBody(t *testing.T) {
	body := `{"url":"https://example.com/status","msg":"unknown field s"}`
	normS := normalizeUnknownParameterResponse(body, "s", "akca_probe")
	if !strings.Contains(normS, "https://example.com/status") {
		t.Fatalf("expected substring 'https' and 'status' not to be mangled by param 's', got %q", normS)
	}

	normID := normalizeUnknownParameterResponse(`{"error":"unknown field id"}`, "id", "akca_probe")
	normCtrl := normalizeUnknownParameterResponse(`{"error":"unknown field __akca_rand_ctrl_8f1"}`, "__akca_rand_ctrl_8f1", "akca_probe")
	if normID != normCtrl {
		t.Fatalf("expected unquoted generic error for short param 'id' to match random control: id=%q ctrl=%q", normID, normCtrl)
	}
}

func TestDynamicMaskedBinarySearchFindsHiddenParamWithFewRequests(t *testing.T) {
	var reqCount atomic.Int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := reqCount.Add(1)
		w.Header().Set("X-Request-Id", fmt.Sprintf("req-%d", n))
		if r.URL.Query().Get("debug") != "" {
			w.WriteHeader(http.StatusOK)
			_, _ = fmt.Fprintf(w, `<html><meta name="nonce" content="%d"><body>%s</body></html>`, n, strings.Repeat("debug-trace ", 40))
			return
		}
		w.WriteHeader(http.StatusOK)
		_, _ = fmt.Fprintf(w, `<html><meta name="nonce" content="%d"><body>normal</body></html>`, n)
	}))
	defer srv.Close()

	cfg := config.DefaultScanConfig()
	cfg.IncludeDomains = []string{"127.0.0.1"}
	scopeEngine := scope.NewEngine(cfg)
	client, err := httpclient.New(cfg, scopeEngine, nil)
	if err != nil {
		t.Fatal(err)
	}
	db, err := storage.Open(t.TempDir() + "/dyn.db")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	_ = db.Migrate()
	_ = db.EnsureScan("scan-dyn")

	endpointURL := srv.URL + "/search"
	_ = db.SaveDiscoveredEndpoint("scan-dyn", map[string]interface{}{
		"url": endpointURL, "method": "GET", "normalized_url": endpointURL, "source": "seed",
	})
	epID, _ := db.GetEndpointID("scan-dyn", endpointURL, "GET")

	d := NewDiscoverer("scan-dyn", client, scopeEngine, db, nil)
	d.SetWordlistCap(96)
	d.SetMaxProbes(60)

	found, err := d.DiscoverEndpoint(context.Background(), epID, endpointURL, "GET")
	if err != nil {
		t.Fatal(err)
	}
	hasDebug := false
	for _, f := range found {
		if f.Name == "debug" {
			hasDebug = true
			break
		}
	}
	if !hasDebug {
		t.Fatalf("expected binary search under volatile headers/body to confirm 'debug', got %+v", found)
	}
	if got := reqCount.Load(); got > 80 {
		t.Fatalf("expected dynamic masked binary search to stay compact (<=80 requests for 96 candidates), got %d", got)
	}
}

func TestQuerySubsetCapAndHostBalance(t *testing.T) {
	all := []storage.DiscoveryEndpoint{
		{URL: "https://a.example.com/search?a=1", Method: "GET"},
		{URL: "https://a.example.com/search?a=1&b=2", Method: "GET"},
		{URL: "https://a.example.com/search?a=1&c=3", Method: "GET"},
		{URL: "https://a.example.com/search?a=1&d=4", Method: "GET"},
		{URL: "https://a.example.com/orders?id=1", Method: "GET"},
		{URL: "https://b.example.com/profile?id=1", Method: "GET"},
		{URL: "https://b.example.com/settings?tab=1", Method: "GET"},
	}

	selected, stats := selectDiscoveryEndpoints(all, 4)
	if stats.SkippedDuplicate < 2 {
		t.Fatalf("expected >2 query-subset duplicates skipped on /search, got stats=%+v", stats)
	}
	hosts := map[string]int{}
	for _, ep := range selected {
		if strings.Contains(ep.URL, "a.example.com") {
			hosts["a"]++
		} else if strings.Contains(ep.URL, "b.example.com") {
			hosts["b"]++
		}
	}
	if hosts["a"] == 0 || hosts["b"] == 0 {
		t.Fatalf("expected round-robin host balancing across a and b, got hosts=%v selected=%v", hosts, selected)
	}
}

func TestNativeJSONBooleanAndNumericProbing(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body map[string]interface{}
		_ = json.NewDecoder(r.Body).Decode(&body)
		if dbg, ok := body["debug"].(bool); ok && dbg {
			w.WriteHeader(http.StatusAccepted)
			_, _ = w.Write([]byte(`{"debug":true}`))
			return
		}
		if lim, ok := body["limit"].(float64); ok && lim == 1 {
			w.WriteHeader(http.StatusPartialContent)
			_, _ = w.Write([]byte(`{"limit":1}`))
			return
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	defer srv.Close()

	cfg := config.DefaultScanConfig()
	cfg.IncludeDomains = []string{"127.0.0.1"}
	scopeEngine := scope.NewEngine(cfg)
	client, err := httpclient.New(cfg, scopeEngine, nil)
	if err != nil {
		t.Fatal(err)
	}
	db, err := storage.Open(t.TempDir() + "/typed.db")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	_ = db.Migrate()
	_ = db.EnsureScan("scan-typed")

	endpointURL := srv.URL + "/api/items"
	_ = db.SaveDiscoveredEndpoint("scan-typed", map[string]interface{}{
		"url": endpointURL, "method": "POST", "normalized_url": endpointURL, "source": "seed",
		"request_template": map[string]string{"method": "POST", "url": endpointURL, "content_type": "application/json", "body": `{}`},
	})
	epID, _ := db.GetEndpointID("scan-typed", endpointURL, "POST")

	d := NewDiscoverer("scan-typed", client, scopeEngine, db, nil)
	d.SetWordlistCap(15)
	d.SetMaxProbes(60)

	found, err := d.DiscoverEndpoint(context.Background(), epID, endpointURL, "POST")
	if err != nil {
		t.Fatal(err)
	}
	names := map[string]bool{}
	for _, f := range found {
		names[f.Name] = true
	}
	if !names["debug"] {
		t.Fatalf("expected boolean typed JSON parameter 'debug' to confirm, got %+v", found)
	}
	if !names["limit"] {
		t.Fatalf("expected numeric typed JSON parameter 'limit' to confirm, got %+v", found)
	}
}

func TestPrioritizedWordlistPathSegmentsMultiCategory(t *testing.T) {
	list := PrioritizedWordlist("https://example.com/api/checkout/upload?v=1")
	pos := make(map[string]int, len(list))
	for i, name := range list {
		if _, exists := pos[name]; !exists {
			pos[name] = i
		}
	}
	for _, want := range []string{"amount", "file", "user_id"} {
		idx, ok := pos[want]
		if !ok || idx >= 30 {
			t.Fatalf("expected multi-category segment param %q near front (<30), got idx=%d ok=%v", want, idx, ok)
		}
	}
}
