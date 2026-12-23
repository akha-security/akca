package modules

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"sync"
	"testing"

	"github.com/akha-security/akca/engine/internal/config"
	"github.com/akha-security/akca/engine/internal/httpclient"
	"github.com/akha-security/akca/engine/internal/learning"
	"github.com/akha-security/akca/engine/internal/payloadgen"
	"github.com/akha-security/akca/engine/internal/reflection"
	"github.com/akha-security/akca/engine/internal/scope"
	"github.com/akha-security/akca/engine/internal/storage"
	"github.com/akha-security/akca/engine/internal/verification"
)

func TestParamsFromURL(t *testing.T) {
	names := paramsFromURL("http://example.com/search?q=test&page=1")
	if len(names) != 2 {
		t.Fatalf("expected 2 params, got %d", len(names))
	}
	if paramsFromURL("http://example.com/no-params") != nil {
		t.Fatal("expected nil for URL without query string")
	}
}

func TestBodyParameterDiscoveryCoversStructuredTransports(t *testing.T) {
	tests := []struct {
		body, contentType, location string
		want                        []string
	}{
		{`<order id="7"><customer><name>Caner</name></customer></order>`, "application/xml", "xml", []string{"order@id", "order.customer.name"}},
		{`{"query":"query Q($id: ID!){user(id:$id){name}}","variables":{"id":"7"}}`, "application/json", "graphql", []string{"query", "variables.id"}},
		{`query Q($id: ID!, $limit: Int = 10){users(id:$id,limit:$limit){id}}`, "application/graphql", "graphql_query", []string{"id", "limit"}},
	}
	for _, tc := range tests {
		got, location := paramsFromBody(tc.body, tc.contentType)
		if location != tc.location {
			t.Fatalf("%s location=%q want=%q", tc.contentType, location, tc.location)
		}
		for _, want := range tc.want {
			found := false
			for _, value := range got {
				found = found || value == want
			}
			if !found {
				t.Fatalf("%s missing %q in %v", tc.contentType, want, got)
			}
		}
	}

	multipartBody := "--akca\r\nContent-Disposition: form-data; name=\"title\"\r\n\r\nhello\r\n--akca\r\nContent-Disposition: form-data; name=\"upload\"; filename=\"a.txt\"\r\nContent-Type: text/plain\r\n\r\nfile\r\n--akca--\r\n"
	got, location := paramsFromBody(multipartBody, "multipart/form-data; boundary=akca")
	if location != "multipart" || !reflect.DeepEqual(got, []string{"title", "upload"}) {
		t.Fatalf("multipart discovery=%v location=%q", got, location)
	}
}

func TestLoaderFiltersLegacyJSONContainerTargets(t *testing.T) {
	db, err := storage.Open(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if err := db.Migrate(); err != nil {
		t.Fatal(err)
	}
	const endpoint = "https://example.test/metrics"
	const scan = "legacy-json"
	if err := db.SaveDiscoveredEndpoint(scan, map[string]interface{}{
		"url": endpoint, "method": "POST", "source": "browser_xhr",
		"request_template": map[string]string{"body": `{"bi":{"version":123}}`, "content_type": "application/json"},
	}); err != nil {
		t.Fatal(err)
	}
	id, err := db.GetEndpointID(scan, endpoint, "POST")
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"bi", "bi.version"} {
		if err := db.SaveParameter(id, name, "json", 95); err != nil {
			t.Fatal(err)
		}
	}
	cfg := config.DefaultScanConfig()
	cfg.Targets = []string{endpoint}
	r := NewRunner(scan, nil, scope.NewEngine(cfg), db, nil, nil, nil, cfg)
	targets, err := r.loadParameterTargets(0)
	if err != nil {
		t.Fatal(err)
	}
	if len(targets) != 1 || targets[0].Parameter != "bi.version" {
		t.Fatalf("unexpected legacy targets: %+v", targets)
	}
}

func TestPathAndObservedHeaderDiscovery(t *testing.T) {
	for _, rawURL := range []string{
		"https://api.test/orders/01J8YV4F6M8Q2N7K3P5R9T1WXY",
		"https://api.test/assets/7f83b1657ff1fc53b92dc18148a1d65dfa13514f",
		"https://api.test/object/AbCdEf0123456789_-",
	} {
		if got := pathParamsFromURL(rawURL); len(got) != 1 || got[0] != "path_segment_1" {
			t.Fatalf("identifier path not discovered for %s: %v", rawURL, got)
		}
	}
	got := mutableObservedHeaders(map[string]string{"Content-Type": "application/grpc", "Authorization": "Bearer x", "X-Tenant-ID": "acme", "Grpc-Timeout": "2S"})
	if !reflect.DeepEqual(got, []string{"Grpc-Timeout", "X-Tenant-ID"}) {
		t.Fatalf("observed headers=%v", got)
	}
}

func TestFallbackTargetsSkipsEndpointsWithoutQueryParams(t *testing.T) {
	db, err := storage.Open(t.TempDir() + "/loader.db")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if err := db.Migrate(); err != nil {
		t.Fatal(err)
	}
	scanID := "scan-loader"
	if err := db.EnsureScan(scanID); err != nil {
		t.Fatal(err)
	}
	for _, ep := range []struct {
		url    string
		method string
	}{
		{"http://example.com/static", "GET"},
		{"http://example.com/search?q=1", "GET"},
	} {
		if err := db.SaveDiscoveredEndpoint(scanID, map[string]interface{}{
			"url": ep.url, "method": ep.method, "source": "test", "confidence": 1.0,
		}); err != nil {
			t.Fatal(err)
		}
	}

	cfg := config.DefaultScanConfig()
	r := NewRunner(scanID, &httpclient.Client{}, scope.NewEngine(cfg), db, verification.NewEngine(nil, nil), nil, func(string, string, map[string]interface{}) error { return nil }, cfg)
	targets, err := r.fallbackTargetsFromEndpoints(10)
	if err != nil {
		t.Fatal(err)
	}
	if len(targets) != 1 {
		t.Fatalf("expected 1 target from real query param only, got %d", len(targets))
	}
	if targets[0].Parameter != "q" {
		t.Fatalf("expected param q, got %q", targets[0].Parameter)
	}
}

func TestEndpointAwareLoaderKeepsParameterlessPassiveSurfaces(t *testing.T) {
	db, err := storage.Open(t.TempDir() + "/endpoint-aware-loader.db")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if err := db.Migrate(); err != nil {
		t.Fatal(err)
	}
	scanID := "scan-endpoint-aware"
	if err := db.EnsureScan(scanID); err != nil {
		t.Fatal(err)
	}
	for _, rawURL := range []string{
		"http://example.com/search?q=1",
		"http://example.com/passive/headers",
	} {
		if err := db.SaveDiscoveredEndpoint(scanID, map[string]interface{}{
			"url": rawURL, "method": "GET", "source": "test", "confidence": 1.0,
		}); err != nil {
			t.Fatal(err)
		}
	}

	cfg := config.DefaultScanConfig()
	r := NewRunner(scanID, &httpclient.Client{}, scope.NewEngine(cfg), db,
		verification.NewEngine(nil, nil), nil,
		func(string, string, map[string]interface{}) error { return nil }, cfg)
	targets, err := r.LoadTargetsWithEndpointsFromDB(10)
	if err != nil {
		t.Fatal(err)
	}
	var foundPassive bool
	for _, target := range targets {
		if target.EndpointURL == "http://example.com/passive/headers" && target.Parameter == "" {
			foundPassive = true
		}
	}
	if !foundPassive {
		t.Fatalf("parameterless passive endpoint was omitted: %+v", targets)
	}
}

func TestEndpointAwareLoaderHonorsHardLimit(t *testing.T) {
	db, err := storage.Open(t.TempDir() + "/loader-limit.db")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if err := db.Migrate(); err != nil {
		t.Fatal(err)
	}
	scanID := "scan-loader-limit"
	if err := db.EnsureScan(scanID); err != nil {
		t.Fatal(err)
	}
	for _, rawURL := range []string{
		"http://example.com/a?q=1", "http://example.com/b?p=1", "http://example.com/passive",
	} {
		if err := db.SaveDiscoveredEndpoint(scanID, map[string]interface{}{
			"url": rawURL, "method": "GET", "source": "test", "confidence": 1.0,
		}); err != nil {
			t.Fatal(err)
		}
	}
	cfg := config.DefaultScanConfig()
	r := NewRunner(scanID, &httpclient.Client{}, scope.NewEngine(cfg), db,
		verification.NewEngine(nil, nil), nil, func(string, string, map[string]interface{}) error { return nil }, cfg)
	targets, err := r.LoadTargetsWithEndpointsFromDB(1)
	if err != nil {
		t.Fatal(err)
	}
	if len(targets) > 1 {
		t.Fatalf("target hard limit exceeded: got %d", len(targets))
	}
	if len(targets) == 1 && targets[0].Parameter != "" {
		t.Fatalf("single-slot balanced limit must reserve an endpoint target: %+v", targets[0])
	}
}

func TestEndpointAwareLoaderBalancesParameterAndEndpointTargets(t *testing.T) {
	db, err := storage.Open(t.TempDir() + "/loader-balance.db")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if err := db.Migrate(); err != nil {
		t.Fatal(err)
	}
	scanID := "scan-loader-balance"
	if err := db.EnsureScan(scanID); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 8; i++ {
		rawURL := fmt.Sprintf("http://example.com/route-%d?q=%d", i, i)
		if err := db.SaveDiscoveredEndpoint(scanID, map[string]interface{}{
			"url": rawURL, "method": "GET", "source": "test", "confidence": 1.0,
		}); err != nil {
			t.Fatal(err)
		}
	}
	cfg := config.DefaultScanConfig()
	r := NewRunner(scanID, &httpclient.Client{}, scope.NewEngine(cfg), db,
		verification.NewEngine(nil, nil), nil, func(string, string, map[string]interface{}) error { return nil }, cfg)
	targets, err := r.LoadTargetsWithEndpointsFromDB(4)
	if err != nil {
		t.Fatal(err)
	}
	parameters, endpoints := 0, 0
	for _, target := range targets {
		if target.Parameter == "" {
			endpoints++
		} else {
			parameters++
		}
	}
	if len(targets) != 4 || endpoints < 1 || parameters < 1 {
		t.Fatalf("unbalanced targets: total=%d parameters=%d endpoints=%d", len(targets), parameters, endpoints)
	}
}

func TestCapTargetsWithEndpointCoveragePreventsRouteStarvation(t *testing.T) {
	planned := []ScanTarget{
		{EndpointURL: "http://example.com/first", Method: "GET", Parameter: "a"},
		{EndpointURL: "http://example.com/first", Method: "GET", Parameter: "b"},
		{EndpointURL: "http://example.com/first", Method: "GET", Parameter: "c"},
		{EndpointURL: "http://example.com/second", Method: "GET", Parameter: "q"},
		{EndpointURL: "http://example.com/third", Method: "POST", Parameter: "template"},
	}

	got := capTargetsWithEndpointCoverage(planned, 3)
	if len(got) != 3 {
		t.Fatalf("target limit not honored: got %d", len(got))
	}
	covered := map[string]bool{}
	for _, target := range got {
		covered[targetSurfaceKey(target.EndpointURL, target.Method)] = true
	}
	for _, endpoint := range []string{
		"http://example.com/first::GET",
		"http://example.com/second::GET",
		"http://example.com/third::POST",
	} {
		if !covered[endpoint] {
			t.Fatalf("endpoint %s was starved by another route's parameters: %+v", endpoint, got)
		}
	}
}

func TestCapTargetsWithEndpointCoverageFillsRemainingSlotsByPriorityOrder(t *testing.T) {
	planned := []ScanTarget{
		{EndpointURL: "http://example.com/first", Method: "GET", Parameter: "highest"},
		{EndpointURL: "http://example.com/first", Method: "GET", Parameter: "next"},
		{EndpointURL: "http://example.com/second", Method: "GET", Parameter: "only"},
		{EndpointURL: "http://example.com/first", Method: "GET", Parameter: "last"},
	}

	got := capTargetsWithEndpointCoverage(planned, 3)
	if len(got) != 3 || got[0].Parameter != "highest" || got[1].Parameter != "only" || got[2].Parameter != "next" {
		t.Fatalf("unexpected coverage/priority selection: %+v", got)
	}
}

func TestOrderTargetsByEndpointCoverageInterleavesAllRounds(t *testing.T) {
	planned := []ScanTarget{
		{EndpointURL: "http://example.com/first", Method: "GET", Parameter: "a1"},
		{EndpointURL: "http://example.com/first", Method: "GET", Parameter: "a2"},
		{EndpointURL: "http://example.com/first", Method: "GET", Parameter: "a3"},
		{EndpointURL: "http://example.com/second", Method: "GET", Parameter: "b1"},
		{EndpointURL: "http://example.com/second", Method: "GET", Parameter: "b2"},
	}

	got := orderTargetsByEndpointCoverage(planned)
	want := []string{"a1", "b1", "a2", "b2", "a3"}
	if len(got) != len(want) {
		t.Fatalf("ordered target count = %d, want %d", len(got), len(want))
	}
	for index, parameter := range want {
		if got[index].Parameter != parameter {
			t.Fatalf("ordered[%d] = %q, want %q; all=%+v", index, got[index].Parameter, parameter, got)
		}
	}
}

func TestSlugPathNotTreatedAsIdentifierAndFamiliesDeduplicated(t *testing.T) {
	for _, slug := range []string{"hakkimizda-ve-vizyonumuz", "2026-yaz-koleksiyonu"} {
		if pathSegmentLooksLikeIdentifier(slug) {
			t.Fatalf("prose slug %q must not be treated as a path identifier", slug)
		}
	}
	for _, id := range []string{
		"12345",
		"550e8400-e29b-41d4-a716-446655440000",
		"01J8YV4F6M8Q2N7K3P5R9T1WXY",
		"AbCdEf0123456789_-",
	} {
		if !pathSegmentLooksLikeIdentifier(id) {
			t.Fatalf("expected identifier %q to match pathSegmentLooksLikeIdentifier", id)
		}
	}

	targets := make([]ScanTarget, 0, 10)
	for i := 1; i <= 10; i++ {
		tgt := ScanTarget{
			EndpointURL: fmt.Sprintf("https://example.test/products/%d?sort=asc", i),
			Method:      "GET",
			Parameter:   "sort",
			Location:    "query",
		}
		if i == 7 {
			tgt.ObservedComplete = true
		}
		if i == 8 {
			tgt.BodyTemplate = `{"k":"v"}`
		}
		targets = append(targets, tgt)
	}

	forced := []string{"https://example.test/products/10?sort=asc"}
	deduped := deduplicateTargetFamilies(targets, forced)
	if len(deduped) != maxTargetsPerRouteFamily {
		t.Fatalf("expected deduplicateTargetFamilies to keep %d targets, got %d", maxTargetsPerRouteFamily, len(deduped))
	}
	kept := make(map[string]bool, len(deduped))
	for _, tgt := range deduped {
		kept[tgt.EndpointURL] = true
	}
	for _, mustKeep := range []string{
		"https://example.test/products/10?sort=asc",
		"https://example.test/products/7?sort=asc",
		"https://example.test/products/8?sort=asc",
	} {
		if !kept[mustKeep] {
			t.Fatalf("expected high-value target %q to be retained, kept=%v", mustKeep, kept)
		}
	}
}

type wafBlockMockDoer struct{}

func (wafBlockMockDoer) Do(_ context.Context, method, rawURL string, _ []byte, _ map[string]string) (httpclient.RequestResponse, error) {
	if strings.ContainsAny(rawURL, "<>\"") || strings.Contains(strings.ToLower(rawURL), "script") || strings.Contains(strings.ToLower(rawURL), "%3c") {
		return httpclient.RequestResponse{
			Request: httpclient.RequestRecord{Method: method, URL: rawURL},
			Response: httpclient.ResponseRecord{
				StatusCode: http.StatusForbidden,
				WAFBlocked: true,
				Body:       "Request blocked by Web Application Firewall",
			},
		}, nil
	}
	return httpclient.RequestResponse{
		Request: httpclient.RequestRecord{Method: method, URL: rawURL},
		Response: httpclient.ResponseRecord{
			StatusCode: http.StatusOK,
			Body:       "<html><body>hello</body></html>",
			Headers:    map[string]string{"Content-Type": "text/html"},
		},
	}, nil
}

func TestWAFBlockDoesNotPoisonDomainWideFamily(t *testing.T) {
	db, err := storage.Open(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	_ = db.Migrate()
	_ = db.EnsureScan("scan-mod-waf")

	const targetURL = "http://127.0.0.1:8080/search?q=1"
	cfg := config.DefaultScanConfig()
	cfg.IncludeDomains = []string{"127.0.0.1"}
	cfg.Targets = []string{targetURL}
	scopeEngine := scope.NewEngine(cfg)
	runner := NewRunner("scan-mod-waf", wafBlockMockDoer{}, scopeEngine, db, verification.NewEngine(db, nil), nil, func(string, string, map[string]interface{}) error { return nil }, cfg)

	target := ScanTarget{
		EndpointURL: targetURL,
		Method:      http.MethodGet,
		Parameter:   "q",
		Location:    "query",
		Profile: reflection.ReflectionProfile{
			EndpointURL:       targetURL,
			Method:            http.MethodGet,
			Parameter:         "q",
			ParameterLocation: "query",
			ReflectionKind:    reflection.ReflectionRaw,
			Context:           reflection.ContextHTML,
		},
	}
	_ = runner.runXSS(context.Background(), target)

	store := learning.NewStore(db)
	domainProfile := store.Load("127.0.0.1", "")
	if domainProfile.IsBlocked("xss") {
		t.Fatalf("expected endpoint WAF blocks not to poison domain-wide learning profile, got blocked=%v", domainProfile.Blocked)
	}
}

func TestExplicitFalseWAFBypassHeadersDoesNotInjectHeaderTargets(t *testing.T) {
	db, err := storage.Open(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	_ = db.Migrate()
	_ = db.EnsureScan("scan-nohdr")
	_ = db.SaveDiscoveredEndpoint("scan-nohdr", map[string]interface{}{
		"url": "https://example.test/ping", "method": "GET", "normalized_url": "https://example.test/ping", "source": "seed",
	})

	cfg := config.DefaultScanConfig()
	cfg.Targets = []string{"https://example.test/ping"}
	cfg.EnableWAFBypassHeaders = false
	runner := NewRunner("scan-nohdr", nil, scope.NewEngine(cfg), db, nil, nil, nil, cfg)

	targets, err := runner.fallbackTargetsFromEndpoints(20)
	if err != nil {
		t.Fatal(err)
	}
	for _, tgt := range targets {
		if strings.EqualFold(tgt.Location, "header") {
			t.Fatalf("expected EnableWAFBypassHeaders=false not to inject header targets, got %+v", tgt)
		}
	}
}

func TestNoSQLSkipsNegativeControlsAndRespectsJSONMode(t *testing.T) {
	var mu sync.Mutex
	var seenBodies []string
	var seenContentTypes []string

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var raw map[string]interface{}
		_ = json.NewDecoder(r.Body).Decode(&raw)
		enc, _ := json.Marshal(raw)
		mu.Lock()
		seenBodies = append(seenBodies, string(enc))
		if r.Method == http.MethodPost {
			seenContentTypes = append(seenContentTypes, r.Header.Get("Content-Type"))
		}
		mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusUnauthorized)
		_, _ = w.Write([]byte(`{"error":"invalid credentials"}`))
	}))
	defer srv.Close()

	db, err := storage.Open(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	_ = db.Migrate()
	_ = db.EnsureScan("scan-nosql")

	cfg := config.DefaultScanConfig()
	cfg.IncludeDomains = []string{"127.0.0.1"}
	cfg.Targets = []string{srv.URL + "/api/login"}
	scopeEngine := scope.NewEngine(cfg)
	client, err := httpclient.New(cfg, scopeEngine, nil)
	if err != nil {
		t.Fatal(err)
	}
	runner := NewRunner("scan-nosql", client, scopeEngine, db, verification.NewEngine(db, nil), nil, func(string, string, map[string]interface{}) error { return nil }, cfg)

	target := ScanTarget{
		EndpointURL:  srv.URL + "/api/login",
		Method:       http.MethodPost,
		Parameter:    "username",
		Location:     "json",
		BodyTemplate: `{"username":"alice","password":"secret"}`,
		RequestTemplate: reflection.RequestTemplate{
			Method:      http.MethodPost,
			URL:         srv.URL + "/api/login",
			Body:        `{"username":"alice","password":"secret"}`,
			ContentType: "application/json",
		},
		Profile: reflection.ReflectionProfile{
			EndpointURL:       srv.URL + "/api/login",
			Method:            http.MethodPost,
			Parameter:         "username",
			ParameterLocation: "json",
			ContentType:       "application/json",
		},
		Payloads: payloadgen.GenerationResult{
			Payloads: []payloadgen.Payload{
				{VulnClass: "nosql", Variant: "neg", Value: "akca-negative-ctrl-never-attack", WAFAdapted: true, IsNegativeControl: true},
				{VulnClass: "nosql", Variant: "adapted_ne", Value: `{"$gt":""}`, WAFAdapted: true, ExpectedSignal: "auth_bypass"},
			},
		},
	}
	_ = runner.runNoSQLi(context.Background(), target)

	mu.Lock()
	defer mu.Unlock()
	if len(seenContentTypes) == 0 {
		t.Fatal("expected at least one POST JSON probe to be sent")
	}
	for _, ct := range seenContentTypes {
		if !strings.Contains(strings.ToLower(ct), "application/json") {
			t.Fatalf("expected JSON mode probes to send application/json Content-Type, got %q", ct)
		}
	}
	for _, body := range seenBodies {
		if strings.Contains(body, "akca-negative-ctrl-never-attack") {
			t.Fatalf("expected negative control payload to be skipped by NoSQL runner, saw %s", body)
		}
	}
}
