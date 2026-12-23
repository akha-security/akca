package browserpool

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/akha-security/akca/engine/internal/crawler"
	"github.com/gorilla/websocket"
)

func cdpEvent(method, params string) cdpMessage {
	return cdpMessage{Method: method, Params: json.RawMessage(params)}
}

func TestCDPCaptureBuildsTypedNetworkAndRuntimeSurfaces(t *testing.T) {
	capture := newCDPCapture()
	capture.handle(cdpEvent("Network.requestWillBeSent", `{
	  "requestId":"xhr-1","type":"XHR",
	  "request":{"url":"https://app.test/api/orders","method":"POST",
	    "headers":{"Authorization":"Bearer secret","Content-Type":"application/json"},
	    "postData":"{\"password\":\"secret\"}"}
	}`))
	capture.handle(cdpEvent("Network.responseReceived", `{
	  "requestId":"xhr-1","type":"XHR",
	  "response":{"url":"https://app.test/api/orders","status":201,
	    "headers":{"Content-Type":"application/json","Set-Cookie":"session=secret"}}
	}`))
	capture.handle(cdpEvent("Network.webSocketCreated", `{"url":"wss://app.test/live"}`))
	capture.handle(cdpEvent("ServiceWorker.workerVersionUpdated",
		`{"versions":[{"scriptURL":"https://app.test/sw.js"}]}`))
	capture.handle(cdpEvent("Page.loadEventFired", `{}`))

	event := capture.network["xhr-1"]
	if event == nil || event.StatusCode != 201 || event.ResourceType != "XHR" {
		t.Fatalf("typed CDP request/response correlation missing: %+v", event)
	}
	if event.RequestHeaders["Authorization"] != "Bearer secret" ||
		event.ResponseHeaders["Set-Cookie"] != "session=secret" {
		t.Fatalf("CDP network event execution headers mismatch: %+v", event)
	}
	if !capture.loaded || len(capture.websockets) != 1 || len(capture.serviceWorkers) != 1 {
		t.Fatalf("runtime browser surfaces missing: %+v", capture)
	}
	endpoint := endpointFromNetwork(*event)
	if endpoint.Source != crawler.SourceBrowserXHR || endpoint.RequestTemplate == nil ||
		endpoint.RequestTemplate.ResponseStatus != 201 {
		t.Fatalf("CDP event was not converted to a crawler endpoint: %+v", endpoint)
	}
}

func TestBrowserAPICallFilterAvoidsStaticAssetNoise(t *testing.T) {
	if browserAPICall(crawler.BrowserNetworkEvent{
		URL: "https://app.test/static/logo.png", Method: "GET", ResourceType: "Image",
	}) {
		t.Fatal("ordinary static image must not enter the API discovery queue")
	}
	if !browserAPICall(crawler.BrowserNetworkEvent{
		URL: "https://app.test/internal/export", Method: "GET", ResourceType: "Fetch",
	}) {
		t.Fatal("actual fetch call must enter the runtime API inventory")
	}
}

func TestCDPArgsUseIsolatedProfileAndDebugging(t *testing.T) {
	t.Setenv("AKCA_BROWSER_DISABLE_SANDBOX", "")
	renderer := &HeadlessRenderer{proxyURL: "http://127.0.0.1:8080", insecureTLS: true}
	args := strings.Join(renderer.cdpArgs(`C:\temp\akca-profile`), " ")
	for _, expected := range []string{
		"--remote-debugging-port=0", "--user-data-dir=C:\\temp\\akca-profile",
		"--proxy-server=http://127.0.0.1:8080", "--ignore-certificate-errors",
	} {
		if !strings.Contains(args, expected) {
			t.Fatalf("missing CDP argument %q in %s", expected, args)
		}
	}
	if strings.Contains(args, "--no-sandbox") {
		t.Fatal("browser sandbox must remain enabled by default")
	}
}

func TestRequestGuardSkipsVisualMediaWhenEnabled(t *testing.T) {
	type cdpCallRecord struct {
		Method      string `json:"method"`
		RequestID   string `json:"requestId"`
		ErrorReason string `json:"errorReason"`
	}
	var mu sync.Mutex
	var calls []cdpCallRecord

	upgrader := websocket.Upgrader{CheckOrigin: func(*http.Request) bool { return true }}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		conn, err := upgrader.Upgrade(w, r, nil)
		if err != nil {
			return
		}
		defer func() { _ = conn.Close() }()
		for {
			var msg struct {
				ID     int                    `json:"id"`
				Method string                 `json:"method"`
				Params map[string]interface{} `json:"params"`
			}
			if err := conn.ReadJSON(&msg); err != nil {
				return
			}
			if msg.Method == "Fetch.failRequest" || msg.Method == "Fetch.continueRequest" {
				rec := cdpCallRecord{Method: msg.Method}
				if id, ok := msg.Params["requestId"].(string); ok {
					rec.RequestID = id
				}
				if reason, ok := msg.Params["errorReason"].(string); ok {
					rec.ErrorReason = reason
				}
				mu.Lock()
				calls = append(calls, rec)
				mu.Unlock()
			}
			_ = conn.WriteJSON(map[string]interface{}{"id": msg.ID, "result": map[string]interface{}{}})
		}
	}))
	defer srv.Close()

	client, err := dialCDP("ws" + strings.TrimPrefix(srv.URL, "http"))
	if err != nil {
		t.Fatalf("dialCDP: %v", err)
	}
	defer func() { _ = client.conn.Close() }()

	var guardCalls atomic.Int32
	renderer := &HeadlessRenderer{
		skipMediaResources: true,
		requestGuard: func(context.Context, string, string) error {
			guardCalls.Add(1)
			return nil
		},
	}
	if err := renderer.guardBrowserRequests(context.Background(), client); err != nil {
		t.Fatalf("guardBrowserRequests: %v", err)
	}

	dispatch := func(reqID, resType, rawURL string) {
		payload := json.RawMessage(`{"requestId":"` + reqID + `","resourceType":"` + resType + `","request":{"url":"` + rawURL + `","method":"GET","headers":{}}}`)
		client.mu.Lock()
		handler := client.requestHandler
		client.mu.Unlock()
		handler(cdpMessage{Method: "Fetch.requestPaused", Params: payload})
	}
	dispatch("req-img", "Image", "https://app.test/logo.png")
	dispatch("req-font", "Font", "https://app.test/font.woff2")
	dispatch("req-media", "Media", "https://app.test/video.mp4")
	dispatch("req-xhr", "XHR", "https://app.test/api/data")

	if got := guardCalls.Load(); got != 1 {
		t.Fatalf("expected requestGuard to be invoked only for XHR (1 time), got %d", got)
	}
	renderer.blockedMu.Lock()
	blockedCount := len(renderer.blockedResources)
	renderer.blockedMu.Unlock()
	if blockedCount != 0 {
		t.Fatalf("visual media fast-fail must not pollute blockedResources, got %d", blockedCount)
	}

	mu.Lock()
	defer mu.Unlock()
	if len(calls) != 4 {
		t.Fatalf("expected 4 Fetch responses, got %d (%+v)", len(calls), calls)
	}
	byID := make(map[string]cdpCallRecord, len(calls))
	for _, rec := range calls {
		byID[rec.RequestID] = rec
	}
	for _, mediaID := range []string{"req-img", "req-font", "req-media"} {
		if byID[mediaID].Method != "Fetch.failRequest" || byID[mediaID].ErrorReason != "BlockedByClient" {
			t.Fatalf("expected Fetch.failRequest BlockedByClient for %s, got %+v", mediaID, byID[mediaID])
		}
	}
	if byID["req-xhr"].Method != "Fetch.continueRequest" {
		t.Fatalf("expected Fetch.continueRequest for XHR, got %+v", byID["req-xhr"])
	}
}

func TestCDPCaptureTracksInflightRequests(t *testing.T) {
	capture := newCDPCapture()
	if len(capture.inflight) != 0 {
		t.Fatalf("expected 0 initial inflight requests, got %d", len(capture.inflight))
	}
	capture.handle(cdpEvent("Network.requestWillBeSent", `{"requestId":"r1","type":"XHR","request":{"url":"https://app.test/a","method":"GET","headers":{}}}`))
	capture.handle(cdpEvent("Network.requestWillBeSent", `{"requestId":"r2","type":"Fetch","request":{"url":"https://app.test/b","method":"GET","headers":{}}}`))
	if len(capture.inflight) != 2 {
		t.Fatalf("expected 2 inflight requests, got %d", len(capture.inflight))
	}
	capture.handle(cdpEvent("Network.loadingFinished", `{"requestId":"r1"}`))
	if len(capture.inflight) != 1 {
		t.Fatalf("expected 1 inflight request after loadingFinished, got %d", len(capture.inflight))
	}
	capture.handle(cdpEvent("Network.loadingFailed", `{"requestId":"r2"}`))
	if len(capture.inflight) != 0 {
		t.Fatalf("expected 0 inflight requests after loadingFailed, got %d", len(capture.inflight))
	}
}

func TestDOMInstrumentationTracksSPARoutesAndPostMessage(t *testing.T) {
	for _, want := range []string{"__akcaSPARoutes", "history.pushState", "history.replaceState", "hashchange", "popstate", "dom_sink:postmessage_listener"} {
		if !strings.Contains(domInstrumentationScript, want) {
			t.Fatalf("domInstrumentationScript missing %q", want)
		}
	}
	if !strings.Contains(pageStateExpression, "spaRoutes") {
		t.Fatal("pageStateExpression must export spaRoutes")
	}
}

func TestBrowserAPICallAcceptsJSONBeaconSSEAndRejectsStaticFetch(t *testing.T) {
	if !browserAPICall(crawler.BrowserNetworkEvent{
		URL: "https://app.test/trpc/user.profile", Method: "GET", ResourceType: "Other",
		ResponseHeaders: map[string]string{"Content-Type": "application/json; charset=utf-8"},
	}) {
		t.Fatal("expected JSON response to be treated as API call")
	}
	if !browserAPICall(crawler.BrowserNetworkEvent{
		URL: "https://app.test/events", Method: "GET", ResourceType: "Other",
		ResponseHeaders: map[string]string{"Content-Type": "text/event-stream"},
	}) {
		t.Fatal("expected SSE response to be treated as API call")
	}
	if !browserAPICall(crawler.BrowserNetworkEvent{
		URL: "https://app.test/telemetry", Method: "POST", ResourceType: "Beacon",
	}) {
		t.Fatal("expected Beacon request to be treated as API call")
	}
	for _, staticURL := range []string{"https://app.test/logo.svg", "https://app.test/app.css", "https://app.test/font.woff2"} {
		if browserAPICall(crawler.BrowserNetworkEvent{URL: staticURL, Method: "GET", ResourceType: "Fetch"}) {
			t.Fatalf("expected static asset Fetch %q to be rejected", staticURL)
		}
	}
}

func TestGraphQLMultiOperationDedupAndSmartActionMerge(t *testing.T) {
	seen := map[string]bool{}
	ep1 := endpointFromNetworkWithGraphQLDedup(crawler.BrowserNetworkEvent{
		URL: "https://app.test/graphql", Method: "POST", ResourceType: "Fetch",
		RequestBody: `{"operationName":"GetUser","query":"query GetUser { user { id } }"}`,
	}, seen)
	ep2 := endpointFromNetworkWithGraphQLDedup(crawler.BrowserNetworkEvent{
		URL: "https://app.test/graphql", Method: "POST", ResourceType: "Fetch",
		RequestBody: `{"query":"mutation UpdateRole { updateRole(role:\"admin\") { ok } }"}`,
	}, seen)
	if ep1.Source != crawler.SourceGraphQL || ep2.Source != crawler.SourceGraphQL {
		t.Fatalf("expected SourceGraphQL for both operations, got %s and %s", ep1.Source, ep2.Source)
	}
	if ep1.URL != "https://app.test/graphql" || ep2.URL != "https://app.test/graphql?operationName=UpdateRole" {
		t.Fatalf("expected distinct GraphQL URLs with operationName, got %q and %q", ep1.URL, ep2.URL)
	}

	snapshot := crawler.BrowserSnapshot{URL: "https://app.test/"}
	mergeSmartActionResult(&snapshot, smartActionEvalResult{
		Links:     []string{"/hidden-tab-link"},
		SPARoutes: []string{"https://app.test/admin"},
		Transitions: []crawler.BrowserStateTransition{
			{Action: "Admin", Selector: "button[role=\"tab\"]", FromURL: "https://app.test/", ToURL: "https://app.test/admin", DOMChanged: true},
		},
	}, []string{"https://app.test/api/admin/stats"}, "https://app.test/")

	if len(snapshot.StateTransitions) != 1 || len(snapshot.StateTransitions[0].TriggeredAPIs) != 1 {
		t.Fatalf("expected correlated TriggeredAPIs on transition, got %+v", snapshot.StateTransitions)
	}
	if len(snapshot.NetworkCalls) != 1 || snapshot.NetworkCalls[0].URL != "https://app.test/hidden-tab-link" {
		t.Fatalf("expected intermediate tab link to be retained in NetworkCalls, got %+v", snapshot.NetworkCalls)
	}
	if len(snapshot.SPARoutes) != 1 || snapshot.SPARoutes[0] != "https://app.test/admin" {
		t.Fatalf("expected SPA route to be retained, got %+v", snapshot.SPARoutes)
	}
}

func TestExtractGraphQLOperationName_BatchedAndContentTypes(t *testing.T) {
	batched := `[{"operationName":"GetOrders","query":"query GetOrders { orders { id } }"},{"query":"mutation UpdateCart { ok }"},{"operationName":"GetOrders","query":"query GetOrders { orders { id } }"},{"operationName":"GetProfile","query":"query GetProfile { me { id } }"},{"operationName":"Extra","query":"query Extra { ping }"}]`
	op, ok := extractGraphQLOperationName(batched)
	if !ok {
		t.Fatal("expected batched GraphQL payload to be detected")
	}
	if op != "GetOrders,UpdateCart,GetProfile" {
		t.Fatalf("unexpected batched operation names: %q", op)
	}
	if _, ok := extractGraphQLOperationName(`[{"foo":"bar"}]`); ok {
		t.Fatal("non-GraphQL JSON array must not match")
	}

	seen := map[string]bool{}
	ev1 := crawler.BrowserNetworkEvent{URL: "https://app.test/graphql", Method: "POST", ResourceType: "Fetch", RequestBody: `[{"operationName":"ListUsers","query":"query ListUsers { users { id } }"}]`}
	ev2 := crawler.BrowserNetworkEvent{URL: "https://app.test/graphql", Method: "POST", ResourceType: "Fetch", RequestBody: `[{"operationName":"ListInvoices","query":"query ListInvoices { invoices { id } }"}]`}
	ep1 := endpointFromNetworkWithGraphQLDedup(ev1, seen)
	ep2 := endpointFromNetworkWithGraphQLDedup(ev2, seen)
	if ep1.Source != crawler.SourceGraphQL || ep2.Source != crawler.SourceGraphQL {
		t.Fatalf("expected SourceGraphQL, got %s and %s", ep1.Source, ep2.Source)
	}
	if ep2.URL != "https://app.test/graphql?operationName=ListInvoices" {
		t.Fatalf("expected deduplicated batched GraphQL URL, got %q", ep2.URL)
	}

	for _, ct := range []string{"application/graphql-response+json", "application/vnd.api+json"} {
		ev := crawler.BrowserNetworkEvent{
			URL:             "https://app.test/data",
			Method:          "GET",
			ResourceType:    "Other",
			ResponseHeaders: map[string]string{"Content-Type": ct},
		}
		if !browserAPICall(ev) {
			t.Fatalf("expected content-type %q to be recognized as API call", ct)
		}
	}
}
