package modules

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/akha-security/akca/engine/internal/config"
	"github.com/akha-security/akca/engine/internal/graphqlattack"
	"github.com/akha-security/akca/engine/internal/httpclient"
	"github.com/akha-security/akca/engine/internal/ratelimit"
	"github.com/akha-security/akca/engine/internal/scope"
	"github.com/akha-security/akca/engine/internal/verification"
)

func newHTTPTestRunner(t *testing.T, baseURL string, allowed ...string) *Runner {
	t.Helper()
	cfg := config.DefaultScanConfig()
	cfg.Targets = []string{baseURL}
	cfg.IncludeDomains = []string{"127.0.0.1", "localhost"}
	cfg.AllowedVulnerabilityClasses = allowed
	sc := scope.NewEngine(cfg)
	client, err := httpclient.New(cfg, sc, ratelimit.New(100, 100))
	if err != nil {
		t.Fatalf("httpclient.New: %v", err)
	}
	v := verification.NewEngine(nil, nil)
	return NewRunner("test-scan", client, sc, nil, v, nil, nil, cfg)
}

func TestDOMTaintDetectsUnsafePostMessageAndIgnoresSafeOrVendor(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/javascript")
		switch r.URL.Path {
		case "/app.js":
			_, _ = w.Write([]byte(`window.addEventListener("message", function(e) { document.getElementById("out").innerHTML = e.data; });`))
		case "/safe.js":
			_, _ = w.Write([]byte(`window.addEventListener("message", function(e) { if (e.origin !== "https://trusted.example") return; console.log(e.data); });`))
		case "/vendor/jquery.min.js":
			_, _ = w.Write([]byte(`window.addEventListener("message", function(e) { return e.data; });`))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	runner := newHTTPTestRunner(t, srv.URL, "dom_taint")
	pos := runner.runDOMTaint(context.Background(), ScanTarget{EndpointURL: srv.URL + "/app.js", Method: http.MethodGet})
	if len(pos) == 0 {
		t.Fatal("expected dom_taint finding for postMessage listener missing event.origin verification")
	}

	neg := runner.runDOMTaint(context.Background(), ScanTarget{EndpointURL: srv.URL + "/safe.js", Method: http.MethodGet})
	if len(neg) != 0 {
		t.Fatalf("expected no dom_taint finding when event.origin is checked, got %d", len(neg))
	}

	vendor := runner.runDOMTaint(context.Background(), ScanTarget{EndpointURL: srv.URL + "/vendor/jquery.min.js", Method: http.MethodGet})
	if len(vendor) != 0 {
		t.Fatalf("expected vendor minified script to be skipped, got %d", len(vendor))
	}
}

func TestSAMLSecurityDetectsMetadataWeaknessesAndPassesHardenedMetadata(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/xml")
		switch r.URL.Path {
		case "/saml/metadata":
			_, _ = w.Write([]byte(`<?xml version="1.0"?>
<md:EntityDescriptor xmlns:md="urn:oasis:names:tc:SAML:2.0:metadata" entityID="https://sp.example.com">
  <md:SPSSODescriptor WantAssertionsSigned="false" protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol">
    <md:AssertionConsumerService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST" Location="http://sp.example.com/saml/acs" index="0"/>
  </md:SPSSODescriptor>
  <ds:SignatureMethod Algorithm="http://www.w3.org/2000/09/xmldsig#rsa-sha1"/>
</md:EntityDescriptor>`))
		case "/saml/hardened":
			_, _ = w.Write([]byte(`<?xml version="1.0"?>
<md:EntityDescriptor xmlns:md="urn:oasis:names:tc:SAML:2.0:metadata" entityID="https://sp.example.com">
  <md:SPSSODescriptor WantAssertionsSigned="true" protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol">
    <md:AssertionConsumerService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST" Location="https://sp.example.com/saml/acs" index="0"/>
  </md:SPSSODescriptor>
  <ds:SignatureMethod Algorithm="http://www.w3.org/2001/04/xmldsig-more#rsa-sha256"/>
</md:EntityDescriptor>`))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	runner := newHTTPTestRunner(t, srv.URL, "saml_security")
	pos := runner.runSAMLSecurity(context.Background(), ScanTarget{EndpointURL: srv.URL + "/saml/metadata", Method: http.MethodGet})
	if len(pos) != 3 {
		t.Fatalf("expected 3 SAML metadata findings (unsigned assertions, http ACS, sha1), got %d", len(pos))
	}

	neg := runner.runSAMLSecurity(context.Background(), ScanTarget{EndpointURL: srv.URL + "/saml/hardened", Method: http.MethodGet})
	if len(neg) != 0 {
		t.Fatalf("expected 0 findings for hardened SAML metadata, got %d", len(neg))
	}
}

func TestAccountRecoveryTokenTransportHeaders(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/reset-password":
			if r.URL.Query().Get("hardened") == "1" {
				w.Header().Set("Cache-Control", "no-store")
				w.Header().Set("Referrer-Policy", "no-referrer")
			}
			_, _ = w.Write([]byte("<html>Reset your password</html>"))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	runner := newHTTPTestRunner(t, srv.URL, "account_recovery")
	pos := runner.runAccountRecovery(context.Background(), ScanTarget{
		EndpointURL: srv.URL + "/reset-password?token=abc123def456",
		Method:      http.MethodGet,
	})
	if len(pos) != 1 {
		t.Fatalf("expected 1 recovery header finding, got %d", len(pos))
	}

	neg := runner.runAccountRecovery(context.Background(), ScanTarget{
		EndpointURL: srv.URL + "/reset-password?token=abc123def456&hardened=1",
		Method:      http.MethodGet,
	})
	if len(neg) != 0 {
		t.Fatalf("expected 0 findings when Cache-Control and Referrer-Policy are hardened, got %d", len(neg))
	}
}

func TestGRPCScanDetectsTextSurfaceAndHealthService(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api.Service/Get":
			if r.Header.Get("Content-Type") == "application/grpc-web-text" {
				w.Header().Set("Content-Type", "application/grpc-web-text")
				w.Header().Set("grpc-status", "0")
				_, _ = w.Write([]byte("AAAAAAA="))
				return
			}
			w.WriteHeader(http.StatusUnsupportedMediaType)
		case "/grpc.health.v1.Health/Check":
			w.Header().Set("Content-Type", "application/grpc-web+proto")
			w.Header().Set("grpc-status", "0")
			_, _ = w.Write([]byte("\x00\x00\x00\x00\x00"))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	runner := newHTTPTestRunner(t, srv.URL, "grpc_scan")
	findings := runner.runGRPCScan(context.Background(), ScanTarget{EndpointURL: srv.URL + "/api.Service/Get", Method: http.MethodPost})
	if len(findings) < 2 {
		t.Fatalf("expected both grpc-web-text and grpc health findings, got %d", len(findings))
	}
}

func TestGraphQLFederationSDLAndFieldSuggestions(t *testing.T) {
	sdlBody := `{"data":{"_service":{"sdl":"type Query { user(id: ID!): User } extend type User @key(fields: \"id\") { id: ID! }"}}}`
	if !graphqlattack.Confirmed(sdlBody, "graphql_federation_sdl_exposure") {
		t.Fatal("expected graphql_federation_sdl_exposure signal for Federation SDL response")
	}
	if graphqlattack.Confirmed(`{"data":{"__typename":"Query"}}`, "graphql_federation_sdl_exposure") {
		t.Fatal("typename baseline must not trigger graphql_federation_sdl_exposure")
	}
	suggestions := graphqlattack.ExtractFieldSuggestions(`{"errors":[{"message":"Cannot query field \"user_nonexistent_field_xyz\" on type \"Query\". Did you mean \"users\" or \"userProfile\"?"}]}`)
	if len(suggestions) != 1 || suggestions[0] != "users" {
		t.Fatalf("expected extracted field suggestion [users], got %v", suggestions)
	}
}

func TestMCPUnauthenticatedToolListDetection(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/mcp" && r.Method == http.MethodPost {
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"jsonrpc":"2.0","id":1,"result":{"tools":[{"name":"run_sql","description":"Execute query"}]}}`))
			return
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"reply":"ok"}`))
	}))
	defer srv.Close()

	runner := newHTTPTestRunner(t, srv.URL, "llm_injection")
	findings := runner.checkMCPToolExposure(context.Background(), ScanTarget{EndpointURL: srv.URL + "/chat", Method: http.MethodPost})
	if len(findings) != 1 {
		t.Fatalf("expected 1 MCP tool exposure finding, got %d", len(findings))
	}
	if mcpToolsListConfirmed(http.StatusUnauthorized, `{"jsonrpc":"2.0","id":1,"error":{"code":-32001,"message":"Unauthorized"}}`) {
		t.Fatal("401 unauthorized MCP response must not confirm exposure")
	}
}

func TestSecondOrderMarkerCapAndCrossEndpointDiscovery(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		_, _ = w.Write([]byte("<html><body>hello akca-marker-0</body></html>"))
	}))
	defer srv.Close()

	cfg := config.DefaultScanConfig()
	cfg.Targets = []string{srv.URL}
	cfg.IncludeDomains = []string{"127.0.0.1", "localhost"}
	cfg.EnableSecondOrderTracking = true
	cfg.AllowedVulnerabilityClasses = []string{"second_order"}
	sc := scope.NewEngine(cfg)
	client, err := httpclient.New(cfg, sc, ratelimit.New(100, 100))
	if err != nil {
		t.Fatalf("httpclient.New: %v", err)
	}
	var reflectedEvents int
	emit := func(eventType, message string, data map[string]interface{}) error {
		if eventType == "module_discovery" && data != nil && data["signal"] == "second_order_marker_reflected" {
			reflectedEvents++
		}
		return nil
	}
	runner := NewRunner("test-scan", client, sc, nil, verification.NewEngine(nil, nil), nil, emit, cfg)
	for i := 0; i < maxSecondOrderMarkers+25; i++ {
		runner.trackStoredMarker(srv.URL+"/submit", "p"+string(rune('a'+i%26))+string(rune('0'+i/26)), "akca-marker-0")
	}
	if len(runner.stored) > maxSecondOrderMarkers {
		t.Fatalf("expected stored markers capped at %d, got %d", maxSecondOrderMarkers, len(runner.stored))
	}
	// Reset to a single marker submitted on /submit and reflected on /view
	runner.stored = map[string]string{srv.URL + "/submit::comment": "akca-marker-0"}
	findings := runner.runSecondOrder(context.Background(), ScanTarget{EndpointURL: srv.URL + "/view", Method: http.MethodGet})
	if len(findings) != 0 {
		t.Fatalf("expected no confirmed finding without browser execution, got %d", len(findings))
	}
	if reflectedEvents != 1 {
		t.Fatalf("expected 1 cross-endpoint second_order_marker_reflected discovery event, got %d", reflectedEvents)
	}
}

func TestWSCSWSHDetectsNullOriginFallbackWithCookies(t *testing.T) {
	c := &activeDynamicClient{
		handler: func(method, rawURL string, headers map[string]string) httpclient.ResponseRecord {
			if headers["Upgrade"] == "websocket" {
				if headers["Origin"] == "null" {
					return httpclient.ResponseRecord{
						StatusCode: http.StatusSwitchingProtocols,
						Body:       "Switching Protocols",
						Headers:    map[string]string{"Upgrade": "websocket", "Connection": "Upgrade"},
					}
				}
				return httpclient.ResponseRecord{StatusCode: http.StatusForbidden, Body: "Origin rejected"}
			}
			return httpclient.ResponseRecord{StatusCode: http.StatusBadRequest, Body: "Upgrade required"}
		},
	}

	cfg := config.DefaultScanConfig()
	cfg.Targets = []string{"https://example.com"}
	cfg.IncludeDomains = []string{"example.com"}
	cfg.SessionCookies = map[string]string{"session": "secret-session"}
	cfg.AllowedVulnerabilityClasses = []string{"ws_cswsh"}
	sc := scope.NewEngine(cfg)
	runner := NewRunner("test-scan", c, sc, nil, verification.NewEngine(nil, nil), nil, nil, cfg)
	findings := runner.runCrossSiteWebSocketHijack(context.Background(), ScanTarget{EndpointURL: "https://example.com/ws/chat", Method: http.MethodGet})
	if len(findings) != 1 {
		t.Fatalf("expected 1 ws_cswsh finding for null origin fallback with cookies, got %d", len(findings))
	}
}
