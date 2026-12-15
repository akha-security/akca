package modules

import (
	"context"
	"encoding/json"
	"fmt"
	"net/url"
	"os"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/akha-security/akca/engine/internal/config"
	"github.com/akha-security/akca/engine/internal/httpclient"
	"github.com/akha-security/akca/engine/internal/nosql"
	"github.com/akha-security/akca/engine/internal/payloadgen"
	"github.com/akha-security/akca/engine/internal/reflection"
	"github.com/akha-security/akca/engine/internal/scope"
	"github.com/akha-security/akca/engine/internal/storage"
	"github.com/akha-security/akca/engine/internal/verification"
)

func TestAllCatalogModulesAreCoveredByRunner(t *testing.T) {
	source, err := os.ReadFile("module_runner.go")
	if err != nil {
		t.Fatal(err)
	}
	caseRE := regexp.MustCompile(`case\s+"([^"]+)"\s*:`)
	covered := map[string]struct{}{}
	for _, match := range caseRE.FindAllStringSubmatch(string(source), -1) {
		covered[match[1]] = struct{}{}
	}

	var missing []string
	for _, module := range ModuleCatalog() {
		if _, ok := covered[module]; !ok {
			missing = append(missing, module)
		}
	}
	if len(missing) > 0 {
		t.Fatalf("modules not covered by runner orchestration: %v", missing)
	}
}

func TestAllCatalogModulesHaveProofPolicy(t *testing.T) {
	var missing []string
	for _, module := range ModuleCatalog() {
		policy, ok := verification.ProofPolicy(module)
		if !ok || policy.Version != verification.CurrentProofPolicyVersion ||
			policy.EvidenceClass == "" || len(policy.AllowedProofTypes) == 0 {
			missing = append(missing, module)
		}
	}
	if len(missing) > 0 {
		t.Fatalf("vulnerability parity is missing proof policies: %v", missing)
	}
}

type mockClient struct {
	responses map[string]string
	delays    map[string]time.Duration
}

func (m *mockClient) Do(_ context.Context, method, rawURL string, _ []byte, _ map[string]string) (httpclient.RequestResponse, error) {
	u, _ := url.Parse(rawURL)
	key := u.Query().Get("q")
	if key == "" {
		key = u.Query().Get("id")
	}
	body := m.responses[key]
	if body == "" {
		body = m.responses["__default__"]
	}
	delay := m.delays[key]
	if delay > 0 {
		time.Sleep(delay)
	}
	return httpclient.RequestResponse{
		Request:  httpclient.RequestRecord{Method: method, URL: rawURL},
		Response: httpclient.ResponseRecord{StatusCode: 200, Body: body, Duration: delay, Headers: map[string]string{"Content-Type": "text/html"}},
	}, nil
}

type reflectedXSSSurfaceClient struct{}

func (reflectedXSSSurfaceClient) Do(_ context.Context, method, rawURL string, body []byte, headers map[string]string) (httpclient.RequestResponse, error) {
	u, _ := url.Parse(rawURL)
	value := u.Query().Get("q")
	if value == "" {
		values, _ := url.ParseQuery(string(body))
		value = values.Get("q")
	}
	if value == "" {
		value = requestHeader(headers, "X-Forwarded-For")
	}
	return httpclient.RequestResponse{
		Request: httpclient.RequestRecord{
			Method: method, URL: rawURL, Body: string(body), Headers: headers,
		},
		Response: httpclient.ResponseRecord{
			StatusCode: 200,
			Body:       `<html><body>` + value + `</body></html>`,
			Headers:    map[string]string{"Content-Type": "text/html"},
		},
	}, nil
}

func testRunner(t *testing.T, client HTTPDoer) *Runner {
	t.Helper()
	cfg := config.DefaultScanConfig()
	return NewRunner("scan-m", client, scope.NewEngine(cfg), nil, verification.NewEngine(nil, nil), nil, func(string, string, map[string]interface{}) error { return nil }, cfg)
}

type executedDOMRenderer struct{}

func (executedDOMRenderer) Render(_ context.Context, rawURL string) (string, error) {
	u, _ := url.Parse(rawURL)
	value := u.Query().Get("q")
	// A parameterless navigation is used by second-order XSS regression tests.
	if value == "" {
		return `<html data-akca-xss="executed"></html>`, nil
	}
	for _, payload := range verification.DOMXSSPayloads() {
		if value == payload {
			return `<html data-akca-xss="executed"></html>`, nil
		}
	}
	return `<html><body>clean control</body></html>`, nil
}

type selectiveDOMRenderer struct {
	payload      string
	alwaysMarked bool
}

func (r selectiveDOMRenderer) Render(_ context.Context, rawURL string) (string, error) {
	if r.alwaysMarked {
		return `<html class="akca-xss-confirmed"></html>`, nil
	}
	u, _ := url.Parse(rawURL)
	if u.Query().Get("q") == r.payload {
		return `<html class="akca-xss-confirmed"></html>`, nil
	}
	return `<html><body>clean control</body></html>`, nil
}

func testTarget(payloads []payloadgen.Payload) ScanTarget {
	return ScanTarget{
		EndpointURL: "http://example.com/search", Method: "GET", Parameter: "q", Location: "query",
		Profile: reflection.ReflectionProfile{
			ReflectionKind: reflection.ReflectionRaw, Context: reflection.ContextHTML, Stable: true,
		},
		Payloads: payloadgen.GenerationResult{Payloads: payloads},
	}
}

func TestXSSReflectedAndDOM(t *testing.T) {
	client := &mockClient{responses: map[string]string{
		"akca-xss-base":              "results:",
		`"><svg/onload=alert(1)>`:    `results: "><svg/onload=alert(1)>`,
		verification.DOMXSSPayload(): `<html>` + verification.DOMXSSPayload() + `</html>`,
	}}
	payloads := []payloadgen.Payload{{Value: `"><svg/onload=alert(1)>`, VulnClass: "xss", Variant: "html_breakout"}}
	cfg := config.DefaultScanConfig()
	r := NewRunner("scan-m", client, scope.NewEngine(cfg), nil, verification.NewEngine(nil, nil), nil,
		func(string, string, map[string]interface{}) error { return nil }, cfg, WithBrowserRenderer(executedDOMRenderer{}))
	findings := r.runXSS(context.Background(), testTarget(payloads))
	if len(findings) == 0 {
		t.Fatal("expected xss finding")
	}
	if findings[0].Evidence.Signal != "reflected_browser_execution" {
		t.Fatalf("server-reflected browser execution was misclassified as %q", findings[0].Evidence.Signal)
	}
	if findings[0].Evidence.Verification.ProofType != verification.ProofDOMExecution {
		t.Fatalf("browser execution proof was not retained: %+v", findings[0].Evidence.Verification)
	}
}

func TestXSSDOMExecutionRequiresNoServerReflection(t *testing.T) {
	payload := `"><svg/onload=alert(1)>`
	client := &mockClient{responses: map[string]string{
		"akca-xss-base":              "results:",
		payload:                      "<html><body>application shell</body></html>",
		verification.DOMXSSPayload(): "<html><body>application shell</body></html>",
		"__default__":                "<html><body>application shell</body></html>",
	}}
	payloads := []payloadgen.Payload{{Value: payload, VulnClass: "xss", Variant: "html_breakout"}}
	cfg := config.DefaultScanConfig()
	r := NewRunner("scan-m", client, scope.NewEngine(cfg), nil, verification.NewEngine(nil, nil), nil,
		func(string, string, map[string]interface{}) error { return nil }, cfg, WithBrowserRenderer(executedDOMRenderer{}))
	findings := r.runXSS(context.Background(), testTarget(payloads))
	if len(findings) == 0 {
		t.Fatal("expected DOM-based XSS finding")
	}
	if findings[0].Evidence.Signal != "dom_execution" {
		t.Fatalf("non-reflected client-side execution was classified as %q", findings[0].Evidence.Signal)
	}
}

func TestXSSDOMExecutionFallsBackAcrossCanaries(t *testing.T) {
	payloads := verification.DOMXSSPayloads()
	if len(payloads) < 2 {
		t.Fatal("expected multiple DOM XSS canaries")
	}
	client := &mockClient{responses: map[string]string{
		"akca-xss-base": "<html><body>application shell</body></html>",
		"__default__":   "<html><body>application shell</body></html>",
	}}
	cfg := config.DefaultScanConfig()
	r := NewRunner("scan-m", client, scope.NewEngine(cfg), nil, verification.NewEngine(nil, nil), nil,
		func(string, string, map[string]interface{}) error { return nil }, cfg,
		WithBrowserRenderer(selectiveDOMRenderer{payload: payloads[1]}))
	findings := r.runXSS(context.Background(), testTarget(nil))
	if len(findings) != 1 {
		t.Fatalf("expected DOM XSS from fallback canary, got %d", len(findings))
	}
	if findings[0].Evidence.Payload.Value != payloads[1] || findings[0].Evidence.Signal != "dom_execution" {
		t.Fatalf("unexpected fallback proof: %+v", findings[0].Evidence)
	}
}

func TestXSSDOMExecutionRejectsPreexistingBrowserMarker(t *testing.T) {
	client := &mockClient{responses: map[string]string{
		"akca-xss-base": "<html><body>application shell</body></html>",
		"__default__":   "<html><body>application shell</body></html>",
	}}
	cfg := config.DefaultScanConfig()
	r := NewRunner("scan-m", client, scope.NewEngine(cfg), nil, verification.NewEngine(nil, nil), nil,
		func(string, string, map[string]interface{}) error { return nil }, cfg,
		WithBrowserRenderer(selectiveDOMRenderer{alwaysMarked: true}))
	if findings := r.runXSS(context.Background(), testTarget(nil)); len(findings) != 0 {
		t.Fatalf("pre-existing browser marker must not produce DOM XSS: %+v", findings)
	}
}

func TestXSSReflectedWithoutBrowserUsesExecutableReplayProof(t *testing.T) {
	payload := `"><svg/onload=alert(1)>`
	client := &mockClient{responses: map[string]string{
		"akca-xss-base":                "results:",
		payload:                        "results: " + payload,
		`<img src=x onerror=alert(1)>`: `results: <img src=x onerror=alert(1)>`,
		verification.DOMXSSPayload():   "results:",
		"__default__":                  "results:",
	}}
	payloads := []payloadgen.Payload{{
		Value: payload, VulnClass: "xss", Variant: "html_breakout", ExpectedSignal: "dom_mutation_svg",
	}}

	var verificationEvents []map[string]interface{}
	cfg := config.DefaultScanConfig()
	runner := NewRunner(
		"scan-m", client, scope.NewEngine(cfg), nil,
		verification.NewEngine(nil, func(eventType, _ string, eventPayload map[string]interface{}) error {
			if eventType == "finding_verified" {
				verificationEvents = append(verificationEvents, eventPayload)
			}
			return nil
		}),
		nil, func(string, string, map[string]interface{}) error { return nil }, cfg,
	)
	findings := runner.runXSS(context.Background(), testTarget(payloads))
	if len(findings) != 1 {
		t.Fatalf("expected one replay-proven reflected XSS finding, got %d; verification=%+v", len(findings), verificationEvents)
	}
	finding := findings[0]
	if finding.Evidence.Verification.ProofType != verification.ProofDifferentialReplay ||
		!finding.Evidence.Verification.ProofSatisfied {
		t.Fatalf("reflected XSS did not receive differential replay proof: %+v", finding.Evidence.Verification)
	}
	if finding.Confidence != verification.Confirmed && finding.Confidence != verification.HighConfidence {
		t.Fatalf("replay-proven XSS confidence = %s", finding.Confidence)
	}
}

func TestXSSReplayProofPreservesPOSTFormAndHeaderSurfaces(t *testing.T) {
	payload := payloadgen.Payload{
		Value: `"><svg/onload=alert(1)>`, VulnClass: "xss",
		Variant: "html_breakout", ExpectedSignal: "dom_mutation_svg",
	}
	tests := []struct {
		name     string
		target   ScanTarget
		location string
	}{
		{
			name: "form discovered from GET page",
			target: ScanTarget{
				EndpointURL: "http://example.com/submit", Method: "GET",
				Parameter: "q", Location: "form",
			},
			location: "form",
		},
		{
			name: "header on native POST endpoint",
			target: ScanTarget{
				EndpointURL: "http://example.com/actuator", Method: "POST",
				Parameter: "X-Forwarded-For", Location: "header",
			},
			location: "header",
		},
	}

	for _, test := range tests {
		test := test
		t.Run(test.name, func(t *testing.T) {
			test.target.Profile = reflection.ReflectionProfile{
				ReflectionKind: reflection.ReflectionRaw, Context: reflection.ContextHTML, Stable: true,
			}
			test.target.Payloads = payloadgen.GenerationResult{Payloads: []payloadgen.Payload{payload}}
			findings := testRunner(t, reflectedXSSSurfaceClient{}).runXSS(context.Background(), test.target)
			if len(findings) != 1 {
				t.Fatalf("expected one reflected XSS finding, got %d", len(findings))
			}
			finding := findings[0]
			if finding.Evidence.Request.Method != "POST" || finding.Location != test.location {
				t.Fatalf("surface was not preserved: request=%+v location=%q", finding.Evidence.Request, finding.Location)
			}
			if finding.Evidence.Verification.ProofType != verification.ProofDifferentialReplay ||
				!finding.Evidence.Verification.ProofSatisfied {
				t.Fatalf("surface proof failed: %+v", finding.Evidence.Verification)
			}
		})
	}
}

func TestSQLiErrorBooleanTiming(t *testing.T) {
	client := &mockClient{
		responses: map[string]string{
			"akca-sqli-base": "items ok",
			`'`:              "mysql syntax error near",
			`' OR '1'='1`:    "many items listed",
			`' AND '1'='2`:   "items ok",
		},
		delays: map[string]time.Duration{
			`' OR SLEEP(2)--`: 1200 * time.Millisecond,
		},
	}
	payloads := []payloadgen.Payload{
		{Value: `'`, VulnClass: "sqli", Variant: "error", ExpectedSignal: "sql_error"},
		{Value: `' OR '1'='1`, VulnClass: "sqli", Variant: "boolean_true", ExpectedSignal: "content_change"},
		{Value: `' AND '1'='2`, VulnClass: "sqli", Variant: "boolean_false", ExpectedSignal: "content_unchanged_control", IsNegativeControl: true},
	}
	findings := testRunner(t, client).runSQLi(context.Background(), testTarget(payloads))
	if len(findings) == 0 {
		t.Fatal("expected sqli findings")
	}
}

func TestSSTIMathAndErrorTrace(t *testing.T) {
	client := &mockClient{responses: map[string]string{
		"akca-ssti-base": "hello",
		`{{11*13}}`:      "hello 143 world",
		`{{13*17}}`:      "hello 221 world",
		`${13*17}`:       "jinja2.exceptions.UndefinedError: boom",
	}}
	target := testTarget(nil)
	target.Payloads.Tech.Framework = "Jinja"
	findings := testRunner(t, client).runSSTI(context.Background(), target)
	if len(findings) < 1 {
		t.Fatalf("expected ssti findings, got %d", len(findings))
	}
}

func TestSSTINoFalsePositiveFromCommonNumber(t *testing.T) {
	client := &mockClient{responses: map[string]string{
		"akca-ssti-base": "price is 49 dollars",
		`{{11*13}}`:      "price is 49 dollars",
		`${13*17}`:       "price is 49 dollars",
		`<%= 11*13 %>`:   "price is 49 dollars",
	}}
	target := testTarget(nil)
	target.Payloads.Tech.Framework = "Jinja"
	findings := testRunner(t, client).runSSTI(context.Background(), target)
	if len(findings) != 0 {
		t.Fatalf("expected no ssti false positives, got %d", len(findings))
	}
}

func TestSSTICalculatorSurfaceIsRejected(t *testing.T) {
	client := &mockClient{responses: map[string]string{
		"__default__":  "calculator",
		`{{11*13}}`:    "result 143",
		`11*13`:        "result 143",
		`${13*17}`:     "result 221",
		`13*17`:        "result 221",
		`<%= 11*13 %>`: "result 143",
	}}
	target := testTarget(nil)
	target.Payloads.Tech.Framework = "Jinja"
	if findings := testRunner(t, client).runSSTI(context.Background(), target); len(findings) != 0 {
		t.Fatalf("generic calculator behavior must not be reported as SSTI, got %d", len(findings))
	}
}

func TestCommandInjectionSeparator(t *testing.T) {
	target := testTarget(nil)
	primarySeed, verificationSeed := commandCanarySeeds("scan-m", target)
	primary := commandCanaryProbe(payloadgen.Payload{}, false, primarySeed, "primary")
	verification := commandCanaryProbe(primary, false, verificationSeed, "verification")
	client := &mockClient{responses: map[string]string{
		"akca-cmd-base":    "output:",
		`|id`:              "uid=1000(root) gid=1000(root) groups=1000(root)",
		primary.Value:      "result " + commandExpectedMarker(primary),
		verification.Value: "result " + commandExpectedMarker(verification),
	}}
	findings := testRunner(t, client).runCommandInjection(context.Background(), target)
	if len(findings) == 0 {
		t.Fatal("expected command injection finding")
	}
}

func TestCommandInjectionRejectsReflectedCommerceHTML(t *testing.T) {
	findings := testRunner(t, commerceHTMLClient{}).runCommandInjection(context.Background(), testTarget(nil))
	if len(findings) != 0 {
		t.Fatalf("reflected URL and unrelated dynamic HTML identifiers must not confirm command injection, got %d", len(findings))
	}
}

type commerceHTMLClient struct{}

func (commerceHTMLClient) Do(_ context.Context, method, rawURL string, _ []byte, headers map[string]string) (httpclient.RequestResponse, error) {
	u, _ := url.Parse(rawURL)
	reflected := u.Query().Get("q")
	body := fmt.Sprintf(`<!DOCTYPE html><html lang="tr-TR" dir="ltr"><head><meta charset="utf-8">`+
		`<div data-fluid="uid=674b8d5747-78dds"></div><script>const tracking="gid=61";</script>`+
		`<link rel="canonical" href="?merchantId=%s&boutiqueId=61">`+
		`<img src="https://cdn.dsmcdn.com/sfweb-browsing/images/footer-etbis.png"></html>`, url.QueryEscape(reflected))
	return httpclient.RequestResponse{
		Request:  httpclient.RequestRecord{Method: method, URL: rawURL, Headers: headers},
		Response: httpclient.ResponseRecord{StatusCode: 200, Body: body, Headers: map[string]string{"Content-Type": "text/html"}},
	}, nil
}

func TestNoSQLiAuthBypass(t *testing.T) {
	loginBodyBytes, _ := json.Marshal(map[string]interface{}{
		"username": map[string]string{"$ne": ""},
		"password": map[string]string{"$ne": ""},
	})
	loginBody := string(loginBodyBytes)
	controlBody := nosql.ControlBody("username")
	client := &nosqlBodyClient{responses: map[string]string{
		"akca-nosql-base": `{"error":"invalid credentials"}`,
		controlBody:       `{"error":"invalid credentials"}`,
		loginBody:         `{"access_token":"eyJhbGciOiJIUzI1NiJ9.abc","token_type":"bearer"}`,
	}}
	target := ScanTarget{
		EndpointURL: "http://example.com/api/login", Method: "POST", Parameter: "username",
		Profile: reflection.ReflectionProfile{ContentType: "application/json"},
	}
	findings := testRunner(t, client).runNoSQLi(context.Background(), target)
	if len(findings) == 0 {
		t.Fatal("expected nosql finding")
	}
}

type nosqlBodyClient struct {
	responses map[string]string
}

func (m *nosqlBodyClient) Do(_ context.Context, method, rawURL string, body []byte, headers map[string]string) (httpclient.RequestResponse, error) {
	bodyStr := string(body)
	status := 200
	if bodyStr != "" {
		if resp, ok := m.responses[bodyStr]; ok {
			if strings.Contains(resp, "invalid credentials") {
				status = 401
			}
			return httpclient.RequestResponse{
				Request:  httpclient.RequestRecord{Method: method, URL: rawURL, Body: bodyStr},
				Response: httpclient.ResponseRecord{StatusCode: status, Body: resp, Headers: map[string]string{"Content-Type": "application/json"}},
			}, nil
		}
	}
	return httpclient.RequestResponse{
		Request:  httpclient.RequestRecord{Method: method, URL: rawURL, Body: bodyStr},
		Response: httpclient.ResponseRecord{StatusCode: 404, Body: "not found"},
	}, nil
}

type nosqlBracketClient struct{}

func (nosqlBracketClient) Do(_ context.Context, method, rawURL string, body []byte, headers map[string]string) (httpclient.RequestResponse, error) {
	u, _ := url.Parse(rawURL)
	status := 200
	responseBody := `{"items":[]}`
	for name := range u.Query() {
		if strings.Contains(name, "[$ne]") || strings.Contains(name, "[$gt]") {
			status = 500
			responseBody = `{"error":"MongoServerError: unknown operator $ne"}`
			break
		}
	}
	return httpclient.RequestResponse{
		Request: httpclient.RequestRecord{
			Method: method, URL: rawURL, Body: string(body), Headers: headers,
		},
		Response: httpclient.ResponseRecord{
			StatusCode: status, Body: responseBody,
			Headers: map[string]string{"Content-Type": "application/json"},
		},
	}, nil
}

func TestNoSQLiGETAPIBracketErrorHasCompleteProof(t *testing.T) {
	target := ScanTarget{
		EndpointURL: "http://example.com/api/search?username=alice",
		Method:      "GET",
		Parameter:   "username",
		Location:    "query",
	}
	findings := testRunner(t, nosqlBracketClient{}).runNoSQLi(context.Background(), target)
	if len(findings) == 0 {
		t.Fatal("expected reproduced bracket-operator NoSQL finding")
	}
	for _, finding := range findings {
		if finding.Evidence.Signal != "nosql_error_disclosure" {
			continue
		}
		if !finding.Evidence.Verification.ProofSatisfied ||
			!finding.Evidence.Verification.NegativeControlOK {
			t.Fatalf("NoSQL proof contract was incomplete: %+v", finding.Evidence.Verification)
		}
		if !strings.Contains(finding.Evidence.Payload.Value, "[$") {
			t.Fatalf("report evidence omitted the bracket payload: %+v", finding.Evidence.Payload)
		}
		return
	}
	t.Fatalf("NoSQL bracket finding missing from %+v", findings)
}

type bodyAwareClient struct {
	responses map[string]string
}

func (m *bodyAwareClient) Do(_ context.Context, method, rawURL string, body []byte, headers map[string]string) (httpclient.RequestResponse, error) {
	bodyStr := string(body)
	if bodyStr != "" {
		if resp, ok := m.responses[bodyStr]; ok {
			return httpclient.RequestResponse{
				Request:  httpclient.RequestRecord{Method: method, URL: rawURL, Body: bodyStr},
				Response: httpclient.ResponseRecord{StatusCode: 200, Body: resp, Headers: map[string]string{"Content-Type": "application/json"}},
			}, nil
		}
	}
	u, _ := url.Parse(rawURL)
	key := u.Query().Get("username")
	if key == "" {
		key = u.Query().Get("q")
	}
	resp := m.responses[key]
	if resp == "" {
		resp = m.responses["__default__"]
	}
	return httpclient.RequestResponse{
		Request:  httpclient.RequestRecord{Method: method, URL: rawURL, Body: bodyStr},
		Response: httpclient.ResponseRecord{StatusCode: 200, Body: resp, Headers: map[string]string{"Content-Type": "text/html"}},
	}, nil
}

func TestFindingPersistenceWithEvidence(t *testing.T) {
	db, err := storage.Open(t.TempDir() + "/mod.db")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	_ = db.Migrate()
	client := &mockClient{responses: map[string]string{
		"akca-xss-base":           "x",
		`"><svg/onload=alert(1)>`: `"><svg/onload=alert(1)>`,
	}}
	cfg := config.DefaultScanConfig()
	runner := NewRunner("scan-p", client, scope.NewEngine(cfg), db, verification.NewEngine(db, nil), nil, func(string, string, map[string]interface{}) error { return nil }, cfg)
	payloads := []payloadgen.Payload{{Value: `"><svg/onload=alert(1)>`, VulnClass: "xss", Variant: "html_breakout"}}
	_ = runner.runXSS(context.Background(), testTarget(payloads))
}

func TestCoreInjectionModuleParameterRestrictions(t *testing.T) {
	cfg := config.DefaultScanConfig()
	runner := &Runner{cfg: cfg}

	paramTarget := ScanTarget{EndpointURL: "https://example.com/api", Parameter: "id"}
	noParamTarget := ScanTarget{EndpointURL: "https://example.com/api", Parameter: ""}

	// Non-injection modules should work on parameterless endpoints
	for _, mod := range []string{"cors", "jwt", "oauth", "rate_limit", "broken_auth", "host_header", "bfla"} {
		shouldRun, reason := runner.shouldRunModule(mod, noParamTarget)
		if !shouldRun {
			t.Fatalf("expected module %s to run on parameterless target, got skipped: %s", mod, reason)
		}
	}

	// Injection mutation modules should require parameter
	for _, mod := range []string{"sqli", "nosql", "command_injection", "ssti", "xss"} {
		shouldRunNoParam, _ := runner.shouldRunModule(mod, noParamTarget)
		if shouldRunNoParam {
			t.Fatalf("expected injection module %s to be skipped on parameterless target", mod)
		}
		shouldRunParam, _ := runner.shouldRunModule(mod, paramTarget)
		if !shouldRunParam {
			t.Fatalf("expected injection module %s to run on target with parameter", mod)
		}
	}
}

func TestFairShareBudgetAllocationAndRollover(t *testing.T) {
	cfg := config.DefaultScanConfig()
	cfg.RequestBudget = 100
	runner := NewRunner("scan-budget-test", nil, nil, nil, nil, nil, func(string, string, map[string]interface{}) error { return nil }, cfg)

	if runner.categoryBudgets["injection"] != 35 {
		t.Fatalf("expected injection budget 35, got %d", runner.categoryBudgets["injection"])
	}
	if runner.categoryBudgets["serverside"] != 25 {
		t.Fatalf("expected serverside budget 25, got %d", runner.categoryBudgets["serverside"])
	}

	// Module can probe up to category limit
	for i := 0; i < 35; i++ {
		if !runner.canModuleProbe("sqli") {
			t.Fatalf("expected canModuleProbe to be true at probe %d", i)
		}
		runner.recordModuleProbeUsage("sqli")
	}

	// After hitting 35, canModuleProbe should return false
	if runner.canModuleProbe("sqli") {
		t.Fatal("expected canModuleProbe to be false after category budget exhausted")
	}

	// But another category (serverside) can still probe! (prevents starvation!)
	if !runner.canModuleProbe("ssrf") {
		t.Fatal("expected ssrf in serverside category to still have budget")
	}

	// When serverside completes with 25 unused requests, release to rollover pool
	runner.releaseUnusedCategoryBudget("serverside")
	if runner.rolloverPool.Load() != 25 {
		t.Fatalf("expected rollover pool 25, got %d", runner.rolloverPool.Load())
	}

	// Now sqli can tap into the rollover pool!
	if !runner.canModuleProbe("sqli") {
		t.Fatal("expected sqli to be able to probe using rollover pool")
	}
}

func TestCategoryBudgetIsolationDoesNotStarveOtherCategories(t *testing.T) {
	cfg := config.DefaultScanConfig()
	cfg.RequestBudget = 100
	runner := NewRunner("isolation-test", nil, nil, nil, nil, nil, func(string, string, map[string]interface{}) error { return nil }, cfg)

	// Simulate injection exhausting all 35 requests
	for i := 0; i < 35; i++ {
		runner.recordModuleProbeUsage("sqli")
	}

	// Sqli should now be exhausted
	if runner.canModuleProbe("sqli") {
		t.Fatal("expected sqli to be exhausted")
	}

	// Trigger markBudgetExhausted (e.g. from an HTTP budget notice or module exhaustion)
	runner.markBudgetExhausted("sqli", "http://example.com/test")

	// Critical check: SSRF (serverside), CORS (logic_auth), and security_headers (client_exposure)
	// MUST NOT BE STOPPED! They still have their own allocated budgets!
	if !runner.canModuleProbe("ssrf") {
		t.Fatal("ssrf in serverside category must not be starved by injection exhaustion!")
	}
	if !runner.canModuleProbe("cors") {
		t.Fatal("cors in logic_auth category must not be starved by injection exhaustion!")
	}
	if !runner.canModuleProbe("security_headers") {
		t.Fatal("security_headers in client_exposure category must not be starved by injection exhaustion!")
	}
	if !runner.canModuleProbe("xxe") {
		t.Fatal("xxe in serverside category must not be starved by injection exhaustion!")
	}
}

func TestDynamicCategoryBudgetAdjustmentFromTargets(t *testing.T) {
	cfg := config.DefaultScanConfig()
	cfg.RequestBudget = 1000
	runner := NewRunner("dynamic-budget-test", nil, nil, nil, nil, nil, func(string, string, map[string]interface{}) error { return nil }, cfg)

	// Heavy injection target surface (90 injection targets, 10 serverside, 10 auth)
	targets := make([]ScanTarget, 0, 110)
	for i := 0; i < 90; i++ {
		targets = append(targets, ScanTarget{
			EndpointURL: fmt.Sprintf("http://example.com/api/%d", i),
			Method:      "GET",
			Parameter:   fmt.Sprintf("param_%d", i),
			Location:    "query",
		})
	}
	for i := 0; i < 10; i++ {
		targets = append(targets, ScanTarget{
			EndpointURL: fmt.Sprintf("http://example.com/download/%d", i),
			Method:      "GET",
			Parameter:   "file_url",
			Location:    "query",
		})
	}

	runner.AdjustCategoryBudgetsFromTargets(targets)

	runner.categoryBudgetsMu.RLock()
	injBudget := runner.categoryBudgets["injection"]
	srvBudget := runner.categoryBudgets["serverside"]
	runner.categoryBudgetsMu.RUnlock()

	// Injection should receive significantly more budget than serverside due to surface distribution
	if injBudget <= srvBudget {
		t.Fatalf("expected injection budget (%d) > serverside budget (%d)", injBudget, srvBudget)
	}
	if injBudget < 400 {
		t.Fatalf("expected injection budget to scale up to at least 400 requests, got %d", injBudget)
	}
}

func TestPriorityOrderedTargetExecutionUnderBudget(t *testing.T) {
	targets := []ScanTarget{
		{EndpointURL: "http://example.com/low-risk", Method: "GET", Parameter: "low", Priority: 20},
		{EndpointURL: "http://example.com/high-risk-admin", Method: "POST", Parameter: "cmd", Priority: 95},
		{EndpointURL: "http://example.com/medium-risk", Method: "GET", Parameter: "id", Priority: 60},
	}

	ordered := orderTargetsByEndpointCoverage(targets)
	if len(ordered) != 3 {
		t.Fatalf("expected 3 targets, got %d", len(ordered))
	}

	// First target tested must be the highest risk (admin Priority 95)
	if ordered[0].Parameter != "cmd" {
		t.Fatalf("expected highest priority target 'cmd' first, got %q", ordered[0].Parameter)
	}
	// Second must be medium risk (id Priority 60)
	if ordered[1].Parameter != "id" {
		t.Fatalf("expected second priority target 'id', got %q", ordered[1].Parameter)
	}
	// Last must be low risk (low Priority 20)
	if ordered[2].Parameter != "low" {
		t.Fatalf("expected lowest priority target 'low' last, got %q", ordered[2].Parameter)
	}
}

func TestPerModuleSurfaceAdaptiveBudgetAllocation(t *testing.T) {
	cfg := config.DefaultScanConfig()
	cfg.RequestBudget = 0 // Unlimited global mode (surface-driven)
	runner := NewRunner("module-budget-test", nil, nil, nil, nil, nil, func(string, string, map[string]interface{}) error { return nil }, cfg)

	targets := make([]ScanTarget, 5)
	for i := 0; i < 5; i++ {
		targets[i] = ScanTarget{
			EndpointURL: fmt.Sprintf("http://example.com/api/v1/resource/%d", i),
			Method:      "GET",
			Parameter:   fmt.Sprintf("param%d", i),
		}
	}

	// Initialize surface-driven module budgets from 5 targets
	runner.InitModuleBudgetsFromTargets(targets)

	runner.moduleBudgetsMu.RLock()
	sqliBudget := runner.moduleBudgets["sqli"]
	ssrfBudget := runner.moduleBudgets["ssrf"]
	corsBudget := runner.moduleBudgets["cors"]
	runner.moduleBudgetsMu.RUnlock()

	// 5 targets * 24 probes/target = 120 probes
	if sqliBudget != 120 {
		t.Fatalf("expected sqli budget 120, got %d", sqliBudget)
	}
	// 5 targets * 12 probes/target = 60 probes
	if ssrfBudget != 60 {
		t.Fatalf("expected ssrf budget 60, got %d", ssrfBudget)
	}
	// 5 targets * 6 probes/target = 30 probes
	if corsBudget != 30 {
		t.Fatalf("expected cors budget 30, got %d", corsBudget)
	}

	// Probe SQLi up to its quota
	for i := 0; i < 120; i++ {
		if !runner.canModuleProbe("sqli") {
			t.Fatalf("expected sqli probe %d to be allowed", i)
		}
		runner.recordModuleProbeUsage("sqli")
	}

	// An estimate must never truncate an unlimited scan.
	if !runner.canModuleProbe("sqli") {
		t.Fatal("unlimited SQLi must continue beyond its estimated request count")
	}

	// Crucial: SSRF and CORS must still be allowed to run!
	if !runner.canModuleProbe("ssrf") {
		t.Fatal("ssrf must not be stopped when sqli exhausts its module quota")
	}
	if !runner.canModuleProbe("cors") {
		t.Fatal("cors must not be stopped when sqli exhausts its module quota")
	}
}

func TestPerModuleBudgetInitializesEveryCatalogModule(t *testing.T) {
	cfg := config.DefaultScanConfig()
	runner := NewRunner("module-budget-catalog-test", nil, nil, nil, nil, nil, nil, cfg)

	runner.InitModuleBudgetsFromTargets([]ScanTarget{{
		EndpointURL: "http://example.com/api/v1/resource",
		Method:      "GET",
		Parameter:   "id",
	}})

	runner.moduleBudgetsMu.RLock()
	defer runner.moduleBudgetsMu.RUnlock()
	for _, module := range ModuleCatalog() {
		if got := runner.moduleBudgets[module]; got <= 0 {
			t.Fatalf("module %q budget = %d, want positive catalog-derived budget", module, got)
		}
		if runner.moduleUsage[module] == nil {
			t.Fatalf("module %q usage counter was not initialized", module)
		}
	}
}

func TestRunXSSFallsThroughToDefaultProbesAfterSingleContextPayload(t *testing.T) {
	singleContext := []payloadgen.Payload{
		{Value: `</style><svg/onload=alert(1)>`, VulnClass: "xss", Variant: "css_breakout_svg", ExpectedSignal: "style_breakout"},
	}
	fallbackPayload := `"><svg/onload=alert(1)>`
	client := &mockClient{responses: map[string]string{
		"akca-xss-base": "<html><body>safe</body></html>",
		fallbackPayload: "<html><body>" + fallbackPayload + "</body></html>",
		"__default__":   "<html><body>neutral</body></html>",
	}}
	cfg := config.DefaultScanConfig()
	runner := NewRunner("scan-xss-fallthrough", client, scope.NewEngine(cfg), nil, verification.NewEngine(nil, nil), nil,
		func(string, string, map[string]interface{}) error { return nil }, cfg)
	findings := runner.runXSS(context.Background(), testTarget(singleContext))
	if len(findings) != 1 {
		t.Fatalf("expected fallback default XSS probes to confirm XSS when context payload failed, got %d findings", len(findings))
	}
	if findings[0].Evidence.Payload.Value != fallbackPayload {
		t.Fatalf("unexpected winning payload: %q", findings[0].Evidence.Payload.Value)
	}
}

func TestFastCommandInjectionReachesUnixPayloadsBeyondCanaryPrefix(t *testing.T) {
	target := ScanTarget{
		EndpointURL: "http://example.com/run?q=1", Method: "GET", Parameter: "q", Location: "query",
		Payloads: payloadgen.GenerationResult{Payloads: []payloadgen.Payload{
			{Value: ";id", VulnClass: "command_injection", Variant: "unix_semicolon_id", ExpectedSignal: "command_output"},
		}},
	}
	_, verificationSeed := commandCanarySeeds("scan-fast-cmd", target)
	verificationProbe := commandCanaryProbe(target.Payloads.Payloads[0], false, verificationSeed, "verification")
	client := &mockClient{responses: map[string]string{
		"akca-cmd-base":         "ok",
		";id":                   "uid=1000(app) gid=1000(app) groups=1000(app)",
		verificationProbe.Value: commandExpectedMarker(verificationProbe),
		"__default__":           "ok",
	}}
	cfg := config.DefaultScanConfig()
	cfg.ScanIntensity = "fast"
	cfg.AllowedVulnerabilityClasses = []string{"command_injection"}
	runner := NewRunner("scan-fast-cmd", client, scope.NewEngine(cfg), nil, verification.NewEngine(nil, nil), nil,
		func(string, string, map[string]interface{}) error { return nil }, cfg)
	findings := runner.runCommandInjection(context.Background(), target)
	if len(findings) == 0 {
		t.Fatal("fast command_injection stopped inside canary prefix instead of reaching ;id")
	}
}

func TestSSTIMalformedControlsStripClosingDelimiters(t *testing.T) {
	cases := map[string]string{
		"*{11*13}":     "*{11*13",
		"#{11*13}":     "#{11*13",
		"${{11*13}}":   "${{11*13",
		"[[${11*13}]]": "[[${11*13}",
		"[(13*17)]":    "[(13*17",
		"[= 11*13]":    "[= 11*13",
		"{{11*13}}":    "{{11*13",
		"<%= 11*13 %>": "<%= 11*13 ",
	}
	for input, want := range cases {
		if got := malformedSSTIPayload(input); got != want {
			t.Fatalf("malformedSSTIPayload(%q) = %q, want %q", input, got, want)
		}
	}
}
