package modules

import (
	"context"
	"net/url"
	"regexp"
	"strings"
	"sync"
	"testing"

	"github.com/akha-security/akca/engine/internal/config"
	"github.com/akha-security/akca/engine/internal/graphqlattack"
	"github.com/akha-security/akca/engine/internal/httpclient"
	"github.com/akha-security/akca/engine/internal/reflection"
	"github.com/akha-security/akca/engine/internal/scope"
	"github.com/akha-security/akca/engine/internal/testfixtures"
	"github.com/akha-security/akca/engine/internal/verification"
)

type groupDClient struct {
	responses map[string]string
	headers   map[string]map[string]string
	statuses  map[string]int
}

type passiveCountingClient struct {
	calls int
	body  string
}

func (c *passiveCountingClient) Do(_ context.Context, method, rawURL string, body []byte, headers map[string]string) (httpclient.RequestResponse, error) {
	c.calls++
	return httpclient.RequestResponse{
		Request:  httpclient.RequestRecord{Method: method, URL: rawURL, Body: string(body), Headers: headers},
		Response: httpclient.ResponseRecord{StatusCode: 200, Body: c.body, Headers: map[string]string{"Content-Type": "application/json"}},
	}, nil
}

type putCleanupClient struct {
	content       string
	cleanupFails  bool
	deleteAttempt bool
}

func (c *putCleanupClient) Do(_ context.Context, method, rawURL string, body []byte, headers map[string]string) (httpclient.RequestResponse, error) {
	status, responseBody := 404, "not found"
	switch method {
	case "PUT":
		c.content = string(body)
		status = 201
	case "GET":
		if c.content != "" {
			status, responseBody = 200, c.content
		}
	case "DELETE":
		c.deleteAttempt = true
		if c.cleanupFails {
			status, responseBody = 500, "cleanup failed"
		} else {
			c.content = ""
			status, responseBody = 204, ""
		}
	case "TRACE":
		status, responseBody = 405, "method not allowed"
	}
	return httpclient.RequestResponse{
		Request:  httpclient.RequestRecord{Method: method, URL: rawURL, Body: string(body), Headers: headers},
		Response: httpclient.ResponseRecord{StatusCode: status, Body: responseBody, Headers: map[string]string{"Content-Type": "text/plain"}},
	}, nil
}

func (m *groupDClient) lookup(rawURL string, body []byte, headers map[string]string) (string, int, map[string]string) {
	bodyStr := string(body)
	if bodyStr != "" {
		if resp, ok := m.responses[bodyStr]; ok {
			return resp, m.status(bodyStr), m.headers[bodyStr]
		}
	}
	for hk, hv := range headers {
		key := "hdr:" + strings.ToLower(hk) + ":" + hv
		if resp, ok := m.responses[key]; ok {
			return resp, m.status(key), m.headers[key]
		}
	}
	key := m.urlKey(rawURL)
	pathKey := ""
	if u, err := url.Parse(rawURL); err == nil {
		pathKey = u.Path
	}
	resp, ok := m.responses[key]
	if !ok && pathKey != "" {
		resp, ok = m.responses[pathKey]
		key = pathKey
	}
	if !ok {
		resp, ok = m.responses[rawURL]
		if ok {
			key = rawURL
		}
	}
	if !ok {
		resp = m.responses["__default__"]
	}
	extra := m.headers[key]
	if extra == nil && pathKey != "" {
		extra = m.headers[pathKey]
	}
	return resp, m.status(key), extra
}

func (m *groupDClient) status(key string) int {
	if s, ok := m.statuses[key]; ok {
		return s
	}
	return 200
}

func (m *groupDClient) urlKey(rawURL string) string {
	u, _ := url.Parse(rawURL)
	q := u.Query()
	for _, k := range []string{"q", "price", "claim", "msg", "role", "x"} {
		if vals, ok := q[k]; ok && len(vals) > 0 {
			if len(vals) > 1 {
				return vals[0] + "+" + vals[1]
			}
			return vals[0]
		}
	}
	return u.Path
}

func (m *groupDClient) Do(_ context.Context, method, rawURL string, body []byte, headers map[string]string) (httpclient.RequestResponse, error) {
	resp, status, extra := m.lookup(rawURL, body, headers)
	h := map[string]string{"Content-Type": "text/html", "Server": "Apache/2.4.49"}
	for k, v := range extra {
		h[k] = v
	}
	return httpclient.RequestResponse{
		Request:  httpclient.RequestRecord{Method: method, URL: rawURL, Headers: headers, Body: string(body)},
		Response: httpclient.ResponseRecord{StatusCode: status, Body: resp, Headers: h},
	}, nil
}

func groupDRunner(t *testing.T, c HTTPDoer, opts ...RunnerOption) *Runner {
	t.Helper()
	cfg := config.DefaultScanConfig()
	cfg.EnableBusinessLogicChecks = true
	cfg.EnableRaceConditionTesting = true
	return NewRunner("scan-d", c, scope.NewEngine(cfg), nil, verification.NewEngine(nil, nil), nil, func(string, string, map[string]interface{}) error { return nil }, cfg, opts...)
}

type tlsInspectorFunc func(context.Context, string) (TLSInspection, error)

func (f tlsInspectorFunc) Inspect(ctx context.Context, rawURL string) (TLSInspection, error) {
	return f(ctx, rawURL)
}

type websocketProberFunc func(context.Context, string, string) (httpclient.RequestResponse, error)

func (f websocketProberFunc) Probe(ctx context.Context, rawURL, payload string) (httpclient.RequestResponse, error) {
	return f(ctx, rawURL, payload)
}

type smugglingProberFunc func(context.Context, string, string) (SmugglingProbeResult, error)

func (f smugglingProberFunc) Probe(ctx context.Context, rawURL, variant string) (SmugglingProbeResult, error) {
	return f(ctx, rawURL, variant)
}

func TestSecurityHeadersMissing(t *testing.T) {
	c := &groupDClient{responses: map[string]string{"": "ok"}, headers: map[string]map[string]string{"": {}}}
	target := ScanTarget{EndpointURL: "http://example.com/", Method: "GET", Parameter: "q"}
	findings := groupDRunner(t, c).runSecurityHeaders(context.Background(), target)
	if len(findings) == 0 {
		t.Fatal("expected security header findings")
	}
}

func TestSecurityHeaderPolicyDetectsWeakHSTSAndScriptSchemes(t *testing.T) {
	c := &groupDClient{responses: map[string]string{"": "ok"}, headers: map[string]map[string]string{"": {
		"Content-Security-Policy":   "default-src 'self'; script-src data: http://cdn.example 'unsafe-inline'",
		"Strict-Transport-Security": "max-age=300",
		"X-Frame-Options":           "DENY", "X-Content-Type-Options": "nosniff", "Referrer-Policy": "strict-origin",
		"Permissions-Policy": "camera=()", "Cross-Origin-Opener-Policy": "same-origin",
	}}}
	findings := groupDRunner(t, c).runSecurityHeaders(context.Background(), ScanTarget{EndpointURL: "https://example.com/", Method: "GET"})
	signals := map[string]bool{}
	for _, finding := range findings {
		signals[finding.Evidence.Signal] = true
	}
	for _, want := range []string{"csp_unsafe_script_scheme", "csp_insecure_script_source", "hsts_short_max_age", "hsts_missing_include_subdomains"} {
		if !signals[want] {
			t.Errorf("missing %s in %v", want, signals)
		}
	}
}

func TestTLSMisconfiguration(t *testing.T) {
	c := &groupDClient{responses: map[string]string{"": "ok"}}
	inspector := tlsInspectorFunc(func(context.Context, string) (TLSInspection, error) {
		return TLSInspection{Signals: []string{"weak_protocol"}, Protocol: "TLS 1.0", Cipher: "TLS_RSA_WITH_AES_128_CBC_SHA"}, nil
	})
	target := ScanTarget{EndpointURL: "https://example.com/", Method: "GET", Parameter: "q"}
	findings := groupDRunner(t, c, WithTLSInspector(inspector)).runTLSMisconfig(context.Background(), target)
	if len(findings) == 0 {
		t.Fatal("expected tls findings")
	}
}

func TestVulnerableComponentsCVE(t *testing.T) {
	c := &groupDClient{responses: map[string]string{"": "powered by log4j 2.14.1"}}
	target := ScanTarget{EndpointURL: "http://example.com/api", Method: "GET", Parameter: "q"}
	findings := groupDRunner(t, c).runVulnerableComponents(context.Background(), target)
	if len(findings) != 0 {
		t.Fatal("component inventory must not duplicate known_cve findings")
	}
}

func TestKnownCVEDetection(t *testing.T) {
	c := &groupDClient{responses: map[string]string{"": "log4j-core 2.14.1"}}
	target := ScanTarget{EndpointURL: "http://example.com/", Method: "GET", Parameter: "q"}
	findings := groupDRunner(t, c).runKnownCVE(context.Background(), target)
	if len(findings) != 0 {
		t.Fatal("banner-only version text must not prove a known CVE")
	}
}

func TestSensitiveDataExposure(t *testing.T) {
	c := &groupDClient{responses: map[string]string{
		"/profile": "patient ssn 123-45-6789",
	}}
	target := ScanTarget{EndpointURL: "http://example.com/profile", Method: "GET", Parameter: "q"}
	findings := groupDRunner(t, c).runSensitiveData(context.Background(), target)
	if len(findings) == 0 {
		t.Fatal("expected sensitive data finding")
	}
}

func TestSensitiveDataUsesIncompleteObservedBodyWithoutRefetch(t *testing.T) {
	client := &passiveCountingClient{body: `{"fallback":"must not be fetched"}`}
	observed := &httpclient.RequestResponse{
		Request:  httpclient.RequestRecord{Method: "GET", URL: "http://example.com/profile"},
		Response: httpclient.ResponseRecord{StatusCode: 200, Body: `{"ssn":"123-45-6789"}`, BodyTruncated: true, Headers: map[string]string{"Content-Type": "application/json"}},
	}
	target := ScanTarget{EndpointURL: "http://example.com/profile", Method: "GET", ObservedResponse: observed, ObservedComplete: false}
	findings := groupDRunner(t, client).runSensitiveData(context.Background(), target)
	if len(findings) == 0 {
		t.Fatal("expected sensitive data finding from captured partial response")
	}
	if client.calls != 0 {
		t.Fatalf("passive sensitive-data analysis re-fetched the endpoint %d times", client.calls)
	}
}

func TestPassiveContentCacheIsSharedAcrossModules(t *testing.T) {
	client := &passiveCountingClient{body: `{"ssn":"123-45-6789","token":"` + testfixtures.GitHubToken() + `"}`}
	runner := groupDRunner(t, client)
	target := ScanTarget{EndpointURL: "http://example.com/profile", Method: "GET"}
	_ = runner.runSensitiveData(context.Background(), target)
	_ = runner.runSecretExposure(context.Background(), target)
	if client.calls != 1 {
		t.Fatalf("passive modules downloaded the same endpoint %d times, want 1", client.calls)
	}
}

func TestPassiveContentCacheHitCountsAsModuleEvidence(t *testing.T) {
	client := &passiveCountingClient{body: `{"ok":true}`}
	runner := groupDRunner(t, client)
	target := ScanTarget{EndpointURL: "http://example.com/profile", Method: "GET"}
	if _, err := runner.cachedPassiveContentProbe(context.Background(), "sensitive_data", target); err != nil {
		t.Fatal(err)
	}
	state := &targetRun{managed: true}
	ctx := withTargetRun(context.Background(), state)
	if _, err := runner.cachedPassiveContentProbe(ctx, "secret_exposure", target); err != nil {
		t.Fatal(err)
	}
	if client.calls != 1 || state.responses.Load() != 1 || !state.evidence.Load() {
		t.Fatalf("cache hit not counted as evidence: requests=%d responses=%d evidence=%v", client.calls, state.responses.Load(), state.evidence.Load())
	}
}

func TestDirectoryListingIsReportedWithoutInjectedBaseline(t *testing.T) {
	body := `<html><head><title>Index of /assets/</title></head><body><h1>Index of /assets/</h1><a href="../">Parent Directory</a><a href="logo.png">logo.png</a></body></html>`
	c := &groupDClient{responses: map[string]string{"/assets/": body}}
	target := ScanTarget{EndpointURL: "http://example.com/assets/", Method: "GET"}
	findings := groupDRunner(t, c).runSensitiveData(context.Background(), target)
	if len(findings) != 1 {
		t.Fatalf("expected one directory listing finding, got %d: %+v", len(findings), findings)
	}
	if findings[0].Title != "Directory listing enabled" || findings[0].Severity != "medium" {
		t.Fatalf("unexpected directory listing finding: %+v", findings[0])
	}
}

func TestSecretExposure(t *testing.T) {
	c := &groupDClient{responses: map[string]string{
		"akca-secret-base": "config page",
		"/config":          `api_key="` + testfixtures.GitHubToken() + `"`,
	}}
	target := ScanTarget{EndpointURL: "http://example.com/config", Method: "GET", Parameter: "q"}
	findings := groupDRunner(t, c).runSecretExposure(context.Background(), target)
	if len(findings) == 0 {
		t.Fatal("expected secret exposure finding")
	}
}

func TestPassiveSecretExposureDoesNotInjectBaselineMarker(t *testing.T) {
	var mu sync.Mutex
	var requests []string
	c := &activeDynamicClient{handler: func(method, rawURL string, headers map[string]string) httpclient.ResponseRecord {
		mu.Lock()
		requests = append(requests, rawURL)
		mu.Unlock()
		return httpclient.ResponseRecord{StatusCode: 200, Body: `api_key="` + testfixtures.GitHubToken() + `"`, Headers: map[string]string{"Content-Type": "text/plain"}}
	}}
	cfg := config.DefaultScanConfig()
	cfg.PassiveMode = true
	cfg.AllowedVulnerabilityClasses = []string{"secret_exposure"}
	r := NewRunner("scan-passive-module", c, scope.NewEngine(cfg), nil, verification.NewEngine(nil, nil), nil,
		func(string, string, map[string]interface{}) error { return nil }, cfg)
	findings := r.runSecretExposure(context.Background(), ScanTarget{EndpointURL: "https://example.com/config?q=original", Method: "GET", Parameter: "q"})
	if len(findings) == 0 {
		t.Fatal("passive secret inspection should retain evidence-backed findings")
	}
	mu.Lock()
	defer mu.Unlock()
	for _, rawURL := range requests {
		if strings.Contains(rawURL, "akca-secret-base") {
			t.Fatalf("passive mode injected a differential marker: %s", rawURL)
		}
	}
}

func TestSecretExposureScansSameURLOnceAcrossParameterSurfaces(t *testing.T) {
	var mu sync.Mutex
	var requests []string
	c := &activeDynamicClient{handler: func(method, rawURL string, headers map[string]string) httpclient.ResponseRecord {
		mu.Lock()
		requests = append(requests, rawURL)
		mu.Unlock()
		return httpclient.ResponseRecord{StatusCode: 200, Body: `api_key="` + testfixtures.GitHubToken() + `"`, Headers: map[string]string{"Content-Type": "text/plain"}}
	}}
	cfg := config.DefaultScanConfig()
	cfg.AllowedVulnerabilityClasses = []string{"secret_exposure"}
	r := NewRunner("scan-secret-once", c, scope.NewEngine(cfg), nil, verification.NewEngine(nil, nil), nil,
		func(string, string, map[string]interface{}) error { return nil }, cfg)
	targets := []ScanTarget{
		{EndpointURL: "https://example.com/config?debug=true", Method: "GET", Parameter: "debug"},
		{EndpointURL: "https://example.com/config?debug=true", Method: "GET", Parameter: "token"},
	}
	var findings []ModuleFinding
	for _, target := range targets {
		if r.contentModuleOnce("secret_exposure", target) {
			findings = append(findings, r.runSecretExposure(context.Background(), target)...)
		}
	}
	if len(findings) == 0 {
		t.Fatal("expected secret exposure finding")
	}
	mu.Lock()
	defer mu.Unlock()
	if len(requests) != 1 {
		t.Fatalf("expected one passive fetch for duplicate URL surfaces, got %d: %v", len(requests), requests)
	}
	if strings.Contains(requests[0], "akca-secret-base") {
		t.Fatalf("secret exposure must not inject an active baseline marker: %s", requests[0])
	}
}

func TestCICDExposure(t *testing.T) {
	c := &groupDClient{
		responses: map[string]string{"/.git/HEAD": "ref: refs/heads/main"},
		statuses:  map[string]int{"/.git/HEAD": 200},
	}
	target := ScanTarget{EndpointURL: "http://example.com/jenkins/app", Method: "GET", Parameter: "q"}
	findings := groupDRunner(t, c).runGitDeepRecovery(context.Background(), target)
	if len(findings) == 0 {
		t.Fatal("expected cicd exposure finding")
	}
}

func TestGraphQLIntrospection(t *testing.T) {
	c := &groupDClient{responses: map[string]string{
		graphqlattack.BaselineQuery:                      `{"data":{"__typename":"Query"}}`,
		graphQLIntrospectionQuery:                        `{"data":{"__schema":{"queryType":{"name":"Query"},"types":[{"name":"Query","kind":"OBJECT","fields":[{"name":"viewer","args":[],"type":{"kind":"OBJECT","name":"User"}}]},{"name":"User","kind":"OBJECT","fields":[{"name":"password","type":{"kind":"SCALAR","name":"String"}}]}]}}}`,
		`{"query":"{ viewer { __typename password } }"}`: `{"data":{"viewer":{"__typename":"User","password":null}}}`,
		"__default__":                                    `{"errors":[{"message":"Cannot query field"}]}`,
	}}
	target := ScanTarget{
		EndpointURL: "http://example.com/graphql", Method: "POST", Parameter: "body",
		Profile: reflection.ReflectionProfile{ContentType: "application/json"},
	}
	findings := groupDRunner(t, c).runGraphQL(context.Background(), target)
	if len(findings) != 0 {
		t.Fatal("introspection availability alone must not be reported as a vulnerability")
	}
}

func TestScriptSourceBrokenCDN(t *testing.T) {
	c := &groupDClient{responses: map[string]string{
		"/page":                         `<html><script src="https://cdn.vendor.com/app.js"></script></html>`,
		"https://cdn.vendor.com/app.js": "There isn't a GitHub Pages site here.",
	}}
	target := ScanTarget{
		EndpointURL: "http://example.com/page", Method: "GET", Parameter: "q",
		Profile: reflection.ReflectionProfile{ContentType: "text/html"},
	}
	findings := groupDRunner(t, c).runScriptSource(context.Background(), target)
	if len(findings) == 0 {
		t.Fatal("expected script source finding")
	}
}

func TestGraphQLCapabilitiesAreNotReportedAsAbuse(t *testing.T) {
	batch := graphqlattack.BuildBatchProbe(2)
	c := &groupDClient{responses: map[string]string{
		graphqlattack.BaselineQuery: `{"data":{"__typename":"Query"}}`,
		graphQLIntrospectionQuery:   `{"data":{"__schema":{"queryType":{"name":"Query"},"types":[{"name":"Query","kind":"OBJECT","fields":[]}]}}}`,
		batch.Body:                  `[{"data":{"__typename":"Query"}},{"data":{"__typename":"Query"}}]`,
		"__default__":               `{"errors":[{"message":"Cannot query field"}]}`,
	}}
	target := ScanTarget{
		EndpointURL: "http://example.com/graphql", Method: "GET", Parameter: "user",
		Profile: reflection.ReflectionProfile{ContentType: "application/json"},
	}
	findings := groupDRunner(t, c).runGraphQL(context.Background(), target)
	if len(findings) != 0 {
		t.Fatalf("batch support and validation errors must not be reported as vulnerabilities: %+v", findings)
	}
}

func TestGraphQLUsesIntrospectionFieldsForSecretExposure(t *testing.T) {
	c := &groupDClient{responses: map[string]string{
		graphqlattack.BaselineQuery:                     `{"data":{"__typename":"Query"}}`,
		graphQLIntrospectionQuery:                       `{"data":{"__schema":{"queryType":{"name":"Query"},"types":[{"name":"Query","kind":"OBJECT","fields":[{"name":"account","args":[],"type":{"kind":"OBJECT","name":"Account"}}]},{"name":"Account","kind":"OBJECT","fields":[{"name":"apiKey","args":[],"type":{"kind":"SCALAR","name":"String"}}]}]}}}`,
		`{"query":"{ account { __typename apiKey } }"}`: `{"data":{"account":{"__typename":"Account","apiKey":"` + testfixtures.StripeSecretKey() + `"}}}`,
		"__default__":                                   `{"errors":[{"message":"Cannot query field"}]}`,
	}}
	target := ScanTarget{EndpointURL: "http://example.com/graphql", Method: "POST", Parameter: "body"}
	findings := groupDRunner(t, c).runGraphQL(context.Background(), target)
	if len(findings) == 0 {
		t.Fatal("expected graphql schema probe to find credential material")
	}
	if findings[0].Evidence.Signal != "graphql_server_secret_exposure" {
		t.Fatalf("unexpected graphql signal: %+v", findings[0].Evidence)
	}
}

func TestGraphQLReportsStructuredErrorDisclosures(t *testing.T) {
	cases := []struct {
		name   string
		probe  graphqlattack.Probe
		body   string
		status int
		signal string
	}{
		{
			name:   "stack trace",
			probe:  graphqlattack.DiscoveryProbes()[0],
			body:   `{"errors":[{"message":"resolver failed","extensions":{"exception":{"stacktrace":["Error: failed","at resolve (/srv/api/resolver.js:10:20)"]}}}]}`,
			status: 500,
			signal: "graphql_stack_trace_disclosure",
		},
		{
			name:   "database error",
			probe:  graphqlattack.DiscoveryProbes()[1],
			body:   `{"errors":[{"message":"SQLSTATE[42P01]: relation does not exist"}]}`,
			status: 400,
			signal: "graphql_database_error_disclosure",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			c := &groupDClient{
				responses: map[string]string{
					graphqlattack.BaselineQuery: `{"data":{"__typename":"Query"}}`,
					graphQLIntrospectionQuery:   `{"data":{"__schema":{"queryType":{"name":"Query"},"types":[{"name":"Query","kind":"OBJECT","fields":[]}]}}}`,
					tc.probe.Body:               tc.body,
					"__default__":               `{"errors":[{"message":"Cannot query field"}]}`,
				},
				statuses: map[string]int{tc.probe.Body: tc.status},
			}
			target := ScanTarget{EndpointURL: "http://example.com/graphql/" + tc.name, Method: "POST", Parameter: "body"}
			findings := groupDRunner(t, c).runGraphQL(context.Background(), target)
			if len(findings) == 0 {
				t.Fatalf("expected %s finding", tc.signal)
			}
			if findings[0].Evidence.Signal != tc.signal {
				t.Fatalf("unexpected graphql signal: %+v", findings[0].Evidence)
			}
		})
	}
}

func TestWebSocketDeepTesting(t *testing.T) {
	c := &groupDClient{responses: map[string]string{}}
	prober := websocketProberFunc(func(_ context.Context, rawURL, payload string) (httpclient.RequestResponse, error) {
		body := "ok"
		if payload == "'" {
			body = "SQLSTATE[42000]: syntax error near quote"
		}
		exchange := httpclient.RequestResponse{
			Request:  httpclient.RequestRecord{Method: "GET", URL: rawURL, Body: payload},
			Response: httpclient.ResponseRecord{StatusCode: 101, Body: body},
		}
		httpclient.StampExchange(&exchange)
		return exchange, nil
	})
	target := ScanTarget{EndpointURL: "http://example.com/ws/socket", Method: "GET", Parameter: "msg"}
	findings := groupDRunner(t, c, WithWebSocketProber(prober)).runWebSocket(context.Background(), target)
	if len(findings) == 0 {
		t.Fatal("expected websocket finding")
	}
	if findings[0].Evidence.Signal != "ws_database_error_disclosure" {
		t.Fatalf("unexpected websocket signal: %s", findings[0].Evidence.Signal)
	}
}

func TestCloudStorageExposure(t *testing.T) {
	c := &groupDClient{
		responses: map[string]string{
			"https://example.s3.amazonaws.com/": "<ListBucketResult><Contents><Key>secret</Key></Contents></ListBucketResult>",
		},
		statuses: map[string]int{"https://example.s3.amazonaws.com/": 200},
	}
	target := ScanTarget{EndpointURL: "https://example.s3.amazonaws.com/", Method: "GET", Parameter: "q"}
	findings := groupDRunner(t, c).runCloudStorage(context.Background(), target)
	if len(findings) == 0 {
		t.Fatal("expected cloud storage finding")
	}
}

func TestClientSSTI(t *testing.T) {
	c := &groupDClient{responses: map[string]string{"akca-base": "base", "__default__": "template"}}
	renderer := clientSSTIRenderer{}
	target := ScanTarget{
		EndpointURL: "http://example.com/render", Method: "GET", Parameter: "q",
		Profile: reflection.ReflectionProfile{ContentType: "text/html"},
	}
	findings := groupDRunner(t, c, WithBrowserRenderer(renderer)).runClientSSTI(context.Background(), target)
	if len(findings) == 0 {
		t.Fatal("expected client ssti finding")
	}
}

func TestRequestSmugglingSignal(t *testing.T) {
	c := &groupDClient{responses: map[string]string{}}
	prober := smugglingProberFunc(func(_ context.Context, rawURL, variant string) (SmugglingProbeResult, error) {
		control := httpclient.RequestResponse{
			Request:  httpclient.RequestRecord{Method: "POST", URL: rawURL, Body: "valid pipeline"},
			Response: httpclient.ResponseRecord{StatusCode: 200, Body: "two normal responses"},
		}
		attack := httpclient.RequestResponse{
			Request:  httpclient.RequestRecord{Method: "POST", URL: rawURL, Body: "raw conflicting framing"},
			Response: httpclient.ResponseRecord{StatusCode: 200, Body: "response queue differential"},
		}
		httpclient.StampExchange(&control)
		httpclient.StampExchange(&attack)
		replay := attack
		replay.ExchangeID = ""
		httpclient.StampExchange(&replay)
		return SmugglingProbeResult{
			Confirmed: variant == "cl_te", Signal: variant,
			Reason:   "repeated raw HTTP/1.1 response queue differential",
			Exchange: attack, Control: control, Attempts: []httpclient.RequestResponse{attack, replay},
		}, nil
	})
	target := ScanTarget{EndpointURL: "http://example.com/", Method: "POST", Parameter: "q"}
	findings := groupDRunner(t, c, WithSmugglingProber(prober)).runSmuggling(context.Background(), target)
	if len(findings) == 0 {
		t.Fatal("expected smuggling finding")
	}
}

func TestRequestSmugglingSkipsGETSurface(t *testing.T) {
	c := &groupDClient{responses: map[string]string{}}
	target := ScanTarget{EndpointURL: "http://example.com/", Method: "GET", Parameter: "q"}
	findings := groupDRunner(t, c).runSmuggling(context.Background(), target)
	if len(findings) != 0 {
		t.Fatalf("expected GET smuggling surface to be skipped, got %d", len(findings))
	}
}

func TestPrototypePollution(t *testing.T) {
	c := &groupDClient{responses: map[string]string{
		`{"name":"akca"}`:                 `{"ok":true}`,
		`{"__proto__":{"polluted":true}}`: `{"polluted":true}`,
	}}
	target := ScanTarget{
		EndpointURL: "http://example.com/api", Method: "POST", Parameter: "body",
		Profile: reflection.ReflectionProfile{ContentType: "application/json"},
	}
	findings := groupDRunner(t, c).runPrototypePollution(context.Background(), target)
	if len(findings) != 0 {
		t.Fatal("a reflected polluted key without cross-request state proof must not be reported")
	}
}

func TestLDAPXPathHeaderInjection(t *testing.T) {
	c := &groupDClient{
		responses: map[string]string{
			"*)(uid=*":                            "ldap matched users",
			"hdr:x-test:test\r\nX-Injected: true": "ok",
		},
		headers: map[string]map[string]string{
			"hdr:x-test:test\r\nX-Injected: true": {"X-Injected": "true"},
		},
	}
	target := ScanTarget{EndpointURL: "http://example.com/search", Method: "GET", Parameter: "q"}
	findings := groupDRunner(t, c).runLDAPXPathInjection(context.Background(), target)
	if len(findings) == 0 {
		t.Fatal("expected ldap/xpath/header injection finding")
	}
}

func TestCRLFInjectionRunsAsFirstClassModule(t *testing.T) {
	payload := "\r\nX-Akca-CRLF: akca-crlf-q"
	c := &groupDClient{
		responses: map[string]string{
			"__default__": "ok",
			payload:       "ok",
		},
		headers: map[string]map[string]string{
			payload: {"X-Akca-CRLF": "akca-crlf-q"},
		},
	}
	target := ScanTarget{EndpointURL: "http://example.com/search", Method: "GET", Parameter: "q", Location: "query"}
	r := groupDRunner(t, c)
	findings := r.runCRLF(context.Background(), target)
	if len(findings) == 0 || findings[0].VulnClass != "crlf" {
		t.Fatalf("expected first-class CRLF finding, got %+v", findings)
	}
}

func TestCRLFInjectionDoesNotSkipCommonParameterNames(t *testing.T) {
	c := &activeDynamicClient{handler: func(method, rawURL string, headers map[string]string) httpclient.ResponseRecord {
		resp := httpclient.ResponseRecord{StatusCode: 200, Body: "ok", Headers: map[string]string{"Content-Type": "text/plain"}}
		u, _ := url.Parse(rawURL)
		value := u.Query().Get("id")
		if strings.Contains(value, "X-Akca-CRLF:") {
			token := value[strings.Index(value, "akca-crlf-"):]
			resp.Headers["X-Akca-CRLF"] = strings.TrimSpace(token)
		}
		return resp
	}}
	target := ScanTarget{EndpointURL: "http://example.com/search?id=1", Method: "GET", Parameter: "id", Location: "query"}
	cfg := config.DefaultScanConfig()
	r := NewRunner("scan-crlf-id", c, scope.NewEngine(cfg), nil, verification.NewEngine(nil, nil), nil,
		func(string, string, map[string]interface{}) error { return nil }, cfg)
	findings := r.runCRLF(context.Background(), target)
	if len(findings) == 0 {
		t.Fatal("expected CRLF finding on common parameter name id")
	}
}

func TestCRLFBodySplittingPassesVerification(t *testing.T) {
	c := &activeDynamicClient{handler: func(method, rawURL string, headers map[string]string) httpclient.ResponseRecord {
		resp := httpclient.ResponseRecord{StatusCode: 200, Body: "ok", Headers: map[string]string{"Content-Type": "text/plain"}}
		u, _ := url.Parse(rawURL)
		value := u.Query().Get("next")
		if strings.Contains(value, "AKCA_CRLF_BODY_") {
			resp.Body = "ok " + value
		}
		return resp
	}}
	target := ScanTarget{EndpointURL: "http://example.com/redirect?next=/home", Method: "GET", Parameter: "next", Location: "query"}
	cfg := config.DefaultScanConfig()
	r := NewRunner("scan-crlf-body", c, scope.NewEngine(cfg), nil, verification.NewEngine(nil, nil), nil,
		func(string, string, map[string]interface{}) error { return nil }, cfg)
	findings := r.runCRLF(context.Background(), target)
	if len(findings) == 0 {
		t.Fatal("expected CRLF body-splitting finding")
	}
	foundBody := false
	for _, finding := range findings {
		if finding.Evidence.Signal == "crlf_body_injection" {
			foundBody = true
			break
		}
	}
	if !foundBody {
		t.Fatalf("expected body-splitting signal, got %+v", findings)
	}
}

func TestDebugAdminExposure(t *testing.T) {
	c := &groupDClient{responses: map[string]string{"/debug": "stack trace at admin panel"}}
	target := ScanTarget{EndpointURL: "http://example.com/debug", Method: "GET", Parameter: "x"}
	findings := groupDRunner(t, c).runDebugAdmin(context.Background(), target)
	if len(findings) == 0 {
		t.Fatal("expected debug admin finding")
	}
}

func TestBusinessLogicSignal(t *testing.T) {
	c := &groupDClient{responses: map[string]string{
		"100": "total: 100",
		"0":   "order confirmed total: 0",
	}}
	target := ScanTarget{EndpointURL: "http://example.com/checkout", Method: "GET", Parameter: "price"}
	findings := groupDRunner(t, c).runBusinessLogic(context.Background(), target)
	if len(findings) != 0 {
		t.Fatal("business-logic lead must remain manual until a state invariant is proven")
	}
}

func TestRaceConditionDetection(t *testing.T) {
	c := &groupDClient{responses: map[string]string{"bonus": "bonus claimed success"}}
	target := ScanTarget{EndpointURL: "http://example.com/redeem", Method: "GET", Parameter: "claim"}
	findings := groupDRunner(t, c).runRaceCondition(context.Background(), target)
	if len(findings) != 0 {
		t.Fatal("race-condition lead must remain manual until an atomicity violation is proven")
	}
}

func TestLDAPAndXPathSignaturesAreCaseInsensitive(t *testing.T) {
	if !ldapErrorSignal("Unhandled Exception in LDAP", "ok") {
		t.Fatal("mixed-case LDAP signature was missed")
	}
	if !xpathErrorSignal("XPathException: invalid query", "ok") {
		t.Fatal("mixed-case XPath signature was missed")
	}
}

func TestRunLDAPInjectionDetectsVulnerability(t *testing.T) {
	c := &groupDClient{
		responses: map[string]string{
			"http://example.com/search?user=":    "ok baseline",
			"http://example.com/search?user=%2A": "Error: javax.naming.directory.InvalidSearchFilterException: bad filter",
		},
		statuses: map[string]int{
			"http://example.com/search?user=":    200,
			"http://example.com/search?user=%2A": 200,
		},
	}
	target := ScanTarget{EndpointURL: "http://example.com/search", Method: "GET", Parameter: "user", Location: "query"}
	findings := groupDRunner(t, c).runLDAPInjection(context.Background(), target)
	if len(findings) == 0 {
		t.Fatal("expected LDAP injection finding")
	}
	if findings[0].VulnClass != "ldap" {
		t.Fatalf("expected vulnClass 'ldap', got %s", findings[0].VulnClass)
	}
}

func TestRunXPathInjectionDetectsVulnerability(t *testing.T) {
	c := &groupDClient{
		responses: map[string]string{
			"http://example.com/query?q=":                      "ok baseline",
			"http://example.com/query?q=%27+or+%271%27%3D%271": "Warning: SimpleXMLElement::xpath(): Invalid expression in xpath",
		},
		statuses: map[string]int{
			"http://example.com/query?q=":                      200,
			"http://example.com/query?q=%27+or+%271%27%3D%271": 200,
		},
	}
	target := ScanTarget{EndpointURL: "http://example.com/query", Method: "GET", Parameter: "q", Location: "query"}
	findings := groupDRunner(t, c).runXPathInjection(context.Background(), target)
	if len(findings) == 0 {
		t.Fatal("expected XPath injection finding")
	}
	if findings[0].VulnClass != "xpath" {
		t.Fatalf("expected vulnClass 'xpath', got %s", findings[0].VulnClass)
	}
}

func TestHTTPPutFindingRequiresVerifiedCleanup(t *testing.T) {
	for _, tc := range []struct {
		name         string
		cleanupFails bool
		wantFinding  bool
	}{
		{name: "cleanup succeeds", wantFinding: true},
		{name: "cleanup fails", cleanupFails: true, wantFinding: false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			client := &putCleanupClient{cleanupFails: tc.cleanupFails}
			cfg := config.DefaultScanConfig()
			r := NewRunner("http-methods", client, scope.NewEngine(cfg), nil, verification.NewEngine(nil, nil), nil,
				func(string, string, map[string]interface{}) error { return nil }, cfg)
			findings := r.runHTTPMethods(context.Background(), ScanTarget{EndpointURL: "http://example.com/uploads", Method: "GET"})
			if client.deleteAttempt != true {
				t.Fatal("PUT canary cleanup was not attempted")
			}
			if got := len(findings) == 1; got != tc.wantFinding {
				t.Fatalf("finding=%v want %v", got, tc.wantFinding)
			}
		})
	}
}

func TestAPIVersioningDiscovery(t *testing.T) {
	c := &groupDClient{
		responses: map[string]string{"/api/v2": `{"version":"v2"}`},
		statuses:  map[string]int{"/api/v2": 200},
		headers:   map[string]map[string]string{"/api/v2": {"Content-Type": "application/json"}},
	}
	target := ScanTarget{EndpointURL: "http://example.com/api", Method: "GET", Parameter: "q"}
	findings := groupDRunner(t, c).runAPIVersioning(context.Background(), target)
	if len(findings) == 0 {
		t.Fatal("expected api versioning finding")
	}
}

func TestRunGroupDCanRunCICDExposureByAllowList(t *testing.T) {
	c := &groupDClient{
		responses: map[string]string{"/.env": "API_KEY=secretvalue123"},
		statuses:  map[string]int{"/.env": 200},
	}
	cfg := config.DefaultScanConfig()
	cfg.AllowedVulnerabilityClasses = []string{"cicd_exposure"}
	r := NewRunner("scan-d", c, scope.NewEngine(cfg), nil, verification.NewEngine(nil, nil), nil, func(string, string, map[string]interface{}) error { return nil }, cfg)
	target := ScanTarget{EndpointURL: "http://example.com/jenkins", Method: "GET", Parameter: "q"}
	findings, err := r.RunGroupD(context.Background(), []ScanTarget{target})
	if err != nil {
		t.Fatal(err)
	}
	if len(findings) == 0 {
		t.Fatal("expected cicd_exposure to run independently from git_recovery")
	}
	for _, f := range findings {
		if f.VulnClass != "cicd_exposure" {
			t.Fatalf("unexpected finding class with allow list: %s", f.VulnClass)
		}
	}
}

func TestGroupDManifestsPresent(t *testing.T) {
	if len(GroupDRegistry) < 20 {
		t.Fatalf("expected 20 group D modules, got %d", len(GroupDRegistry))
	}
}

type clientSSTIRenderer struct{}

func (clientSSTIRenderer) Render(_ context.Context, rawURL string) (string, error) {
	decoded, _ := url.QueryUnescape(rawURL)
	re := regexp.MustCompile(`akca-csti-[A-Za-z0-9_-]+`)
	marker := re.FindString(decoded)
	return `<html data-akca-csti="` + marker + `"></html>`, nil
}

func TestRunLDAPXPathInjectionCoversDoubleQuoteXPathAndErrors(t *testing.T) {
	c := &groupDClient{
		responses: map[string]string{
			`http://example.com/search?q=%22+or+%221%22%3D%221`: "SimpleXMLElement::xpath(): Invalid predicate",
		},
		statuses: map[string]int{
			`http://example.com/search?q=%22+or+%221%22%3D%221`: 500,
		},
	}
	target := ScanTarget{EndpointURL: "http://example.com/search", Method: "GET", Parameter: "q", Location: "query"}
	findings := groupDRunner(t, c).runLDAPXPathInjection(context.Background(), target)
	if len(findings) == 0 {
		t.Fatal("expected runLDAPXPathInjection to reach double-quote XPath probe and match signature")
	}
}
