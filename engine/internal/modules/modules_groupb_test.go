package modules

import (
	"context"
	"fmt"
	"net/url"
	"regexp"
	"strings"
	"testing"

	"github.com/akha-security/akca/engine/internal/config"
	"github.com/akha-security/akca/engine/internal/httpclient"
	"github.com/akha-security/akca/engine/internal/models"
	"github.com/akha-security/akca/engine/internal/oast"
	"github.com/akha-security/akca/engine/internal/payloadgen"
	"github.com/akha-security/akca/engine/internal/reflection"
	"github.com/akha-security/akca/engine/internal/scope"
	"github.com/akha-security/akca/engine/internal/storage"
	"github.com/akha-security/akca/engine/internal/verification"
)

type stubOASTClient struct {
	url string
}

type rotatingOASTClient struct {
	urls []string
}

func (s *rotatingOASTClient) GenerateURL(payloadID, endpointURL, parameter, vulnClass string, findingID int64) (oast.GeneratedURL, error) {
	callbackURL := fmt.Sprintf("http://callback-%d.oast.test/", len(s.urls)+1)
	s.urls = append(s.urls, callbackURL)
	return oast.GeneratedURL{
		URL: callbackURL, CorrelationToken: fmt.Sprintf("callback-%d", len(s.urls)), PayloadID: payloadID,
	}, nil
}

func (s *stubOASTClient) GenerateURL(payloadID, endpointURL, parameter, vulnClass string, findingID int64) (oast.GeneratedURL, error) {
	return oast.GeneratedURL{
		URL:              s.url,
		CorrelationToken: "akca-test-token",
		PayloadID:        payloadID,
	}, nil
}

func groupBRunner(t *testing.T, c HTTPDoer) *Runner {
	return groupBRunnerWithOAST(t, c, nil)
}

func groupBRunnerWithOAST(t *testing.T, c HTTPDoer, oastClient OASTClient) *Runner {
	t.Helper()
	cfg := config.DefaultScanConfig()
	cfg.EnableSecondOrderTracking = true
	return NewRunner("scan-b", c, scope.NewEngine(cfg), nil, verification.NewEngine(nil, nil), oastClient, func(string, string, map[string]interface{}) error { return nil }, cfg)
}

type groupBClient struct {
	responses    map[string]string
	headers      map[string]map[string]string
	statuses     map[string]int
	calls        int
	seenPayloads []string
}

type encodedReflectionSSRFClient struct{}

func (c *encodedReflectionSSRFClient) Do(_ context.Context, method, rawURL string, body []byte, headers map[string]string) (httpclient.RequestResponse, error) {
	u, _ := url.Parse(rawURL)
	payload := u.Query().Get("url")
	responseBody := `<html><script>var dataText="page=/&referrer=clean";</script></html>`
	if payload != "" {
		responseBody = `<html><script>var dataText="page=/&referrer=` + url.QueryEscape(payload) + `";</script></html>`
	}
	return httpclient.RequestResponse{
		Request:  httpclient.RequestRecord{Method: method, URL: rawURL, Headers: headers, Body: string(body)},
		Response: httpclient.ResponseRecord{StatusCode: 200, Body: responseBody, Headers: map[string]string{"Content-Type": "text/html"}},
	}, nil
}

type flappingBFLAClient struct {
	controlCalls int
}

func (c *flappingBFLAClient) Do(_ context.Context, method, rawURL string, body []byte, headers map[string]string) (httpclient.RequestResponse, error) {
	u, _ := url.Parse(rawURL)
	payload := u.Query().Get("q")
	status, responseBody := 200, "admin panel"
	if payload == "" {
		c.controlCalls++
		if c.controlCalls == 1 {
			status, responseBody = 403, "forbidden"
		}
	}
	return httpclient.RequestResponse{
		Request:  httpclient.RequestRecord{Method: method, URL: rawURL, Headers: headers, Body: string(body)},
		Response: httpclient.ResponseRecord{StatusCode: status, Body: responseBody},
	}, nil
}

func (m *groupBClient) lookup(rawURL string, body []byte, headers map[string]string) (string, int, map[string]string) {
	if h, ok := headers["Host"]; ok && h != "" {
		hostKey := "::host:" + h
		if resp, ok := m.responses[hostKey]; ok {
			return resp, m.status(hostKey), m.headers[hostKey]
		}
	}
	bodyStr := string(body)
	if bodyStr != "" {
		if resp, ok := m.responses[bodyStr]; ok {
			return resp, m.status(bodyStr), m.headers[bodyStr]
		}
		for k, v := range m.responses {
			if len(k) > 4 && strings.Contains(bodyStr, k) {
				return v, m.status(k), m.headers[k]
			}
		}
	}
	key := m.urlKey(rawURL)
	if resp, ok := m.responses[key]; ok {
		return resp, m.status(key), m.headers[key]
	}
	return m.responses["__default__"], m.status(key), nil
}

func (m *groupBClient) status(key string) int {
	if s, ok := m.statuses[key]; ok {
		return s
	}
	if s, ok := m.statuses["__default__"]; ok && s != 0 {
		return s
	}
	return 200
}

func (m *groupBClient) urlKey(rawURL string) string {
	u, _ := url.Parse(rawURL)
	q := u.Query()
	for _, k := range []string{"url", "q", "id", "redirect", "file", "path", "email", "view"} {
		if vals, ok := q[k]; ok && len(vals) > 0 {
			return vals[0]
		}
	}
	if u.Path != "" {
		return u.Path
	}
	return ""
}

func (m *groupBClient) Do(_ context.Context, method, rawURL string, body []byte, headers map[string]string) (httpclient.RequestResponse, error) {
	m.calls++
	m.seenPayloads = append(m.seenPayloads, m.urlKey(rawURL))
	resp, status, extra := m.lookup(rawURL, body, headers)
	h := map[string]string{"Content-Type": "text/html"}
	for k, v := range extra {
		h[k] = v
	}
	return httpclient.RequestResponse{
		Request:  httpclient.RequestRecord{Method: method, URL: rawURL, Headers: headers, Body: string(body)},
		Response: httpclient.ResponseRecord{StatusCode: status, Body: resp, Headers: h},
	}, nil
}

func TestRunGroupBHonorsAllowedVulnerabilityClasses(t *testing.T) {
	c := &groupBClient{responses: map[string]string{"__default__": "ok"}}
	cfg := config.DefaultScanConfig()
	cfg.AllowedVulnerabilityClasses = []string{"xss"}
	r := NewRunner(
		"scan-b", c, scope.NewEngine(cfg), nil, verification.NewEngine(nil, nil),
		nil, func(string, string, map[string]interface{}) error { return nil }, cfg,
	)
	target := ScanTarget{EndpointURL: "http://example.com/api/fetch", Method: "GET", Parameter: "url"}
	findings, err := r.RunGroupB(context.Background(), []ScanTarget{target})
	if err != nil {
		t.Fatal(err)
	}
	if len(findings) != 0 || c.calls != 0 {
		t.Fatalf("filtered group B should not probe, findings=%d calls=%d", len(findings), c.calls)
	}
}

func TestSSRFMetadataSignal(t *testing.T) {
	c := &groupBClient{responses: map[string]string{
		"":                  "ok",
		"http://127.0.0.1/": "ok",
		"http://169.254.169.254/latest/meta-data/": "ami-id: ami-akca instance-id: i-akca",
		"http://2852039166/latest/meta-data/":      "ami-id: ami-akca instance-id: i-akca",
	}}
	target := ScanTarget{EndpointURL: "http://example.com/api/fetch", Method: "GET", Parameter: "url"}
	findings := groupBRunner(t, c).runSSRF(context.Background(), target)
	if len(findings) == 0 {
		t.Fatal("expected ssrf finding")
	}
	if findings[0].Severity != "critical" {
		t.Fatalf("reproduced structured SSRF evidence severity=%q, want critical", findings[0].Severity)
	}
}

func TestSSRFEncodedAnalyticsReflectionDoesNotReport(t *testing.T) {
	target := ScanTarget{EndpointURL: "http://example.com/index.php", Method: "GET", Parameter: "url"}
	findings := groupBRunner(t, &encodedReflectionSSRFClient{}).runSSRF(context.Background(), target)
	if len(findings) != 0 {
		t.Fatalf("URL-encoded analytics/referrer reflection produced %d SSRF findings", len(findings))
	}
}

func TestSSRFSkipsNonURLParameter(t *testing.T) {
	c := &groupBClient{responses: map[string]string{"__default__": "ok"}}
	cfg := config.DefaultScanConfig()
	cfg.EnableOAST = false
	cfg.AllowedVulnerabilityClasses = []string{"ssrf", "xss"}
	r := NewRunner("scan-b", c, scope.NewEngine(cfg), nil, verification.NewEngine(nil, nil), nil, func(string, string, map[string]interface{}) error { return nil }, cfg)
	target := ScanTarget{EndpointURL: "http://example.com/api/search", Method: "GET", Parameter: "q"}
	findings := r.runSSRF(context.Background(), target)
	if len(findings) != 0 || c.calls != 0 {
		t.Fatalf("non-URL parameter must not be probed for SSRF when not in full coverage, findings=%d calls=%d", len(findings), c.calls)
	}
}

func TestSSRFExplicitModuleUsesOASTForNonURLParameter(t *testing.T) {
	oastURL := "http://explicit-param.oast.test"
	c := &groupBClient{responses: map[string]string{
		oastURL:       "ok",
		"__default__": "ok",
	}}
	cfg := config.DefaultScanConfig()
	cfg.EnableOAST = true
	cfg.AllowedVulnerabilityClasses = []string{"ssrf"}
	var coverageEvents int
	r := NewRunner(
		"scan-b", c, scope.NewEngine(cfg), nil, verification.NewEngine(nil, nil),
		&stubOASTClient{url: oastURL},
		func(eventType, _ string, payload map[string]interface{}) error {
			if eventType == "ssrf_oast_probe_coverage" && payload["probes_sent"] == 1 {
				coverageEvents++
			}
			return nil
		},
		cfg,
	)
	target := ScanTarget{EndpointURL: "http://example.com/api/search", Method: "GET", Parameter: "q"}
	if findings := r.runSSRF(context.Background(), target); len(findings) != 0 {
		t.Fatalf("OAST-only SSRF probe must wait for callback, got %d findings", len(findings))
	}
	if coverageEvents != 1 {
		t.Fatalf("expected OAST coverage event for explicit SSRF module, got %d", coverageEvents)
	}
}

func TestSSRFWeakParameterGetsOASTOnlyCoverage(t *testing.T) {
	oastURL := "http://weak-param.oast.test"
	c := &groupBClient{responses: map[string]string{
		oastURL:       "ok",
		"__default__": "ok",
	}}
	cfg := config.DefaultScanConfig()
	cfg.EnableOAST = true
	r := NewRunner(
		"scan-b", c, scope.NewEngine(cfg), nil, verification.NewEngine(nil, nil),
		&stubOASTClient{url: oastURL},
		func(string, string, map[string]interface{}) error { return nil },
		cfg,
	)
	target := ScanTarget{EndpointURL: "http://example.com/api/search", Method: "GET", Parameter: "q"}
	if findings := r.runSSRF(context.Background(), target); len(findings) != 0 {
		t.Fatalf("OAST delivery without a callback must remain a lead, got %d findings", len(findings))
	}
	// Weak parameter sends 1 OAST probe + 3 direct metadata probes (AWS, GCP, Azure IMDS)
	if c.calls < 1 {
		t.Fatalf("weak parameter should receive SSRF probes, calls=%d", c.calls)
	}
}

func TestSSRFWAFVariantsReceiveDistinctOASTCallbacks(t *testing.T) {
	db, err := storage.Open(t.TempDir() + "/ssrf-oast.db")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if err := db.Migrate(); err != nil {
		t.Fatal(err)
	}
	if err := db.EnsureScan("scan-ssrf-oast"); err != nil {
		t.Fatal(err)
	}
	if err := db.SaveWAFProfile("scan-ssrf-oast", models.WAFProfile{
		Host: "example.com", Vendor: "Akamai", Confidence: 0.95,
	}); err != nil {
		t.Fatal(err)
	}

	cfg := config.DefaultScanConfig()
	cfg.EnableOAST = true
	cfg.EnableWAFBypassHeaders = true
	oastClient := &rotatingOASTClient{}
	r := NewRunner(
		"scan-ssrf-oast", &groupBClient{responses: map[string]string{"__default__": "ok"}},
		scope.NewEngine(cfg), db, verification.NewEngine(db, nil), oastClient,
		func(string, string, map[string]interface{}) error { return nil }, cfg,
	)
	target := ScanTarget{EndpointURL: "http://example.com/api/fetch", Method: "GET", Parameter: "url", Location: "query"}
	probes := r.buildSSRFOASTProbes(context.Background(), target)
	if len(probes) < 2 {
		t.Fatalf("expected base and WAF-adapted OAST probes, got %d", len(probes))
	}
	if len(oastClient.urls) != len(probes) {
		t.Fatalf("callback registrations=%d probes=%d; every probe must own one token", len(oastClient.urls), len(probes))
	}
	seenPayloads := make(map[string]struct{}, len(probes))
	for _, probe := range probes {
		if _, exists := seenPayloads[probe.Value]; exists {
			t.Fatalf("duplicate OAST probe payload reused a callback: %q", probe.Value)
		}
		seenPayloads[probe.Value] = struct{}{}
	}
}

func TestSSRFSingleProbeHighConfidenceMetadata(t *testing.T) {
	c := &groupBClient{responses: map[string]string{
		"": "ok",
		"http://169.254.169.254/latest/meta-data/": "ami-id: ami-akca instance-id: i-akca",
	}}
	target := ScanTarget{EndpointURL: "http://example.com/api/fetch", Method: "GET", Parameter: "url"}
	findings := groupBRunner(t, c).runSSRF(context.Background(), target)
	if len(findings) != 1 {
		t.Fatalf("single direct-response probe with high-confidence cloud metadata must produce a finding, got %d", len(findings))
	}
	if findings[0].Confidence != verification.HighConfidence {
		t.Fatalf("single probe metadata finding confidence should be HighConfidence, got %v", findings[0].Confidence)
	}
}

func TestSSRFAdditionalCloudProviderMetadata(t *testing.T) {
	c := &groupBClient{responses: map[string]string{
		"": "ok",
		"http://100.100.100.200/latest/meta-data/": "owner-account-id\nregion-id\nzone-id",
	}}
	target := ScanTarget{EndpointURL: "http://example.com/api/fetch", Method: "GET", Parameter: "url"}
	findings := groupBRunner(t, c).runSSRF(context.Background(), target)
	if len(findings) != 1 {
		t.Fatalf("Alibaba metadata SSRF should be reported, got %d findings", len(findings))
	}
	if findings[0].Evidence.Signal != "alibaba_metadata" {
		t.Fatalf("finding signal = %q, want alibaba_metadata", findings[0].Evidence.Signal)
	}
}

func TestSSRFOASTBlindProbe(t *testing.T) {
	oastURL := "http://abc123.oast.test"
	c := &groupBClient{responses: map[string]string{
		"http://example.com": "ok",
		"http://127.0.0.1/":  "ok",
		oastURL:              "ok",
	}}
	cfg := config.DefaultScanConfig()
	cfg.EnableOAST = true
	r := NewRunner(
		"scan-b", c, scope.NewEngine(cfg), nil, verification.NewEngine(nil, nil),
		&stubOASTClient{url: oastURL},
		func(string, string, map[string]interface{}) error { return nil },
		cfg,
	)
	target := ScanTarget{EndpointURL: "http://example.com/api/fetch", Method: "GET", Parameter: "url"}
	findings := r.runSSRF(context.Background(), target)
	for _, f := range findings {
		if f.Evidence.Signal == "blind_oast" {
			t.Fatal("blind SSRF should not report before OAST callback")
		}
	}
}

func TestSSRFStrongCandidateSendsOASTBeforeDirectPayloads(t *testing.T) {
	oastURL := "http://strong-param.oast.test"
	c := &groupBClient{responses: map[string]string{
		oastURL:       "ok",
		"__default__": "ok",
	}}
	cfg := config.DefaultScanConfig()
	cfg.EnableOAST = true
	r := NewRunner(
		"scan-b", c, scope.NewEngine(cfg), nil, verification.NewEngine(nil, nil),
		&stubOASTClient{url: oastURL},
		func(string, string, map[string]interface{}) error { return nil },
		cfg,
	)
	target := ScanTarget{EndpointURL: "http://example.com/api/fetch", Method: "GET", Parameter: "url"}
	_ = r.runSSRF(context.Background(), target)
	if len(c.seenPayloads) == 0 {
		t.Fatal("expected SSRF probes to be sent")
	}
	if c.seenPayloads[0] != oastURL {
		t.Fatalf("first SSRF probe = %q, want OAST URL %q before direct/internal payloads", c.seenPayloads[0], oastURL)
	}
	for i, payload := range c.seenPayloads {
		if payload == "http://127.0.0.1/" && i == 0 {
			t.Fatal("loopback SSRF payload must not run before OAST")
		}
	}
}

func TestXXEOASTBlindProbe(t *testing.T) {
	oastURL := "http://abc123.oast.test"
	blindBody := `<!DOCTYPE foo [<!ENTITY % x SYSTEM "` + oastURL + `"><!ENTITY call SYSTEM "file:///nonexistent">%x;]><root/>`
	c := &groupBClient{responses: map[string]string{
		`<root>baseline</root>`: "baseline",
		blindBody:               "ok",
	}}
	cfg := config.DefaultScanConfig()
	cfg.EnableOAST = true
	r := NewRunner(
		"scan-b", c, scope.NewEngine(cfg), nil, verification.NewEngine(nil, nil),
		&stubOASTClient{url: oastURL},
		func(string, string, map[string]interface{}) error { return nil },
		cfg,
	)
	target := ScanTarget{
		EndpointURL: "http://example.com/xml", Method: "POST", Parameter: "body",
		Profile: reflection.ReflectionProfile{ContentType: "application/xml"},
	}
	findings := r.runXXE(context.Background(), target)
	for _, f := range findings {
		if f.Evidence.Signal == "blind_oast" {
			t.Fatal("blind XXE should not report before OAST callback")
		}
	}
}

func TestLFIOASTBlindProbe(t *testing.T) {
	oastURL := "http://abc123.oast.test"
	c := &groupBClient{responses: map[string]string{
		"index.html": "welcome",
		oastURL:      "welcome",
	}}
	cfg := config.DefaultScanConfig()
	cfg.EnableOAST = true
	r := NewRunner(
		"scan-b", c, scope.NewEngine(cfg), nil, verification.NewEngine(nil, nil),
		&stubOASTClient{url: oastURL},
		func(string, string, map[string]interface{}) error { return nil },
		cfg,
	)
	target := ScanTarget{EndpointURL: "http://example.com/view", Method: "GET", Parameter: "file"}
	findings := r.runLFI(context.Background(), target)
	for _, f := range findings {
		if f.Evidence.Signal == "rfi_oast" {
			t.Fatal("blind LFI should not report before OAST callback")
		}
	}
}

func TestBlindXSSOASTProbe(t *testing.T) {
	oastURL := "http://abc123.oast.test"
	c := &groupBClient{responses: map[string]string{
		"akca-blind-xss-base": "ok",
	}}
	cfg := config.DefaultScanConfig()
	cfg.EnableOAST = true
	r := NewRunner(
		"scan-b", c, scope.NewEngine(cfg), nil, verification.NewEngine(nil, nil),
		&stubOASTClient{url: oastURL},
		func(string, string, map[string]interface{}) error { return nil },
		cfg,
	)
	target := ScanTarget{
		EndpointURL: "http://example.com/page.html", Method: "GET", Parameter: "q",
		Profile: reflection.ReflectionProfile{ContentType: "text/html"},
	}
	findings := r.runBlindXSS(context.Background(), target)
	if len(findings) != 0 {
		t.Fatalf("expected no blind XSS finding before OAST callback, got %d", len(findings))
	}
}

func TestXXEClassicEntity(t *testing.T) {
	xxePayload := `<!DOCTYPE foo [<!ENTITY xxe "AKCA_XXE_TEST">]><root>&xxe;</root>`
	c := &groupBClient{responses: map[string]string{
		`<root>baseline</root>`: "baseline",
		xxePayload:              "AKCA_XXE_TEST",
	}}
	target := ScanTarget{EndpointURL: "http://example.com/xml", Method: "POST", Parameter: "body",
		Profile: reflection.ReflectionProfile{ContentType: "application/xml"}}
	findings := groupBRunner(t, c).runXXE(context.Background(), target)
	if len(findings) == 0 {
		t.Fatal("expected xxe finding")
	}
}

func TestLFITraversalSignal(t *testing.T) {
	c := &groupBClient{responses: map[string]string{
		"index.html":             "welcome",
		"../../../../etc/passwd": "root:x:0:0:root:/root:/bin/bash",
	}}
	target := ScanTarget{EndpointURL: "http://example.com/view", Method: "GET", Parameter: "file"}
	findings := groupBRunner(t, c).runLFI(context.Background(), target)
	if len(findings) == 0 {
		t.Fatal("single LFI proof with successful re-probe should produce a finding")
	}
}

func TestLFIWindowsTraversal(t *testing.T) {
	c := &groupBClient{responses: map[string]string{
		"index.html":                  "welcome",
		`..\..\..\..\windows\win.ini`: "[fonts]\r\n[extensions]\r\nfor 16-bit app support",
	}}
	target := ScanTarget{EndpointURL: "http://example.com/view", Method: "GET", Parameter: "file"}
	findings := groupBRunner(t, c).runLFI(context.Background(), target)
	if len(findings) == 0 {
		t.Fatal("single Windows LFI proof with successful re-probe should produce a finding")
	}
}

func TestLFITwoIndependentTraversalVariants(t *testing.T) {
	body := "root:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin"
	c := &groupBClient{responses: map[string]string{
		"index.html":                       "welcome",
		"../../../../etc/passwd":           body,
		"..%2f..%2f..%2f..%2fetc%2fpasswd": body,
	}}
	target := ScanTarget{EndpointURL: "http://example.com/view", Method: "GET", Parameter: "file"}
	findings := groupBRunner(t, c).runLFI(context.Background(), target)
	if len(findings) == 0 || !findings[0].Evidence.Verification.ProofSatisfied {
		t.Fatal("two traversal variants plus replay/control should prove LFI")
	}
}

func TestFileUploadExtensionBypass(t *testing.T) {
	c := &uploadProofClient{}
	target := ScanTarget{EndpointURL: "http://example.com/upload", Method: "POST", Parameter: "file"}
	cfg := config.DefaultScanConfig()
	cfg.FileUploadProofPolicies = []config.FileUploadProofPolicy{{
		ID: "test-cleanup", URLContains: "/upload", CleanupMethod: "DELETE", CleanupURL: "http://example.com/files/{{filename}}",
	}}
	runner := NewRunner("scan-upload", c, scope.NewEngine(cfg), nil, verification.NewEngine(nil, nil),
		nil, func(string, string, map[string]interface{}) error { return nil }, cfg)
	findings := runner.runFileUpload(context.Background(), target)
	if len(findings) == 0 {
		t.Fatal("expected upload finding")
	}
}

type uploadProofClient struct {
	filename string
	marker   string
	deleted  bool
}

func (c *uploadProofClient) Do(_ context.Context, method, rawURL string, body []byte, headers map[string]string) (httpclient.RequestResponse, error) {
	bodyText := string(body)
	if method == "POST" {
		filenamePattern := regexp.MustCompile(`filename="([^"]+)"`)
		markerPattern := regexp.MustCompile(`AKCA_UPLOAD_[A-Za-z0-9_-]+`)
		if match := filenamePattern.FindStringSubmatch(bodyText); len(match) == 2 {
			c.filename = match[1]
		}
		c.marker = markerPattern.FindString(bodyText)
		c.deleted = false
		return httpclient.RequestResponse{
			Request:  httpclient.RequestRecord{Method: method, URL: rawURL, Headers: headers, Body: bodyText},
			Response: httpclient.ResponseRecord{StatusCode: 201, Body: `{"url":"/files/` + c.filename + `"}`},
		}, nil
	}
	if method == "DELETE" {
		c.deleted = true
		return httpclient.RequestResponse{
			Request:  httpclient.RequestRecord{Method: method, URL: rawURL},
			Response: httpclient.ResponseRecord{StatusCode: 204},
		}, nil
	}
	if c.deleted {
		return httpclient.RequestResponse{
			Request:  httpclient.RequestRecord{Method: method, URL: rawURL},
			Response: httpclient.ResponseRecord{StatusCode: 404, Body: "not found"},
		}, nil
	}
	return httpclient.RequestResponse{
		Request:  httpclient.RequestRecord{Method: method, URL: rawURL},
		Response: httpclient.ResponseRecord{StatusCode: 200, Body: c.marker},
	}, nil
}

func TestIDOREnumerationRequiresTwoRoleProfiles(t *testing.T) {
	c := &groupBClient{responses: map[string]string{
		"1": `{"user":"self"}`,
		"2": `{"user":"other","email":"a@b.com"}`,
	}}
	target := ScanTarget{EndpointURL: "http://example.com/api/user", Method: "GET", Parameter: "id"}
	findings := groupBRunner(t, c).runIDOR(context.Background(), target)
	if len(findings) != 0 {
		t.Fatalf("single-session enumeration must not claim IDOR, got %d findings", len(findings))
	}
}

func TestBFLAFunctionBypass(t *testing.T) {
	c := &groupBClient{
		responses: map[string]string{"": "forbidden", "probe": "admin panel"},
		statuses:  map[string]int{"": 403, "probe": 200},
	}
	target := ScanTarget{EndpointURL: "http://example.com/admin/settings", Method: "GET", Parameter: "q"}
	findings := groupBRunner(t, c).runBFLA(context.Background(), target)
	if len(findings) != 0 {
		t.Fatal("single-role status transition must not prove BFLA")
	}
}

func TestBFLARejectsTransientStatusTransition(t *testing.T) {
	target := ScanTarget{EndpointURL: "http://example.com/admin/settings", Method: "GET", Parameter: "q"}
	findings := groupBRunner(t, &flappingBFLAClient{}).runBFLA(context.Background(), target)
	if len(findings) != 0 {
		t.Fatalf("transient 403 -> 200 transition must not prove BFLA, got %d findings", len(findings))
	}
}

func TestOpenRedirectSignal(t *testing.T) {
	c := &groupBClient{
		responses: map[string]string{
			"/":                         "ok",
			"https://evil.example/akca": "",
		},
		statuses: map[string]int{
			"/":                         200,
			"https://evil.example/akca": 302,
		},
		headers: map[string]map[string]string{
			"https://evil.example/akca": {"Location": "https://evil.example/akca"},
		},
	}
	target := ScanTarget{EndpointURL: "http://example.com/login", Method: "GET", Parameter: "redirect"}
	findings := groupBRunner(t, c).runOpenRedirect(context.Background(), target)
	if len(findings) == 0 {
		t.Fatal("expected open redirect finding")
	}
}

func TestHostHeaderInjection(t *testing.T) {
	c := &groupBClient{responses: map[string]string{
		"":                       "password reset sent",
		"::host:evil.akca.local": "reset link: https://evil.akca.local/reset",
	}}
	target := ScanTarget{EndpointURL: "http://example.com/reset", Method: "GET", Parameter: "email"}
	findings := groupBRunner(t, c).runHostHeader(context.Background(), target)
	if len(findings) == 0 {
		t.Fatal("expected host header finding")
	}
}

func TestSecondOrderTracking(t *testing.T) {
	c := &groupBClient{responses: map[string]string{
		"": "page with akca-stored-q-scan-b marker",
	}}
	r := groupBRunner(t, c)
	r.stored["http://example.com/post::q"] = "akca-stored-q-scan-b"
	target := ScanTarget{EndpointURL: "http://example.com/profile", Method: "GET", Parameter: "view"}
	findings := r.runSecondOrder(context.Background(), target)
	if len(findings) != 0 {
		t.Fatal("stored marker presence alone must not prove second-order execution")
	}
}

func TestModuleManifestsPresent(t *testing.T) {
	if len(GroupBRegistry) < 9 {
		t.Fatalf("expected 9 group B modules, got %d", len(GroupBRegistry))
	}
	for _, m := range GroupBRegistry {
		if m.Manifest.Name == "" || m.Manifest.Description == "" {
			t.Fatalf("invalid manifest: %+v", m)
		}
	}
}

// flappingBaselineClient returns different status codes on alternate calls,
// simulating an unstable endpoint.
type flappingBaselineClient struct {
	callCount int
}

func (c *flappingBaselineClient) Do(_ context.Context, method, rawURL string, body []byte, headers map[string]string) (httpclient.RequestResponse, error) {
	c.callCount++
	status := 200
	respBody := "stable page"
	if c.callCount%2 == 0 {
		status = 500
		respBody = "internal server error"
	}
	return httpclient.RequestResponse{
		Request:  httpclient.RequestRecord{Method: method, URL: rawURL, Headers: headers, Body: string(body)},
		Response: httpclient.ResponseRecord{StatusCode: status, Body: respBody, Headers: map[string]string{"Content-Type": "text/html"}},
	}, nil
}

func TestSSRFBaselineToleratesSingleStatusFlap(t *testing.T) {
	c := &flappingBaselineClient{}
	cfg := config.DefaultScanConfig()
	var skipped []map[string]interface{}
	r := NewRunner("scan-ssrf-bl", c, scope.NewEngine(cfg), nil, verification.NewEngine(nil, nil), nil,
		func(eventType, _ string, payload map[string]interface{}) error {
			if eventType == "plugin_skipped" {
				skipped = append(skipped, payload)
			}
			return nil
		}, cfg)
	target := ScanTarget{EndpointURL: "http://example.com/proxy?url=http://test.com", Method: "GET", Parameter: "url", Location: "query"}
	findings := r.runSSRF(context.Background(), target)
	if len(findings) != 0 {
		t.Fatalf("unstable baseline should produce no findings, got %d", len(findings))
	}
	// A 200/500/200 sequence has a reproducible modal baseline and must not be
	// starved by one transient response.
	var baselineSkips []map[string]interface{}
	for _, ev := range skipped {
		reason, _ := ev["reason"].(string)
		if strings.Contains(reason, "unstable baseline") || strings.Contains(reason, "baseline probe failed") ||
			strings.Contains(reason, "status code changed") {
			baselineSkips = append(baselineSkips, ev)
		}
	}
	if len(baselineSkips) != 0 {
		t.Fatalf("single status flap should not invalidate the baseline: %+v", baselineSkips)
	}
}

func TestSSRFHighConfidenceMetadata(t *testing.T) {
	tests := []struct {
		name  string
		p     payloadgen.Payload
		probe httpclient.ResponseRecord
		want  bool
	}{
		{name: "random", p: payloadgen.Payload{Value: "http://169.254.169.254/latest/meta-data/", ExpectedSignal: "aws_metadata"}, probe: httpclient.ResponseRecord{Body: "random page content", StatusCode: 200}, want: false},
		{name: "aws fields", p: payloadgen.Payload{Value: "http://169.254.169.254/latest/meta-data/", ExpectedSignal: "aws_metadata"}, probe: httpclient.ResponseRecord{Body: `{"ami-id":"ami-1234","instance-id":"i-abcdef"}`, StatusCode: 200}, want: true},
		{name: "gcp header and field", p: payloadgen.Payload{Value: "http://metadata.google.internal/computeMetadata/v1/", ExpectedSignal: "gcp_metadata"}, probe: httpclient.ResponseRecord{Body: "project/project-id", StatusCode: 200, Headers: map[string]string{"Metadata-Flavor": "Google"}}, want: true},
		{name: "azure fields", p: payloadgen.Payload{Value: "http://169.254.169.254/metadata/instance?api-version=2021-02-01", ExpectedSignal: "azure_metadata"}, probe: httpclient.ResponseRecord{Body: `{"subscriptionId":"sub-123","vmId":"vm-123","Microsoft.Compute":{}}`, StatusCode: 200}, want: true},
		{name: "reflected tencent hostname", p: payloadgen.Payload{Value: "http://metadata.tencentyun.com/latest/meta-data/", ExpectedSignal: "tencent_metadata"}, probe: httpclient.ResponseRecord{Body: "referrer=http%3A%2F%2Fmetadata.tencentyun.com%2Flatest%2Fmeta-data%2F", StatusCode: 200}, want: false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := ssrfHighConfidenceMetadata(tt.p, httpclient.ResponseRecord{Body: "clean", StatusCode: 200}, tt.probe, tt.p.ExpectedSignal); got != tt.want {
				t.Errorf("ssrfHighConfidenceMetadata() = %v, want %v", got, tt.want)
			}
		})
	}
}

func min(a, b int) int {
	if a < b {
		return a
	}
	return b
}

func TestSecondOrderRecoversMarkersFromDBAcrossRunners(t *testing.T) {
	db, err := storage.Open(t.TempDir() + "/markers.db")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if err := db.Migrate(); err != nil {
		t.Fatal(err)
	}
	if err := db.SaveSecondOrderMarker("scan-so", "http://example.com/register", "username", "akca-stored-recovery"); err != nil {
		t.Fatal(err)
	}

	c := &groupBClient{responses: map[string]string{
		"": "hello akca-stored-recovery",
	}}
	cfg := config.DefaultScanConfig()
	cfg.EnableSecondOrderTracking = true
	// Create a new runner with empty in-memory stored map, but connected to db
	r := NewRunner("scan-so", c, scope.NewEngine(cfg), db, verification.NewEngine(nil, nil), nil, func(string, string, map[string]interface{}) error { return nil }, cfg)

	target := ScanTarget{EndpointURL: "http://example.com/admin/users", Method: "GET", Parameter: "filter"}
	_ = r.runSecondOrder(context.Background(), target)

	r.storedMu.Lock()
	loadedMarker := r.stored["http://example.com/register::username"]
	r.storedMu.Unlock()
	if loadedMarker != "akca-stored-recovery" {
		t.Fatalf("expected runner to load marker from DB, got %q", loadedMarker)
	}
}

func TestSSRFDetectsInternalHTTPPageAnd4xxBaseline(t *testing.T) {
	t.Run("internal_ip_differential_page", func(t *testing.T) {
		c := &groupBClient{
			responses: map[string]string{
				"__default__":       "external fetch error",
				"http://127.0.0.1/": "<!doctype html><html><title>Internal Admin</title><body>Service status ok</body></html>",
			},
			statuses: map[string]int{
				"__default__":       200,
				"http://127.0.0.1/": 200,
			},
		}
		target := ScanTarget{EndpointURL: "http://example.com/api/fetch", Method: "GET", Parameter: "url"}
		findings := groupBRunner(t, c).runSSRF(context.Background(), target)
		if len(findings) != 1 {
			t.Fatalf("expected 1 internal_ip SSRF finding, got %d", len(findings))
		}
		if findings[0].Evidence.Signal != "internal_ip" {
			t.Fatalf("signal = %q, want internal_ip", findings[0].Evidence.Signal)
		}
	})

	t.Run("4xx_native_baseline_to_200_ssrf", func(t *testing.T) {
		c := &groupBClient{
			responses: map[string]string{
				"__default__": "missing url parameter",
				"http://169.254.169.254/latest/meta-data/": "ami-id: ami-123456",
			},
			statuses: map[string]int{
				"__default__": 400,
				"http://169.254.169.254/latest/meta-data/": 200,
			},
		}
		target := ScanTarget{EndpointURL: "http://example.com/api/fetch", Method: "GET", Parameter: "url"}
		findings := groupBRunner(t, c).runSSRF(context.Background(), target)
		if len(findings) != 1 {
			t.Fatalf("expected SSRF finding despite 400 native baseline, got %d", len(findings))
		}
	})

	t.Run("full_coverage_tests_non_url_param_directly", func(t *testing.T) {
		c := &groupBClient{
			responses: map[string]string{
				"__default__": "ok",
				"http://169.254.169.254/latest/meta-data/": "instance-id",
			},
		}
		// groupBRunner uses DefaultScanConfig (FullModuleCoverage() == true)
		target := ScanTarget{EndpointURL: "http://example.com/api/search", Method: "GET", Parameter: "q"}
		findings := groupBRunner(t, c).runSSRF(context.Background(), target)
		if len(findings) != 1 {
			t.Fatalf("full coverage should probe non-standard parameter directly for SSRF, got %d", len(findings))
		}
	})
}

func TestSSRFReadyEncodedAndEmitsSkipDiagnostics(t *testing.T) {
	if ok, _ := ssrfReady(ScanTarget{
		EndpointURL: "http://example.com/api/go?q=https%3A%2F%2Fexample.org%2Ffeed",
		Method:      "GET",
		Parameter:   "q",
	}); !ok {
		t.Fatal("ssrfReady should accept URL-encoded http/https native values")
	}

	c := &groupBClient{
		responses: map[string]string{"__default__": "server error"},
		statuses:  map[string]int{"__default__": 502},
	}
	cfg := config.DefaultScanConfig()
	var skipped []string
	r := NewRunner("scan-ssrf-skip", c, scope.NewEngine(cfg), nil, verification.NewEngine(nil, nil), nil,
		func(eventType, msg string, payload map[string]interface{}) error {
			if eventType == "plugin_skipped" {
				reason, _ := payload["reason"].(string)
				skipped = append(skipped, reason)
			}
			return nil
		}, cfg)
	target := ScanTarget{EndpointURL: "http://example.com/api/fetch", Method: "GET", Parameter: "url"}
	if findings := r.runSSRF(context.Background(), target); len(findings) != 0 {
		t.Fatalf("502 baseline should produce 0 findings, got %d", len(findings))
	}
	if len(skipped) == 0 {
		t.Fatal("expected plugin_skipped diagnostic event for 5xx baseline")
	}
}

func TestSSRFEngineImprovements(t *testing.T) {
	t.Run("generic fallback page matching invalid control is suppressed", func(t *testing.T) {
		fallback := "<html><title>Notice</title><body><p>Upstream resource could not be retrieved right now.</p></body></html>"
		c := &groupBClient{
			responses: map[string]string{
				"__default__":                       "<html><body>ok</body></html>",
				"http://127.0.0.1/":                 fallback,
				"http://akca-ssrf-control.invalid/": fallback,
			},
			statuses: map[string]int{
				"__default__":                       200,
				"http://127.0.0.1/":                 200,
				"http://akca-ssrf-control.invalid/": 200,
			},
		}
		target := ScanTarget{EndpointURL: "http://example.com/api/fetch", Method: "GET", Parameter: "url"}
		if findings := groupBRunner(t, c).runSSRF(context.Background(), target); len(findings) != 0 {
			t.Fatalf("generic fallback matching unroutable control must produce 0 findings, got %d", len(findings))
		}
	})

	t.Run("negative control returning 400 invalid URL does not suppress real SSRF", func(t *testing.T) {
		c := auditDoer(func(_ context.Context, method, rawURL string, body []byte, headers map[string]string) (httpclient.RequestResponse, error) {
			u, _ := url.Parse(rawURL)
			val := u.Query().Get("url")
			status, respBody := 200, "ok"
			switch {
			case strings.Contains(val, "169.254.169.254"):
				respBody = `{"accountId":"123456789012","instanceId":"i-0abc","imageId":"ami-123","region":"us-east-1"}`
			case strings.Contains(val, ".invalid"):
				status, respBody = 400, "Invalid URL"
			}
			return httpclient.RequestResponse{
				Request:  httpclient.RequestRecord{Method: method, URL: rawURL, Headers: headers, Body: string(body)},
				Response: httpclient.ResponseRecord{StatusCode: status, Body: respBody, Headers: map[string]string{"Content-Type": "application/json"}},
			}, nil
		})
		target := ScanTarget{EndpointURL: "http://example.com/api/fetch", Method: "GET", Parameter: "url"}
		findings := groupBRunner(t, c).runSSRF(context.Background(), target)
		if len(findings) != 1 {
			t.Fatalf("400 on .invalid negative control must not suppress real IMDS SSRF, got %d findings", len(findings))
		}
	})

	t.Run("HTTP 500 native baseline is still probed while 502 skips", func(t *testing.T) {
		c := &groupBClient{
			responses: map[string]string{
				"__default__": "missing url",
				"http://169.254.169.254/latest/meta-data/": "ami-id: ami-500base\ninstance-id: i-500base",
			},
			statuses: map[string]int{
				"__default__": 500,
				"http://169.254.169.254/latest/meta-data/": 200,
			},
		}
		target := ScanTarget{EndpointURL: "http://example.com/api/fetch", Method: "GET", Parameter: "url"}
		if findings := groupBRunner(t, c).runSSRF(context.Background(), target); len(findings) != 1 {
			t.Fatalf("HTTP 500 native baseline should still detect real SSRF, got %d findings", len(findings))
		}
	})

	t.Run("normalizedSSRFSignal delegates to canonicalSSRFSignal", func(t *testing.T) {
		for _, p := range []payloadgen.Payload{
			{Value: "https://kubernetes.default.svc/api/v1/secrets", ExpectedSignal: "k8s_secrets"},
			{Value: "http://example.internal/status", ExpectedSignal: ""},
			{Value: "http://169.254.169.254/latest/meta-data/", ExpectedSignal: "cloud_metadata"},
		} {
			if got, want := normalizedSSRFSignal(p), canonicalSSRFSignal(p, p.ExpectedSignal); got != want {
				t.Fatalf("normalizedSSRFSignal(%+v) = %q, want %q", p, got, want)
			}
		}
	})

	t.Run("ssrfReady recognizes expanded fetch hints", func(t *testing.T) {
		for _, target := range []ScanTarget{
			{EndpointURL: "http://example.com/oauth", Method: "GET", Parameter: "redirect_uri"},
			{EndpointURL: "http://example.com/api/oembed", Method: "GET", Parameter: "item"},
			{EndpointURL: "http://example.com/export/pdf", Method: "GET", Parameter: "ref"},
		} {
			if ok, reason := ssrfReady(target); !ok {
				t.Fatalf("ssrfReady(%+v) = false (%s), want true", target, reason)
			}
		}
	})
}
