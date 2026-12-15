package modules

import (
	"context"
	"encoding/json"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/akha-security/akca/engine/internal/config"
	"github.com/akha-security/akca/engine/internal/httpclient"
	"github.com/akha-security/akca/engine/internal/payloadgen"
	"github.com/akha-security/akca/engine/internal/reflection"
	"github.com/akha-security/akca/engine/internal/scope"
	"github.com/akha-security/akca/engine/internal/timingblind"
	"github.com/akha-security/akca/engine/internal/verification"
)

type singleRoleIDORClient struct{}

func (singleRoleIDORClient) Do(_ context.Context, method, rawURL string, body []byte, headers map[string]string) (httpclient.RequestResponse, error) {
	u, _ := url.Parse(rawURL)
	id := u.Query().Get("id")
	status := http.StatusOK
	respBody := `{"user_id":100,"email":"alice@example.com","role":"user"}`
	switch id {
	case "101", "102", "99", "1":
		respBody = `{"user_id":` + id + `,"email":"bob@example.com","role":"user"}`
	default:
		if strings.HasPrefix(id, "akca-nonexistent-") {
			status = http.StatusNotFound
			respBody = `{"error":"not found"}`
		}
	}
	return httpclient.RequestResponse{
		Request:  httpclient.RequestRecord{Method: method, URL: rawURL, Body: string(body), Headers: headers},
		Response: httpclient.ResponseRecord{StatusCode: status, Body: respBody, Headers: map[string]string{"Content-Type": "application/json"}},
	}, nil
}

func TestIDORHeuristicConfirmsSingleRoleObjectAccess(t *testing.T) {
	cfg := config.DefaultScanConfig()
	var events []string
	runner := NewRunner("scan-idor-fn", singleRoleIDORClient{}, scope.NewEngine(cfg), nil,
		verification.NewEngine(nil, nil), nil, func(eventType, msg string, data map[string]interface{}) error {
			if eventType == "verification_suppressed" {
				b, _ := json.Marshal(data)
				events = append(events, eventType+": "+string(b))
			} else {
				events = append(events, eventType+": "+msg)
			}
			return nil
		}, cfg)

	target := ScanTarget{
		EndpointURL: "http://example.com/api/profile?id=100",
		Method:      http.MethodGet,
		Parameter:   "id",
		Location:    "query",
	}
	findings := runner.runIDOR(context.Background(), target)
	if len(findings) != 1 {
		t.Fatalf("expected 1 single-role IDOR finding, got %d; events=%v", len(findings), events)
	}
	if findings[0].Evidence.Signal != "unauthenticated_object_access" {
		t.Fatalf("unexpected signal: %q", findings[0].Evidence.Signal)
	}
	if !findings[0].Evidence.Verification.ProofSatisfied {
		t.Fatalf("expected satisfied verification proof: %+v", findings[0].Evidence.Verification)
	}
}

type nosqlDelayedTimingClient struct{}

func (nosqlDelayedTimingClient) Do(_ context.Context, method, rawURL string, body []byte, headers map[string]string) (httpclient.RequestResponse, error) {
	u, _ := url.Parse(rawURL)
	combined := rawURL + " " + u.RawQuery + " " + string(body)
	delay := 15 * time.Millisecond
	respBody := `{"ok":false}`
	status := http.StatusOK
	if strings.Contains(combined, "sleep(") && !strings.Contains(combined, "sleep(0)") {
		delay = 5100 * time.Millisecond
		respBody = `{"ok":true}`
	}
	return httpclient.RequestResponse{
		Request:  httpclient.RequestRecord{Method: method, URL: rawURL, Body: string(body), Headers: headers},
		Response: httpclient.ResponseRecord{StatusCode: status, Body: respBody, Duration: delay, Headers: map[string]string{"Content-Type": "application/json"}},
	}, nil
}

func TestNoSQLDelayedTimingFlushedByRunModule(t *testing.T) {
	cfg := config.DefaultScanConfig()
	cfg.ScanIntensity = "normal"
	runner := NewRunner("scan-nosql-timing", nosqlDelayedTimingClient{}, scope.NewEngine(cfg), nil,
		verification.NewEngine(nil, nil), nil, func(string, string, map[string]interface{}) error { return nil }, cfg)

	target := ScanTarget{
		EndpointURL: "http://example.com/api/search",
		Method:      http.MethodPost,
		Parameter:   "filter",
		Location:    "json",
		Profile: reflection.ReflectionProfile{
			ContentType:       "application/json",
			ParameterLocation: "json",
		},
	}

	// Verify flushDelayedTimingVerifications directly for calibrated non-5s JSON body sleep payloads.
	runner.scheduleDelayedTimingProbe(delayedTimingProbe{
		Target:    target,
		Module:    "nosql",
		Payload:   defaultPayload("nosql", "where_sleep", `{"filter":{"$where":"sleep(4000)"}}`, "timing_differential"),
		Baseline:  timingblind.Calibrate([]int64{15, 16, 14, 15, 17}),
		SleepSec:  4,
		FirstMs:   5100,
		Scheduled: time.Now().Add(-time.Minute),
	})
	flushed := runner.flushDelayedTimingVerifications(context.Background())
	if len(flushed) != 1 {
		t.Fatalf("expected 1 flushed NoSQL timing finding, got %d", len(flushed))
	}

	// Verify RunModule("nosql", ...) flushes delayed probes when ScanIntensity != fast.
	runner2 := NewRunner("scan-nosql-runmodule", nosqlDelayedTimingClient{}, scope.NewEngine(cfg), nil,
		verification.NewEngine(nil, nil), nil, func(string, string, map[string]interface{}) error { return nil }, cfg)
	// Backdate scheduled probe check indirectly via short RunModule execution on JSON endpoint.
	done := make(chan []ModuleFinding, 1)
	go func() {
		findings, err := runner2.RunModule(context.Background(), "nosql", []ScanTarget{target})
		if err != nil {
			t.Errorf("RunModule(nosql) error: %v", err)
		}
		done <- findings
	}()
	select {
	case findings := <-done:
		if len(findings) == 0 {
			t.Fatal("expected RunModule(nosql) to flush delayed timing probe and report a finding")
		}
	case <-time.After(12 * time.Second):
		t.Fatal("RunModule(nosql) timed out")
	}
}

type xssEdgeSurfaceClient struct {
	mode string
}

func (c xssEdgeSurfaceClient) Do(_ context.Context, method, rawURL string, body []byte, headers map[string]string) (httpclient.RequestResponse, error) {
	u, _ := url.Parse(rawURL)
	q := u.Query().Get("q")
	switch c.mode {
	case "non_html_base_200_html_probe":
		if strings.Contains(q, "akca-xss-base") {
			return httpclient.RequestResponse{
				Request:  httpclient.RequestRecord{Method: method, URL: rawURL},
				Response: httpclient.ResponseRecord{StatusCode: 404, Body: `{"error":"not found"}`, Headers: map[string]string{"Content-Type": "application/json"}},
			}, nil
		}
		return httpclient.RequestResponse{
			Request:  httpclient.RequestRecord{Method: method, URL: rawURL},
			Response: httpclient.ResponseRecord{StatusCode: 200, Body: `<html><body>` + q + `</body></html>`, Headers: map[string]string{"Content-Type": "text/html"}},
		}, nil
	case "html_404_probe":
		return httpclient.RequestResponse{
			Request:  httpclient.RequestRecord{Method: method, URL: rawURL},
			Response: httpclient.ResponseRecord{StatusCode: 404, Body: `<html><body>Not found: ` + q + `</body></html>`, Headers: map[string]string{"Content-Type": "text/html"}},
		}, nil
	case "inline_script_context":
		return httpclient.RequestResponse{
			Request:  httpclient.RequestRecord{Method: method, URL: rawURL},
			Response: httpclient.ResponseRecord{StatusCode: 200, Body: `<html><body><script>var q = '` + q + `';</script></body></html>`, Headers: map[string]string{"Content-Type": "text/html"}},
		}, nil
	default:
		return httpclient.RequestResponse{
			Request:  httpclient.RequestRecord{Method: method, URL: rawURL},
			Response: httpclient.ResponseRecord{StatusCode: 200, Body: `<html><body>` + q + `</body></html>`, Headers: map[string]string{"Content-Type": "text/html"}},
		}, nil
	}
}

func TestXSSBaselineNonHTMLAnd404AndScriptContext(t *testing.T) {
	t.Run("non-HTML baseline with renderable HTML probe", func(t *testing.T) {
		payloads := []payloadgen.Payload{{Value: `<script>alert(1)</script>`, VulnClass: "xss", Variant: "script_tag", ExpectedSignal: "dom_mutation"}}
		findings := testRunner(t, xssEdgeSurfaceClient{mode: "non_html_base_200_html_probe"}).runXSS(context.Background(), testTarget(payloads))
		if len(findings) != 1 {
			t.Fatalf("expected 1 XSS finding despite non-HTML baseline, got %d", len(findings))
		}
	})

	t.Run("404 HTML error page reflection", func(t *testing.T) {
		payloads := []payloadgen.Payload{{Value: `"><svg/onload=alert(1)>`, VulnClass: "xss", Variant: "svg", ExpectedSignal: "dom_mutation_svg"}}
		findings := testRunner(t, xssEdgeSurfaceClient{mode: "html_404_probe"}).runXSS(context.Background(), testTarget(payloads))
		if len(findings) != 1 {
			t.Fatalf("expected 1 XSS finding on 404 HTML page, got %d", len(findings))
		}
	})

	t.Run("inline script context breakout without false negative-control hit", func(t *testing.T) {
		payloads := []payloadgen.Payload{{Value: `';alert(1)//`, VulnClass: "xss", Variant: "js_squote", ExpectedSignal: "js_execution"}}
		findings := testRunner(t, xssEdgeSurfaceClient{mode: "inline_script_context"}).runXSS(context.Background(), testTarget(payloads))
		if len(findings) != 1 {
			t.Fatalf("expected 1 XSS finding in inline <script> breakout, got %d", len(findings))
		}
		if xssExecutableReflection(`<html><body><script>var q = 'akca-fp-control-deadbeef';</script></body></html>`, "akca-fp-control-deadbeef") {
			t.Fatal("benign negative-control string in <script> must not be treated as executable XSS")
		}
	})

	t.Run("Next.js RSC hydration strings and escaped JS quotes are not treated as executable XSS", func(t *testing.T) {
		rscSingleQuote := `<html><body><script>self.__next_f.push([1,"{\"searchParams\":{\"size\":\"';alert(1)//\"}}"])</script></body></html>`
		if xssExecutableReflection(rscSingleQuote, `';alert(1)//`) {
			t.Fatal("single-quote JS payload inside double-quoted Next.js RSC string literal must not trigger XSS")
		}

		rscEval := `<html><body><script>self.__next_f.push([1,"{\"c\":[\"\",\"api\",\"eval(String.fromCharCode(97,108,101,114,116,40,49,41))\"]}"])</script></body></html>`
		if xssExecutableReflection(rscEval, `eval(String.fromCharCode(97,108,101,114,116,40,49,41))`) {
			t.Fatal("eval() text inside double-quoted Next.js RSC string literal must not trigger XSS")
		}

		escapedQuote := `<html><body><script>var q = '\';alert(1)//';</script></body></html>`
		if xssExecutableReflection(escapedQuote, `';alert(1)//`) {
			t.Fatal("backslash-escaped single quote in <script> must not trigger XSS")
		}

		lineComment := `<html><body><script>// ';alert(1)//</script></body></html>`
		if xssExecutableReflection(lineComment, `';alert(1)//`) {
			t.Fatal("payload inside JS line comment must not trigger XSS")
		}

		blockComment := `<html><body><script>/* eval(String.fromCharCode(97,108,101,114,116,40,49,41)) */</script></body></html>`
		if xssExecutableReflection(blockComment, `eval(String.fromCharCode(97,108,101,114,116,40,49,41))`) {
			t.Fatal("payload inside JS block comment must not trigger XSS")
		}

		if !xssExecutableReflection(`<html><body><script>var q = "";alert(1)//";</script></body></html>`, `";alert(1)//`) {
			t.Fatal("real double-quote breakout inside <script> must remain detectable")
		}
		if !xssExecutableReflection("<html><body><script>var q = `hello ${alert(1)}`;</script></body></html>", `${alert(1)}`) {
			t.Fatal("template literal interpolation ${alert(1)} inside backticks must remain detectable")
		}
	})
}

type groupBudgetClient struct {
	mu       sync.Mutex
	requests []string
}

func (c *groupBudgetClient) Do(_ context.Context, method, rawURL string, body []byte, headers map[string]string) (httpclient.RequestResponse, error) {
	c.mu.Lock()
	c.requests = append(c.requests, method+" "+rawURL)
	c.mu.Unlock()
	return httpclient.RequestResponse{
		Request:  httpclient.RequestRecord{Method: method, URL: rawURL, Body: string(body), Headers: headers},
		Response: httpclient.ResponseRecord{StatusCode: 200, Body: "ok", Headers: map[string]string{"Content-Type": "text/plain"}},
	}, nil
}

func TestGroupCAndGroupDBudgetDoesNotStarveOtherModules(t *testing.T) {
	t.Run("GroupC runs crlf when cors budget is exhausted", func(t *testing.T) {
		cfg := config.DefaultScanConfig()
		cfg.RequestBudget = 100
		cfg.AllowedVulnerabilityClasses = []string{"cors", "crlf"}
		client := &groupBudgetClient{}
		runner := NewRunner("scan-gc-budget", client, scope.NewEngine(cfg), nil,
			verification.NewEngine(nil, nil), nil, func(string, string, map[string]interface{}) error { return nil }, cfg)
		runner.InitModuleBudgetsFromTargets([]ScanTarget{{EndpointURL: "http://example.com/api", Method: "GET", Parameter: "token"}})
		runner.moduleBudgetsMu.Lock()
		runner.moduleBudgets["cors"] = 1
		runner.moduleUsage["cors"].Store(1)
		runner.moduleBudgets["crlf"] = 10
		runner.moduleUsage["crlf"].Store(0)
		runner.moduleBudgetsMu.Unlock()

		_, err := runner.RunGroupC(context.Background(), []ScanTarget{{
			EndpointURL: "http://example.com/api", Method: "GET", Parameter: "token",
		}})
		if err != nil {
			t.Fatalf("RunGroupC failed: %v", err)
		}
		client.mu.Lock()
		reqs := len(client.requests)
		client.mu.Unlock()
		if reqs == 0 {
			t.Fatal("expected crlf in GroupC to still execute after cors budget exhaustion")
		}
	})

	t.Run("GroupD runs cookie_security when security_headers budget is exhausted", func(t *testing.T) {
		cfg := config.DefaultScanConfig()
		cfg.RequestBudget = 100
		cfg.AllowedVulnerabilityClasses = []string{"security_headers", "cookie_security"}
		client := &groupBudgetClient{}
		runner := NewRunner("scan-gd-budget", client, scope.NewEngine(cfg), nil,
			verification.NewEngine(nil, nil), nil, func(string, string, map[string]interface{}) error { return nil }, cfg)
		runner.InitModuleBudgetsFromTargets([]ScanTarget{{EndpointURL: "http://example.com/app", Method: "GET"}})
		runner.moduleBudgetsMu.Lock()
		runner.moduleBudgets["security_headers"] = 1
		runner.moduleUsage["security_headers"].Store(1)
		runner.moduleBudgets["cookie_security"] = 10
		runner.moduleUsage["cookie_security"].Store(0)
		runner.moduleBudgetsMu.Unlock()

		_, err := runner.RunGroupD(context.Background(), []ScanTarget{{
			EndpointURL: "http://example.com/app", Method: "GET",
		}})
		if err != nil {
			t.Fatalf("RunGroupD failed: %v", err)
		}
		client.mu.Lock()
		reqs := len(client.requests)
		client.mu.Unlock()
		if reqs == 0 {
			t.Fatal("expected cookie_security in GroupD to still execute after security_headers budget exhaustion")
		}
	})
}

func TestOpenRedirectAndLFIViaValueOrPathHints(t *testing.T) {
	if ok, reason := openRedirectReady(ScanTarget{
		EndpointURL: "http://example.com/auth/step?q=https://example.com/home",
		Parameter:   "q",
	}); !ok {
		t.Fatalf("expected URL-valued param q to pass openRedirectReady, got: %s", reason)
	}
	if ok, reason := openRedirectReady(ScanTarget{
		EndpointURL: "http://example.com/login?k=1",
		Parameter:   "k",
	}); !ok {
		t.Fatalf("expected login-route param k to pass openRedirectReady, got: %s", reason)
	}

	if ok, reason := lfiReady(ScanTarget{
		EndpointURL: "http://example.com/render?k=reports/q1.pdf",
		Parameter:   "k",
	}); !ok {
		t.Fatalf("expected file-valued param k to pass lfiReady, got: %s", reason)
	}
	if ok, reason := lfiReady(ScanTarget{
		EndpointURL: "http://example.com/download?k=123",
		Parameter:   "k",
	}); !ok {
		t.Fatalf("expected download-route param k to pass lfiReady, got: %s", reason)
	}

	if !isLikelyCommandInjectionTarget(ScanTarget{
		EndpointURL: "http://example.com/api/network/ping?dir=127.0.0.1",
		Parameter:   "dir",
	}) {
		t.Fatal("expected ping route to allow command injection probe even on generic param name")
	}
}

type xxeFlexibleClient struct{}

func (xxeFlexibleClient) Do(_ context.Context, method, rawURL string, body []byte, headers map[string]string) (httpclient.RequestResponse, error) {
	bodyStr := string(body)
	resp := "baseline"
	if strings.Contains(bodyStr, `<!ENTITY xxe "AKCA_XXE_TEST">`) ||
		strings.Contains(officeMainXMLBytes("docx", body), `<!ENTITY xxe "AKCA_XXE_TEST">`) {
		resp = "AKCA_XXE_TEST"
	}
	return httpclient.RequestResponse{
		Request:  httpclient.RequestRecord{Method: method, URL: rawURL, Body: bodyStr, Headers: headers},
		Response: httpclient.ResponseRecord{StatusCode: 200, Body: resp, Headers: map[string]string{"Content-Type": "text/plain"}},
	}, nil
}

func TestXXEMultipartDOCXAndPUTTargetAccepted(t *testing.T) {
	cfg := config.DefaultScanConfig()

	runnerPUT := NewRunner("scan-xxe-put", xxeFlexibleClient{}, scope.NewEngine(cfg), nil,
		verification.NewEngine(nil, nil), nil, func(string, string, map[string]interface{}) error { return nil }, cfg)
	putFindings := runnerPUT.runXXE(context.Background(), ScanTarget{
		EndpointURL: "http://example.com/api/xml",
		Method:      http.MethodPut,
		Parameter:   "body",
		Location:    "body",
		Profile:     reflection.ReflectionProfile{ContentType: "application/xml"},
	})
	if len(putFindings) == 0 {
		t.Fatal("expected XXE finding on PUT XML target")
	}

	runnerMP := NewRunner("scan-xxe-mp", xxeFlexibleClient{}, scope.NewEngine(cfg), nil,
		verification.NewEngine(nil, nil), nil, func(string, string, map[string]interface{}) error { return nil }, cfg)
	mpFindings := runnerMP.runXXE(context.Background(), ScanTarget{
		EndpointURL: "http://example.com/upload",
		Method:      http.MethodPost,
		Parameter:   "document",
		Location:    "multipart",
		Profile:     reflection.ReflectionProfile{ContentType: "multipart/form-data"},
		RequestTemplate: reflection.RequestTemplate{
			Method:      http.MethodPost,
			ContentType: "multipart/form-data",
		},
	})
	if len(mpFindings) == 0 {
		t.Fatal("expected XXE finding on multipart DOCX upload target")
	}
}

type postMassAssignmentStateClient struct {
	mu      sync.Mutex
	isAdmin bool
}

func (c *postMassAssignmentStateClient) Do(_ context.Context, method, rawURL string, body []byte, headers map[string]string) (httpclient.RequestResponse, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if method == http.MethodPost {
		var payload map[string]interface{}
		if err := json.Unmarshal(body, &payload); err == nil {
			if v, ok := payload["is_admin"].(bool); ok && v {
				c.isAdmin = true
			} else if _, has := payload["is_admin"]; !has {
				c.isAdmin = false
			}
		}
	}
	stateBody := `{"name":"alice","is_admin":false}`
	if c.isAdmin {
		stateBody = `{"name":"alice","is_admin":true}`
	}
	return httpclient.RequestResponse{
		Request:  httpclient.RequestRecord{Method: method, URL: rawURL, Body: string(body), Headers: headers},
		Response: httpclient.ResponseRecord{StatusCode: 200, Body: stateBody, Headers: map[string]string{"Content-Type": "application/json"}},
	}, nil
}

type customRouteBrokenAuthClient struct{}

func (customRouteBrokenAuthClient) Do(_ context.Context, method, rawURL string, body []byte, headers map[string]string) (httpclient.RequestResponse, error) {
	h := copyTestHeaders(headers)
	h["Cookie"] = "session=valid"
	return authResponse(method, rawURL, body, h, `{"email":"alice@example.com","role":"admin","account_id":"acct-7"}`)
}

func (customRouteBrokenAuthClient) DoWithoutSession(_ context.Context, method, rawURL string, body []byte, headers map[string]string) (httpclient.RequestResponse, error) {
	return authResponse(method, rawURL, body, headers, `{"email":"alice@example.com","role":"admin","account_id":"acct-7"}`)
}

func TestMassAssignmentPOSTWithRestorableTemplateAndBrokenAuthCustomRoute(t *testing.T) {
	cfg := config.DefaultScanConfig()
	var maEvents []string
	runnerMA := NewRunner("scan-ma-post", &postMassAssignmentStateClient{}, scope.NewEngine(cfg), nil,
		verification.NewEngine(nil, nil), nil, func(eventType, msg string, data map[string]interface{}) error {
			maEvents = append(maEvents, eventType+": "+msg)
			return nil
		}, cfg)
	maFindings := runnerMA.runMassAssignment(context.Background(), ScanTarget{
		EndpointURL:  "http://example.com/api/user/profile",
		Method:       http.MethodPost,
		Parameter:    "body",
		Location:     "json",
		BodyTemplate: `{"name":"alice"}`,
		Profile: reflection.ReflectionProfile{
			ContentType:       "application/json",
			ParameterLocation: "json",
		},
	})
	if len(maFindings) != 1 {
		t.Fatalf("expected 1 POST mass-assignment finding with restorable template, got %d; events=%v", len(maFindings), maEvents)
	}

	authCfg := config.DefaultScanConfig()
	authCfg.SessionCookies = map[string]string{"session": "valid"}
	runnerAuth := NewRunner("scan-ba-custom", customRouteBrokenAuthClient{}, scope.NewEngine(authCfg), nil,
		verification.NewEngine(nil, nil), nil, func(string, string, map[string]interface{}) error { return nil }, authCfg)
	authFindings := runnerAuth.runBrokenAuth(context.Background(), ScanTarget{
		EndpointURL: "http://example.com/api/v1/my-vault",
		Method:      http.MethodGet,
	})
	if len(authFindings) != 1 {
		t.Fatalf("expected 1 broken-auth finding on custom protected route, got %d", len(authFindings))
	}
}
