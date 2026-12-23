package modules

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/akha-security/akca/engine/internal/config"
	"github.com/akha-security/akca/engine/internal/httpclient"
	"github.com/akha-security/akca/engine/internal/scope"
	"github.com/akha-security/akca/engine/internal/verification"
)

func TestNativeTargetValueHeaderDefaults(t *testing.T) {
	ua := nativeTargetValue(ScanTarget{
		EndpointURL: "https://example.com/login",
		Method:      "POST",
		Parameter:   "User-Agent",
		Location:    "header",
	})
	if !strings.Contains(ua, "Mozilla/5.0") {
		t.Fatalf("expected realistic default User-Agent, got %q", ua)
	}

	ref := nativeTargetValue(ScanTarget{
		EndpointURL: "https://example.com/login",
		Method:      "POST",
		Parameter:   "Referer",
		Location:    "header",
	})
	if ref != "https://example.com/login" {
		t.Fatalf("expected endpoint URL default Referer, got %q", ref)
	}

	xff := nativeTargetValue(ScanTarget{
		EndpointURL: "https://example.com/login",
		Method:      "POST",
		Parameter:   "X-Forwarded-For",
		Location:    "header",
	})
	if xff != "203.0.113.10" {
		t.Fatalf("expected RFC 5737 default X-Forwarded-For, got %q", xff)
	}

	tWithHdr := ScanTarget{
		EndpointURL: "https://example.com/login",
		Method:      "POST",
		Parameter:   "user-agent",
		Location:    "header",
	}
	tWithHdr.RequestTemplate.Headers = map[string]string{"User-Agent": "CustomApp/1.0"}
	if got := nativeTargetValue(tWithHdr); got != "CustomApp/1.0" {
		t.Fatalf("template header value should take precedence, got %q", got)
	}
}

func TestSQLiHeaderTargetsDeduplicationAndIsolation(t *testing.T) {
	cfg := config.DefaultScanConfig()
	cfg.Targets = []string{"https://example.com"}
	r := NewRunner("scan-hdr", nil, scope.NewEngine(cfg), nil, verification.NewEngine(nil, nil), nil,
		func(string, string, map[string]interface{}) error { return nil }, cfg)

	rawTargets := []ScanTarget{
		{EndpointURL: "https://example.com/search?id=1", Method: "GET", Parameter: "id", Location: "query"},
		{EndpointURL: "https://example.com/search?id=2", Method: "GET", Parameter: "id", Location: "query"},
		{EndpointURL: "https://example.com/assets/app.js", Method: "GET", Parameter: "v", Location: "query"},
		{EndpointURL: "https://example.com/search", Method: "GET", Parameter: "User-Agent", Location: "header"},
	}

	sqliExpanded := r.SQLiHeaderTargets(rawTargets)
	sqliPending := r.PendingTargets("sqli", sqliExpanded)
	headerCounts := map[string]int{}
	for _, tgt := range sqliPending {
		if isHeaderLocation(tgt.Location) {
			if strings.HasSuffix(tgt.EndpointURL, ".js") {
				t.Fatalf("static JS asset must not receive SQLi header targets: %+v", tgt)
			}
			headerCounts[strings.ToLower(tgt.Parameter)]++
		}
	}
	for _, hdr := range []string{"user-agent", "referer", "x-forwarded-for", "x-real-ip"} {
		if headerCounts[hdr] != 1 {
			t.Fatalf("expected exactly 1 target for header %q across deduplicated routes, got %d", hdr, headerCounts[hdr])
		}
	}

	for _, other := range []string{"xss", "ssrf"} {
		for _, tgt := range r.PendingTargets(other, rawTargets) {
			if isHeaderLocation(tgt.Location) && tgt.EndpointURL != "https://example.com/search" {
				t.Fatalf("module %q must not receive synthetic SQLi header targets: %+v", other, tgt)
			}
		}
	}
	// Ensure PendingTargets remains pure and does not synthesize header targets
	if len(r.PendingTargets("sqli", rawTargets)) != len(rawTargets) {
		t.Fatalf("PendingTargets(sqli) should remain pure and not synthesize header targets")
	}
	// Ensure xss/ssrf did not add Referer/X-Forwarded-For/X-Real-IP
	xssHeaders := 0
	for _, tgt := range r.PendingTargets("xss", rawTargets) {
		if isHeaderLocation(tgt.Location) {
			xssHeaders++
		}
	}
	if xssHeaders != 1 {
		t.Fatalf("xss should only see pre-existing User-Agent header target, got %d", xssHeaders)
	}
}

func TestSQLiDetectsErrorBasedUserAgentAndXForwardedFor(t *testing.T) {
	for _, hdr := range []string{"User-Agent", "X-Forwarded-For"} {
		t.Run(hdr, func(t *testing.T) {
			client := auditDoer(func(_ context.Context, method, rawURL string, body []byte, headers map[string]string) (httpclient.RequestResponse, error) {
				val := headers[hdr]
				status, respBody := 200, "ok"
				if hdr == "User-Agent" && strings.TrimSpace(val) == "" {
					status, respBody = 403, "missing user-agent"
				} else if strings.Count(val, "'")%2 == 1 {
					status, respBody = 500, "You have an error in your SQL syntax; check the manual that corresponds to your MySQL server version"
				}
				return httpclient.RequestResponse{
					Request: httpclient.RequestRecord{Method: method, URL: rawURL, Headers: headers, Body: string(body)},
					Response: httpclient.ResponseRecord{
						StatusCode: status,
						Body:       respBody,
						Headers:    map[string]string{"Content-Type": "text/html"},
						Duration:   15 * time.Millisecond,
					},
				}, nil
			})
			target := ScanTarget{
				EndpointURL: "http://example.com/login",
				Method:      "GET",
				Parameter:   hdr,
				Location:    "header",
			}
			findings := groupBRunner(t, client).runSQLi(context.Background(), target)
			if len(findings) != 1 {
				t.Fatalf("expected 1 error-based SQLi finding on header %q, got %d", hdr, len(findings))
			}
			if findings[0].Location != "header" || findings[0].Parameter != hdr {
				t.Fatalf("unexpected finding target: location=%q param=%q", findings[0].Location, findings[0].Parameter)
			}
		})
	}
}

func TestSQLiDetectsTimeBasedHeaderInjection(t *testing.T) {
	client := auditDoer(func(_ context.Context, method, rawURL string, body []byte, headers map[string]string) (httpclient.RequestResponse, error) {
		ua := headers["User-Agent"]
		dur := 20 * time.Millisecond
		lowerUA := strings.ToLower(ua)
		if strings.HasPrefix(lowerUA, "mozilla/5.0") &&
			strings.Contains(lowerUA, "xor(if(") &&
			strings.Contains(lowerUA, "sleep(") &&
			!strings.Contains(lowerUA, "sleep(0)") &&
			!strings.Contains(lowerUA, "now()!=now()") {
			dur = 5200 * time.Millisecond
		}
		return httpclient.RequestResponse{
			Request: httpclient.RequestRecord{Method: method, URL: rawURL, Headers: headers, Body: string(body)},
			Response: httpclient.ResponseRecord{
				StatusCode: 200,
				Body:       "logged ok",
				Headers:    map[string]string{"Content-Type": "text/html"},
				Duration:   dur,
			},
		}, nil
	})
	cfg := config.DefaultScanConfig()
	cfg.AllowedVulnerabilityClasses = []string{"sqli"}
	cfg.Targets = []string{"http://example.com"}
	r := NewRunner("scan-hdr-time", client, scope.NewEngine(cfg), nil, verification.NewEngine(nil, nil), nil,
		func(string, string, map[string]interface{}) error { return nil }, cfg)
	target := ScanTarget{
		EndpointURL: "http://example.com/visit",
		Method:      "GET",
		Parameter:   "User-Agent",
		Location:    "header",
	}
	findings, err := r.RunModule(context.Background(), "sqli", []ScanTarget{target})
	if err != nil {
		t.Fatalf("RunModule returned error: %v", err)
	}
	if len(findings) != 1 {
		t.Fatalf("expected 1 time-based SQLi finding on User-Agent, got %d", len(findings))
	}
	if findings[0].Location != "header" || findings[0].Parameter != "User-Agent" {
		t.Fatalf("unexpected finding target: location=%q param=%q", findings[0].Location, findings[0].Parameter)
	}
}
