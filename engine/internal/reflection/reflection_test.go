package reflection

import (
	"context"
	"fmt"
	"net/url"
	"strings"
	"testing"

	"github.com/akha-security/akca/engine/internal/config"
	"github.com/akha-security/akca/engine/internal/httpclient"
	"github.com/akha-security/akca/engine/internal/scope"
	"github.com/akha-security/akca/engine/internal/storage"
)

func TestClassifyAllContexts(t *testing.T) {
	cases := []struct {
		name   string
		body   string
		canary string
		ctype  string
		want   ContextType
	}{
		{
			name:   "Simple HTML body",
			body:   `<html><body>hello akca1239z world</body></html>`,
			canary: "akca1239z",
			ctype:  "text/html",
			want:   ContextHTML,
		},
		{
			name:   "Realistic HTML body with header and meta attributes",
			body:   `<html lang="en"><head><meta charset="utf-8"><title>Test</title></head><body><div class="results">You searched for: akca1239z</div></body></html>`,
			canary: "akca1239z",
			ctype:  "text/html",
			want:   ContextHTML,
		},
		{
			name:   "Attribute reflection",
			body:   `<input value="akca1239z">`,
			canary: "akca1239z",
			ctype:  "text/html",
			want:   ContextAttribute,
		},
		{
			name:   "JavaScript block reflection",
			body:   `<script>var x="akca1239z";</script>`,
			canary: "akca1239z",
			ctype:  "text/html",
			want:   ContextJavaScript,
		},
		{
			name:   "CSS style block reflection",
			body:   `<style>.x{background:url(akca1239z)}</style>`,
			canary: "akca1239z",
			ctype:  "text/html",
			want:   ContextCSS,
		},
		{
			name:   "URL attribute reflection",
			body:   `<a href="https://x.test/?q=akca1239z">link</a>`,
			canary: "akca1239z",
			ctype:  "text/html",
			want:   ContextURL,
		},
		{
			name:   "JSON response",
			body:   `{"name":"akca1239z"}`,
			canary: "akca1239z",
			ctype:  "application/json",
			want:   ContextJSON,
		},
		{
			name:   "HTML comment reflection",
			body:   `<!-- akca1239z -->`,
			canary: "akca1239z",
			ctype:  "text/html",
			want:   ContextComment,
		},
		{
			name:   "XML document",
			body:   `<root><item>akca1239z</item></root>`,
			canary: "akca1239z",
			ctype:  "application/xml",
			want:   ContextXML,
		},
		{
			name:   "Multiple reflections prioritizes JavaScript over HTML body",
			body:   `<html><body><div>akca1239z</div><script>var search = "akca1239z";</script></body></html>`,
			canary: "akca1239z",
			ctype:  "text/html",
			want:   ContextJavaScript,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, _ := ClassifyContext(tc.body, tc.canary, tc.ctype)
			if got != tc.want {
				t.Fatalf("body=%q got %q want %q", tc.body, got, tc.want)
			}
		})
	}
}

func TestReflectionKinds(t *testing.T) {
	canary := "akcaabcd9z"
	if ClassifyReflectionKind("prefix "+canary+" suffix", canary) != ReflectionRaw {
		t.Fatal("expected raw")
	}
	if ClassifyReflectionKind("no marker", canary) != ReflectionRemoved {
		t.Fatal("expected removed")
	}
	if ClassifyReflectionKind("prefix akcaabcd suffix", canary) != ReflectionPartial {
		t.Fatal("expected partial")
	}
}

func TestQuoteDetection(t *testing.T) {
	_, quote := ClassifyContext(`<input value="akca1239z">`, "akca1239z", "text/html")
	if quote != "double" {
		t.Fatalf("expected double quote, got %q", quote)
	}
}

func TestCanaryMarker(t *testing.T) {
	_, value := NewCanary()
	if !IsCanaryMarker(value) {
		t.Fatalf("expected canary marker %q", value)
	}
	if IsCanaryMarker("akca123") {
		t.Fatal("short canary marker should not pass")
	}
	if IsCanaryMarker("other123456789z") {
		t.Fatal("wrong prefix canary marker should not pass")
	}
}

func TestEvaluateCharSentinels(t *testing.T) {
	// Simulated response where < and " are allowed raw, but > is encoded to &gt;
	body := "prefix AK<BK EK\"FK CK&gt;DK suffix"
	avail, blocked, hasEnc := evaluateCharSentinels(body)

	hasLt := false
	hasQuote := false
	for _, c := range avail {
		if c == "<" {
			hasLt = true
		}
		if c == "\"" {
			hasQuote = true
		}
	}
	if !hasLt || !hasQuote {
		t.Fatalf("expected < and \" to be available, got %v", avail)
	}
	if !hasEnc {
		t.Fatal("expected hasEncoded to be true due to CK&gt;DK")
	}
	hasGtBlocked := false
	for _, c := range blocked {
		if c == ">" {
			hasGtBlocked = true
		}
	}
	if !hasGtBlocked {
		t.Fatalf("expected > to be in blocked list, got %v", blocked)
	}
}

func TestBuildCharSentinelPayloadSyncWithSentinels(t *testing.T) {
	canary := "akca1234567890"
	payload := buildCharSentinelPayload(canary)
	avail, blocked, hasEnc := evaluateCharSentinels(payload)
	if hasEnc {
		t.Fatal("raw payload should not trigger encoded detection")
	}
	if len(blocked) > 0 {
		t.Fatalf("expected 0 blocked characters in raw payload, got blocked: %v", blocked)
	}
	if len(avail) != len(sentinelProbes) {
		t.Fatalf("expected all %d characters to be available, got %d: %v", len(sentinelProbes), len(avail), avail)
	}
}

type funcHTTPDoer struct {
	fn func(method, rawURL string, body []byte, headers map[string]string) (httpclient.RequestResponse, error)
}

func (f funcHTTPDoer) Do(_ context.Context, method, rawURL string, body []byte, headers map[string]string) (httpclient.RequestResponse, error) {
	return f.fn(method, rawURL, body, headers)
}

func setupSingleParamAnalyzer(t *testing.T, scanID string, urls []string, doer HTTPDoer) (*Analyzer, *storage.DB) {
	t.Helper()
	cfg := config.DefaultScanConfig()
	cfg.IncludeDomains = []string{"example.com"}
	scopeEngine := scope.NewEngine(cfg)
	db, err := storage.Open(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	_ = db.Migrate()
	_ = db.EnsureScan(scanID)
	for _, rawURL := range urls {
		_ = db.SaveDiscoveredEndpoint(scanID, map[string]interface{}{
			"url": rawURL, "method": "GET", "normalized_url": rawURL, "source": "seed",
			"status_code": 200, "response_body": "<html>ok</html>",
			"response_headers": map[string]string{"Content-Type": "text/html"},
		})
		epID, _ := db.GetEndpointID(scanID, rawURL, "GET")
		_ = db.SaveParameter(epID, "q", "query", 90)
	}
	return NewAnalyzer(scanID, doer, scopeEngine, db, func(string, string, map[string]interface{}) error { return nil }), db
}

func TestNonReflectingParamDoesNotPopulateBlockedChars(t *testing.T) {
	a, _ := setupSingleParamAnalyzer(t, "scan-noref", []string{"http://example.com/search?q=1"}, funcHTTPDoer{
		fn: func(_, rawURL string, _ []byte, _ map[string]string) (httpclient.RequestResponse, error) {
			return httpclient.RequestResponse{
				Request:  httpclient.RequestRecord{URL: rawURL},
				Response: httpclient.ResponseRecord{StatusCode: 200, Body: "<html>static response</html>", Headers: map[string]string{"Content-Type": "text/html"}},
			}, nil
		},
	})
	profiles, err := a.Run(context.Background(), 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(profiles) != 1 {
		t.Fatalf("expected 1 profile, got %d", len(profiles))
	}
	if profiles[0].ReflectionKind != ReflectionRemoved {
		t.Fatalf("expected ReflectionRemoved, got %s", profiles[0].ReflectionKind)
	}
	if len(profiles[0].BlockedChars) != 0 {
		t.Fatalf("expected non-reflecting param not to populate BlockedChars, got %v", profiles[0].BlockedChars)
	}
}

func TestWAFBlockedSentinelDoesNotPoisonBlockedChars(t *testing.T) {
	a, _ := setupSingleParamAnalyzer(t, "scan-wafsent", []string{"http://example.com/search?q=1"}, funcHTTPDoer{
		fn: func(_, rawURL string, _ []byte, _ map[string]string) (httpclient.RequestResponse, error) {
			u, _ := url.Parse(rawURL)
			q := u.Query().Get("q")
			if strings.ContainsAny(q, "<>\"';") {
				return httpclient.RequestResponse{
					Request:  httpclient.RequestRecord{URL: rawURL},
					Response: httpclient.ResponseRecord{StatusCode: 403, WAFBlocked: true, Body: "blocked by firewall"},
				}, nil
			}
			return httpclient.RequestResponse{
				Request:  httpclient.RequestRecord{URL: rawURL},
				Response: httpclient.ResponseRecord{StatusCode: 200, Body: "<html><div>" + q + "</div></html>", Headers: map[string]string{"Content-Type": "text/html"}},
			}, nil
		},
	})
	profiles, err := a.Run(context.Background(), 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(profiles) != 1 {
		t.Fatalf("expected 1 profile, got %d", len(profiles))
	}
	if !profiles[0].SentinelWAFBlocked {
		t.Fatalf("expected SentinelWAFBlocked=true when sentinel triggers 403 WAF block")
	}
	if len(profiles[0].BlockedChars) != 0 {
		t.Fatalf("expected WAF-blocked sentinel not to poison BlockedChars, got %v", profiles[0].BlockedChars)
	}
}

func TestHTML5ContextQuotesRCDATAScriptJSONAndHeaders(t *testing.T) {
	canary := "akcactx91"
	cases := []struct {
		name      string
		body      string
		ctype     string
		wantCtx   ContextType
		wantQuote string
		wantURI   bool
	}{
		{
			name:      "double_quoted_attr",
			body:      `<input name="x" value="pre ` + canary + `">`,
			ctype:     "text/html",
			wantCtx:   ContextAttribute,
			wantQuote: "double",
		},
		{
			name:      "single_quoted_attr",
			body:      `<input value='pre ` + canary + `'>`,
			ctype:     "text/html",
			wantCtx:   ContextAttribute,
			wantQuote: "single",
		},
		{
			name:      "unquoted_attr",
			body:      `<div data-x=` + canary + `></div>`,
			ctype:     "text/html",
			wantCtx:   ContextAttribute,
			wantQuote: "none",
		},
		{
			name:      "event_handler_onmouseover",
			body:      `<a onmouseover="fn('` + canary + `')">hi</a>`,
			ctype:     "text/html",
			wantCtx:   ContextJavaScript,
			wantQuote: "single",
		},
		{
			name:    "uri_href_scheme",
			body:    `<a href="` + canary + `">link</a>`,
			ctype:   "text/html",
			wantCtx: ContextURL,
			wantURI: true,
		},
		{
			name:    "textarea_rcdata",
			body:    `<textarea>` + canary + `</textarea>`,
			ctype:   "text/html",
			wantCtx: ContextHTML,
		},
		{
			name:      "script_json_island",
			body:      `<script type="application/json">{"q":"` + canary + `"}</script>`,
			ctype:     "text/html",
			wantCtx:   ContextJSON,
			wantQuote: "double",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			occs := ClassifyAllOccurrences(tc.body, canary, tc.ctype)
			if len(occs) == 0 {
				t.Fatalf("expected occurrence for %s", tc.name)
			}
			got := occs[0]
			if got.Context != tc.wantCtx {
				t.Fatalf("context = %s, want %s (occ=%+v)", got.Context, tc.wantCtx, got)
			}
			if tc.wantQuote != "" && got.QuoteType != tc.wantQuote {
				t.Fatalf("quote = %q, want %q", got.QuoteType, tc.wantQuote)
			}
			if tc.wantURI && !got.SchemePosition {
				t.Fatalf("expected SchemePosition=true for href, got %+v", got)
			}
		})
	}

	// Response header reflection via Analyzer.Run.
	a, _ := setupSingleParamAnalyzer(t, "scan-hdrref", []string{"http://example.com/redir?q=1"}, funcHTTPDoer{
		fn: func(_, rawURL string, _ []byte, _ map[string]string) (httpclient.RequestResponse, error) {
			u, _ := url.Parse(rawURL)
			q := u.Query().Get("q")
			return httpclient.RequestResponse{
				Request:  httpclient.RequestRecord{URL: rawURL},
				Response: httpclient.ResponseRecord{StatusCode: 302, Headers: map[string]string{"Location": "/next?echo=" + q, "Content-Type": "text/html"}},
			}, nil
		},
	})
	profiles, err := a.Run(context.Background(), 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(profiles) != 1 || len(profiles[0].HeaderReflections) == 0 {
		t.Fatalf("expected Location header reflection captured, got %+v", profiles)
	}
}

func TestRealRawXSSNotFlaggedAsHoneypot(t *testing.T) {
	a, _ := setupSingleParamAnalyzer(t, "scan-rawxss", []string{"http://example.com/raw?q=1"}, funcHTTPDoer{
		fn: func(_, rawURL string, _ []byte, _ map[string]string) (httpclient.RequestResponse, error) {
			u, _ := url.Parse(rawURL)
			q := u.Query().Get("q")
			return httpclient.RequestResponse{
				Request:  httpclient.RequestRecord{URL: rawURL},
				Response: httpclient.ResponseRecord{StatusCode: 200, Body: "<html><body>" + q + "</body></html>", Headers: map[string]string{"Content-Type": "text/html"}},
			}, nil
		},
	})
	profiles, err := a.Run(context.Background(), 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(profiles) != 1 {
		t.Fatalf("expected 1 profile, got %d", len(profiles))
	}
	if profiles[0].ReflectionKind != ReflectionRaw {
		t.Fatalf("expected ReflectionRaw, got %s", profiles[0].ReflectionKind)
	}
	if profiles[0].HoneypotSuspected {
		t.Fatalf("expected genuine raw XSS reflection not to be flagged as HoneypotSuspected")
	}
}

func TestReflectionEncodedUpgradedFromSentinels(t *testing.T) {
	a, _ := setupSingleParamAnalyzer(t, "scan-encup", []string{"http://example.com/enc?q=1"}, funcHTTPDoer{
		fn: func(_, rawURL string, _ []byte, _ map[string]string) (httpclient.RequestResponse, error) {
			u, _ := url.Parse(rawURL)
			q := u.Query().Get("q")
			escaped := strings.NewReplacer("<", "&lt;", ">", "&gt;", `"`, "&quot;", "'", "&#39;").Replace(q)
			return httpclient.RequestResponse{
				Request:  httpclient.RequestRecord{URL: rawURL},
				Response: httpclient.ResponseRecord{StatusCode: 200, Body: "<html><div>" + escaped + "</div></html>", Headers: map[string]string{"Content-Type": "text/html"}},
			}, nil
		},
	})
	profiles, err := a.Run(context.Background(), 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(profiles) != 1 {
		t.Fatalf("expected 1 profile, got %d", len(profiles))
	}
	if profiles[0].ReflectionKind != ReflectionEncoded {
		t.Fatalf("expected clean-canary profile to upgrade to ReflectionEncoded when < > \" ' are encoded, got %s", profiles[0].ReflectionKind)
	}
}

func TestReflectionRouteFamilyDedup(t *testing.T) {
	var urls []string
	for i := 1; i <= 6; i++ {
		urls = append(urls, fmt.Sprintf("http://example.com/items/%d?q=1", i))
	}
	a, _ := setupSingleParamAnalyzer(t, "scan-dedup", urls, funcHTTPDoer{
		fn: func(_, rawURL string, _ []byte, _ map[string]string) (httpclient.RequestResponse, error) {
			u, _ := url.Parse(rawURL)
			q := u.Query().Get("q")
			return httpclient.RequestResponse{
				Request:  httpclient.RequestRecord{URL: rawURL},
				Response: httpclient.ResponseRecord{StatusCode: 200, Body: "<html>" + q + "</html>", Headers: map[string]string{"Content-Type": "text/html"}},
			}, nil
		},
	})
	profiles, err := a.Run(context.Background(), 20)
	if err != nil {
		t.Fatal(err)
	}
	if len(profiles) != 3 {
		t.Fatalf("expected numeric route family dedup to analyze max 3 targets out of 6, got %d", len(profiles))
	}
}
