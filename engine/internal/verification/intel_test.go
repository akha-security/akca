package verification

import (
	"fmt"
	"strings"
	"testing"
)

func TestLearnAndApplyVolatileMaskJSONAndHTML(t *testing.T) {
	jsonSamples := []string{
		`{"status":"ok","serverNode":"web-01","randQuote":"alpha","data":{"id":42,"name":"alice"}}`,
		`{"status":"ok","serverNode":"web-02","randQuote":"beta","data":{"id":42,"name":"alice"}}`,
	}
	mask := LearnVolatileMask(jsonSamples)
	if mask.Empty() {
		t.Fatal("expected learned JSON volatile paths")
	}
	base := ResponseSnapshot{StatusCode: 200, ContentType: "application/json", Body: jsonSamples[0]}
	sameStruct := ResponseSnapshot{StatusCode: 200, ContentType: "application/json", Body: `{"status":"ok","serverNode":"web-99","randQuote":"gamma","data":{"id":42,"name":"alice"}}`}
	if !CompareParameterBaselineWithMask(base, sameStruct, &mask) {
		t.Fatal("learned volatile JSON fields should match baseline")
	}
	if delta := CompareSemanticWithContext(base, sameStruct, "", &mask); delta.SecurityRelevant {
		t.Fatalf("learned volatile JSON fields should not trigger semantic diff: %+v", delta)
	}
	realChange := ResponseSnapshot{StatusCode: 200, ContentType: "application/json", Body: `{"status":"ok","serverNode":"web-03","randQuote":"delta","data":{"id":42,"name":"alice","role":"admin"}}`}
	if CompareParameterBaselineWithMask(base, realChange, &mask) {
		t.Fatal("real added JSON field must still differ from baseline")
	}

	htmlSamples := []string{
		"<html><body><h1>Welcome</h1>\n<span>RenderNode: edge-a1</span>\n<p>Static content</p></body></html>",
		"<html><body><h1>Welcome</h1>\n<span>RenderNode: edge-b2</span>\n<p>Static content</p></body></html>",
	}
	hMask := LearnVolatileMask(htmlSamples)
	if len(hMask.VolatileLines) == 0 {
		t.Fatal("expected learned HTML volatile line signatures")
	}
	hBase := ResponseSnapshot{StatusCode: 200, ContentType: "text/html", Body: htmlSamples[0]}
	hSame := ResponseSnapshot{StatusCode: 200, ContentType: "text/html", Body: "<html><body><h1>Welcome</h1>\n<span>RenderNode: edge-z9</span>\n<p>Static content</p></body></html>"}
	if !CompareParameterBaselineWithMask(hBase, hSame, &hMask) {
		t.Fatal("learned volatile HTML line should match baseline")
	}

	// Generic HTML tag prefixes like <div class="row"> must NOT over-mask unrelated <div> lines
	genericHTML := []string{
		"<html><body>\n<div class=\"row\">item 1</div>\n<p>footer</p></body></html>",
		"<html><body>\n<div class=\"row\">item 2</div>\n<p>footer</p></body></html>",
	}
	gMask := LearnVolatileMask(genericHTML)
	if len(gMask.VolatileLines) != 0 {
		t.Fatalf("generic <div class=\"row\"> must not create broad volatile line signature, got %+v", gMask.VolatileLines)
	}

	// Turkish UTF-8 lines must produce valid UTF-8 signatures without splitting runes
	trSamples := []string{
		"Özet bilgisi: güncel değer 1",
		"Özet bilgisi: güncel değer 2",
	}
	trMask := LearnVolatileMask(trSamples)
	if len(trMask.VolatileLines) == 0 {
		t.Fatal("expected Turkish UTF-8 volatile line signature")
	}
}

func TestJSONArrayLengthVariationDoesNotTriggerFalseSchemaChange(t *testing.T) {
	base := ResponseSnapshot{
		StatusCode:  200,
		ContentType: "application/json",
		Body:        `{"items":[{"id":1,"name":"a"},{"id":2,"name":"b"}]}`,
	}
	longerSameSchema := ResponseSnapshot{
		StatusCode:  200,
		ContentType: "application/json",
		Body:        `{"items":[{"id":1,"name":"a"},{"id":2,"name":"b"},{"id":3,"name":"c"},{"id":4,"name":"d"}]}`,
	}
	if delta := CompareSemantic(base, longerSameSchema); delta.ChangedSchema {
		t.Fatalf("same-schema array length variation should not flag ChangedSchema: %+v", delta)
	}
	addedField := ResponseSnapshot{
		StatusCode:  200,
		ContentType: "application/json",
		Body:        `{"items":[{"id":1,"name":"a","admin":true}]}`,
	}
	if delta := CompareSemantic(base, addedField); !delta.ChangedSchema {
		t.Fatalf("new object field inside array must flag ChangedSchema: %+v", delta)
	}
}

func TestEchoedPayloadErrorKeywordsNotCountedAsSemanticError(t *testing.T) {
	payload := "test sql syntax error probe"
	base := ResponseSnapshot{StatusCode: 200, ContentType: "text/html", Body: "<html><body>Search results for: </body></html>"}
	echoed := ResponseSnapshot{StatusCode: 200, ContentType: "text/html", Body: "<html><body>Search results for: " + payload + "</body></html>"}
	if delta := CompareSemanticWithContext(base, echoed, payload, nil); len(delta.AddedErrorSignals) != 0 {
		t.Fatalf("echoed payload keywords must not count as error signals: %+v", delta.AddedErrorSignals)
	}
	realErr := ResponseSnapshot{StatusCode: 200, ContentType: "text/html", Body: "<html><body>Fatal error: sql syntax near line 4</body></html>"}
	if delta := CompareSemanticWithContext(base, realErr, payload, nil); len(delta.AddedErrorSignals) == 0 {
		t.Fatalf("un-echoed error keywords must still be reported: %+v", delta)
	}
}

func TestHoneypotDetectionWithVolatileTimestamps(t *testing.T) {
	canaries := []string{"akca-hp-1", "akca-hp-2"}
	bodies := []string{
		`{"ts":"2026-12-21T10:00:00Z","req":"550e8400-e29b-41d4-a716-446655440000","echo":"akca-hp-1"}`,
		`{"ts":"2026-12-21T10:00:05Z","req":"123e4567-e89b-12d3-a456-426614174000","echo":"akca-hp-2"}`,
	}
	if !DetectHoneypot(canaries, bodies) {
		t.Fatal("expected honeypot detection across volatile timestamps and UUIDs")
	}
}

func TestSoft404TemplateAndModernCDNErrorFingerprints(t *testing.T) {
	shell := func(p string) ResponseSnapshot {
		return ResponseSnapshot{
			StatusCode:  200,
			ContentType: "text/html",
			Body:        fmt.Sprintf(`<!doctype html><html><head><title>App</title></head><body><div id="root" data-path="%s" nonce="abcdef123456"></div></body></html>`, p),
		}
	}
	tpl := BuildSoft404Template(shell("/missing-a"), "/missing-a")
	if !MatchesSoft404Template(&tpl, shell("/.env"), "/.env") {
		t.Fatal("expected SPA catch-all shell to match soft-404 template")
	}
	realConfig := ResponseSnapshot{
		StatusCode:  200,
		ContentType: "text/plain",
		Body:        "DB_HOST=10.0.0.5\nDB_USER=app\nDB_PASS=example-value\n",
	}
	if MatchesSoft404Template(&tpl, realConfig, "/.env") {
		t.Fatal("distinct config file must not match SPA soft-404 template")
	}

	cdns := []struct {
		body   string
		source string
	}{
		{"Generated by cloudfront (CloudFront)\nRequest could not be satisfied.", "CloudFront"},
		{"Fastly error: unknown domain example.test", "Fastly"},
		{"Sucuri WebSite Firewall - Access Denied - Sucuri", "Sucuri"},
		{"Error 503 Guru Meditation Varnish cache server", "Varnish"},
		{"Just a moment... cf-chl-bypass", "CloudflareChallenge"},
	}
	for _, tc := range cdns {
		fp, ok := MatchErrorFingerprint(tc.body, 403, nil)
		if !ok || fp.Source != tc.source {
			t.Fatalf("body=%q expected %s got ok=%v fp=%+v", tc.body, tc.source, ok, fp)
		}
	}
}

func TestDeepJSONRecursionIsBounded(t *testing.T) {
	depth := 80
	deep := strings.Repeat(`{"a":`, depth) + `"end"` + strings.Repeat(`}`, depth)
	_ = ExtractJSONKeyPaths(deep)
	_ = LearnVolatileMask([]string{deep, deep})
	_ = ApplyVolatileMask(deep, &VolatileMask{JSONPaths: []string{"a.a"}})
}

func TestHoneypotAndUnstableSuppressionPreserveDowngradeReasons(t *testing.T) {
	e := NewEngine(nil, nil)
	hpRes := e.Verify(Candidate{
		ScanID:           "s1",
		Module:           "sqli",
		VulnClass:        "sqli",
		HoneypotCanaries: []string{"c1", "c2"},
		HoneypotBodies:   []string{"echo c1 end", "echo c2 end"},
		Baseline:         ResponseSnapshot{StatusCode: 200, Body: "base"},
		Probe:            ResponseSnapshot{StatusCode: 200, Body: "echo c1 end"},
	})
	if !hpRes.Suppressed || !hasReason(hpRes, ReasonHoneypotParameter) {
		t.Fatalf("expected honeypot suppression with reason preserved, got %+v", hpRes)
	}

	unstableRes := e.Verify(Candidate{
		ScanID:    "s1",
		Module:    "sqli",
		VulnClass: "sqli",
		Baseline:  ResponseSnapshot{StatusCode: 200, Body: "base"},
		Probe:     ResponseSnapshot{StatusCode: 200, Body: "resp-1"},
		StabilityRuns: []ResponseSnapshot{
			{StatusCode: 200, Body: "page-alpha"},
			{StatusCode: 200, Body: "page-beta"},
			{StatusCode: 200, Body: "page-gamma"},
		},
	})
	if !unstableRes.Suppressed || !hasReason(unstableRes, ReasonUnstableResponse) {
		t.Fatalf("expected unstable suppression with reason preserved, got %+v", unstableRes)
	}
}
