package waf

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/akha-security/akca/engine/internal/config"
	"github.com/akha-security/akca/engine/internal/httpclient"
	"github.com/akha-security/akca/engine/internal/models"
	"github.com/akha-security/akca/engine/internal/ratelimit"
	"github.com/akha-security/akca/engine/internal/scope"
	"github.com/akha-security/akca/engine/internal/verification"
)

func TestWildTargetCalibration_HostileWAFVendors(t *testing.T) {
	cases := []struct {
		name          string
		status        int
		headers       map[string]string
		body          string
		wantVendor    string
		wantChallenge bool
		wantCautious  bool
	}{
		{
			name:   "cloudflare_turnstile_interstitial",
			status: http.StatusForbidden,
			headers: map[string]string{
				"Server":       "cloudflare",
				"CF-Ray":       "8f1234567890abcd-IST",
				"CF-Mitigated": "challenge",
				"Set-Cookie":   "__cf_bm=sample; Path=/; Secure",
			},
			body:          `<html><title>Just a moment...</title><body>cf-browser-verification</body></html>`,
			wantVendor:    "Cloudflare",
			wantChallenge: true,
			wantCautious:  true,
		},
		{
			name:   "akamai_ghost_block",
			status: http.StatusForbidden,
			headers: map[string]string{
				"Server":               "AkamaiGHost",
				"X-Akamai-Transformed": "9 123 0 pmb=mRUM,1",
				"Set-Cookie":           "_abck=xyz; Path=/",
			},
			body:         `<h1>Access Denied</h1><p>Reference #18.ab12cd34 on Akamai edge.</p>`,
			wantVendor:   "Akamai",
			wantCautious: true,
		},
		{
			name:   "imperva_incapsula_incident",
			status: http.StatusForbidden,
			headers: map[string]string{
				"X-CDN":      "Incapsula",
				"X-Iinfo":    "12-3456789-3456790 NNNN CT(1 2 0)",
				"Set-Cookie": "visid_incap_12345=abc; Path=/",
			},
			body:         `<iframe src="/_Incapsula_Resource?SWKMTFSR=1"></iframe>`,
			wantVendor:   "Imperva",
			wantCautious: true,
		},
		{
			name:   "aws_waf_403_block",
			status: http.StatusForbidden,
			headers: map[string]string{
				"X-Amzn-RequestId":  "req-987654321",
				"X-Amzn-Waf-Action": "block",
				"Set-Cookie":        "aws-waf-token=tok; Path=/",
			},
			body:         `{"message":"Request blocked"}`,
			wantVendor:   "AWS WAF",
			wantCautious: true,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				for k, v := range tc.headers {
					w.Header().Set(k, v)
				}
				w.WriteHeader(tc.status)
				_, _ = w.Write([]byte(tc.body))
			}))
			defer srv.Close()

			cfg := config.DefaultScanConfig()
			cfg.Targets = []string{srv.URL}
			cfg.IncludeDomains = []string{"127.0.0.1", "localhost"}
			client, err := httpclient.New(cfg, scope.NewEngine(cfg), ratelimit.New(50, 50))
			if err != nil {
				t.Fatalf("httpclient.New failed: %v", err)
			}
			profiler := NewProfiler(client)
			profile, err := profiler.Profile(context.Background(), srv.URL)
			if err != nil {
				t.Fatalf("Profile failed: %v", err)
			}
			if profile.Vendor != tc.wantVendor {
				t.Fatalf("expected vendor %q, got %q (sigs=%v body=%v)", tc.wantVendor, profile.Vendor, profile.HeaderSignatures, profile.BodySignatures)
			}
			if tc.wantChallenge && !profile.ChallengePageDetected {
				t.Fatalf("expected ChallengePageDetected=true, got %+v", profile)
			}
			if tc.wantCautious && !profile.CautiousModeRecommended {
				t.Fatalf("expected CautiousModeRecommended=true, got %+v", profile)
			}

			limiter := ratelimit.New(20, 10)
			ApplyCautiousMode(limiter, profile, 20, 10)
		})
	}
}

func TestWildTargetCalibration_AIMDBackpressureAndRecovery(t *testing.T) {
	limiter := ratelimit.New(30, 15)
	ctrl := ratelimit.NewHostAIMDController(8, limiter)
	const host = "edge.example.test"

	initial := ctrl.EffectiveHostConcurrency(host, 8)
	if initial != 8 {
		t.Fatalf("expected initial effective concurrency 8, got %d", initial)
	}

	// Simulate hostile burst of HTTP 429 + high latency (>= aimdMinSamples=8).
	for i := 0; i < 10; i++ {
		ctrl.RecordOutcome(host, 1800*time.Millisecond, http.StatusTooManyRequests, false)
	}
	throttled, p95, errRate := ctrl.HostSnapshot(host)
	if throttled >= initial {
		t.Fatalf("expected AIMD to back off under 429 burst, got %d (initial=%d, p95=%s, err=%.2f)", throttled, initial, p95, errRate)
	}
	if throttled < 1 {
		t.Fatalf("effective concurrency dropped below floor: %d", throttled)
	}

	// Simulate recovery window of healthy fast responses (clears 32-item rolling window).
	for i := 0; i < 48; i++ {
		ctrl.RecordOutcome(host, 45*time.Millisecond, http.StatusOK, false)
	}
	recovered, _, _ := ctrl.HostSnapshot(host)
	if recovered <= throttled {
		t.Fatalf("expected AIMD to recover after healthy 200s (throttled=%d, recovered=%d)", throttled, recovered)
	}
}

func TestWildTargetCalibration_MalformedResponsesNoPanic(t *testing.T) {
	badUTF8 := string([]byte{0xff, 0xfe, 0xfd}) + `{"token":"abc123","ts":1700000000,"truncated":`
	oversizedHTML := "<html><body>" + strings.Repeat(`<div data-id="12345">ok</div>`, 1500) + "</body></html>"

	normBad := verification.NormalizeVolatileFields(badUTF8)
	if normBad == "" {
		t.Fatal("expected non-empty normalized output for malformed UTF-8 JSON")
	}
	normHTML := verification.NormalizeVolatileFields(oversizedHTML)
	if normHTML == "" {
		t.Fatal("expected non-empty normalized output for oversized HTML")
	}

	base := verification.ResponseSnapshot{
		StatusCode:  http.StatusOK,
		ContentType: "application/json",
		Body:        badUTF8,
	}
	probe := verification.ResponseSnapshot{
		StatusCode:  http.StatusNotFound,
		ContentType: "text/html",
		Body:        oversizedHTML,
	}
	_ = verification.CompareSemantic(base, probe)

	// Verify ObserveResponse tolerates empty/nil-like profile cleanly.
	var p models.WAFProfile
	ObserveResponse(&p, map[string]string{"cf-ray": "abc-IST", "server": "cloudflare"}, "Just a moment...", http.StatusForbidden)
	if p.Vendor != "Cloudflare" || !p.ChallengePageDetected {
		t.Fatalf("unexpected ObserveResponse profile: %+v", p)
	}
}
