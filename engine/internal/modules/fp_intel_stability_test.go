package modules

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/akha-security/akca/engine/internal/config"
	"github.com/akha-security/akca/engine/internal/httpclient"
	"github.com/akha-security/akca/engine/internal/payloadgen"
	"github.com/akha-security/akca/engine/internal/ratelimit"
	"github.com/akha-security/akca/engine/internal/scope"
	"github.com/akha-security/akca/engine/internal/verification"
)

func TestAdaptiveFPLearningRecordsFalsePositivesAndFeedsCandidate(t *testing.T) {
	cfg := config.DefaultScanConfig()
	r := NewRunner("scan-fp", nil, nil, nil, verification.NewEngine(nil, nil), nil, nil, cfg)
	target := ScanTarget{EndpointURL: "https://example.test/search", Method: "GET", Parameter: "q", Location: "query"}

	r.recordVerificationOutcome(target, "sqli", "error_based", verification.Result{
		Suppressed:       true,
		DowngradeReasons: []verification.DowngradeReason{verification.ReasonHoneypotParameter},
	})
	r.recordVerificationOutcome(target, "sqli", "boolean_pair_confirmed", verification.Result{
		Suppressed:       true,
		DowngradeReasons: []verification.DowngradeReason{verification.ReasonNegativeControlHit},
	})
	if rate := r.liveFPRate(target.EndpointURL, "sqli"); rate != 1.0 {
		t.Fatalf("expected live FP rate 1.0 after suppressed FPs, got %v", rate)
	}

	r.recordLiveFPOutcome(target.EndpointURL, "sqli", "worked")
	if rate := r.liveFPRate(target.EndpointURL, "sqli"); rate <= 0.5 || rate >= 1.0 {
		t.Fatalf("expected live FP rate between 0.5 and 1.0 after 2 FP + 1 worked, got %v", rate)
	}
}

func TestHoneypotWiringSuppressesBlindEchoDifferentialFinding(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		q := req.URL.Query().Get("q")
		w.Header().Set("Content-Type", "application/json")
		_, _ = fmt.Fprintf(w, `{"timestamp":"2026-12-21T10:00:%02dZ","echo":%q,"status":"ok"}`, time.Now().Second(), q)
	}))
	defer srv.Close()

	cfg := config.DefaultScanConfig()
	cfg.IncludeDomains = []string{"127.0.0.1"}
	sc := scope.NewEngine(cfg)
	client, err := httpclient.New(cfg, sc, ratelimit.New(1000, 1000))
	if err != nil {
		t.Fatal(err)
	}
	v := verification.NewEngine(nil, nil)
	r := NewRunner("scan-hp", client, sc, nil, v, nil, nil, cfg)

	target := ScanTarget{EndpointURL: srv.URL + "/echo", Method: "GET", Parameter: "q", Location: "query"}
	payload := payloadgen.Payload{Value: "probe-value-1234", VulnClass: "sqli", ExpectedSignal: "error_based"}
	base := httpclient.RequestResponse{Response: httpclient.ResponseRecord{StatusCode: 200, Body: `{"echo":"base","status":"ok"}`}}
	probe := httpclient.RequestResponse{Response: httpclient.ResponseRecord{StatusCode: 200, Body: `{"echo":"probe-value-1234","status":"ok"}`}}

	cand := r.buildCandidate(context.Background(), "sqli", target, payload, base, probe, "error_based")
	if len(cand.HoneypotCanaries) < 2 || len(cand.HoneypotBodies) < 2 {
		t.Fatalf("expected honeypot probes to be populated, got %+v", cand.HoneypotCanaries)
	}
	res := v.Verify(cand)
	if !res.Suppressed {
		t.Fatalf("expected honeypot echo candidate to be suppressed, got %+v", res)
	}
	foundReason := false
	for _, reason := range res.DowngradeReasons {
		if reason == verification.ReasonHoneypotParameter {
			foundReason = true
		}
	}
	if !foundReason {
		t.Fatalf("expected ReasonHoneypotParameter in %+v", res.DowngradeReasons)
	}
}

func TestOriginSoft404OracleSuppressesSPACatchAllExposure(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		_, _ = fmt.Fprintf(w, `<!doctype html><html><body><div id="spa" data-route="%s">Loading SPA</div></body></html>`, req.URL.Path)
	}))
	defer srv.Close()

	cfg := config.DefaultScanConfig()
	cfg.IncludeDomains = []string{"127.0.0.1"}
	sc := scope.NewEngine(cfg)
	client, err := httpclient.New(cfg, sc, ratelimit.New(1000, 1000))
	if err != nil {
		t.Fatal(err)
	}
	v := verification.NewEngine(nil, nil)
	r := NewRunner("scan-soft404", client, sc, nil, v, nil, nil, cfg)

	target := ScanTarget{EndpointURL: srv.URL + "/.env", Method: "GET"}
	payload := payloadgen.Payload{Value: "/.env", VulnClass: "sensitive_file_discovery"}
	base := httpclient.RequestResponse{Response: httpclient.ResponseRecord{StatusCode: 404, Body: "not found"}}
	probe := httpclient.RequestResponse{Response: httpclient.ResponseRecord{
		StatusCode: 200,
		Headers:    map[string]string{"Content-Type": "text/html"},
		Body:       `<!doctype html><html><body><div id="spa" data-route="/.env">Loading SPA</div></body></html>`,
	}}

	cand := r.buildCandidate(context.Background(), "sensitive_file_discovery", target, payload, base, probe, "env_exposed")
	if cand.OriginSoft404 == nil {
		t.Fatal("expected catch-all SPA soft-404 template to be attached")
	}
	res := v.Verify(cand)
	if !res.Suppressed {
		t.Fatalf("expected SPA catch-all exposure candidate to be suppressed, got %+v", res)
	}
	foundReason := false
	for _, reason := range res.DowngradeReasons {
		if reason == verification.ReasonSoft404 {
			foundReason = true
		}
	}
	if !foundReason {
		t.Fatalf("expected ReasonSoft404 in %+v", res.DowngradeReasons)
	}
}

func TestBoundedBaselineAndSecretCachesPreventUnboundedGrowth(t *testing.T) {
	r := NewRunner("scan-cache", nil, nil, nil, nil, nil, nil, config.DefaultScanConfig())

	for i := 0; i < maxBaselineCacheEntries+120; i++ {
		r.cacheBaseline(fmt.Sprintf("k-%d", i), httpclient.RequestResponse{
			Response: httpclient.ResponseRecord{StatusCode: 200, Body: "small body"},
		})
	}
	r.baselineMu.Lock()
	bLen := len(r.baselineCache)
	r.baselineMu.Unlock()
	if bLen > maxBaselineCacheEntries {
		t.Fatalf("baseline cache exceeded cap: got %d > %d", bLen, maxBaselineCacheEntries)
	}

	r.cacheBaseline("huge", httpclient.RequestResponse{
		Response: httpclient.ResponseRecord{StatusCode: 200, Body: strings.Repeat("A", maxBaselineCacheBytes+10)},
	})
	r.baselineMu.Lock()
	_, pinned := r.baselineCache["huge"]
	r.baselineMu.Unlock()
	if pinned {
		t.Fatal("oversized response body must not be pinned in baselineCache")
	}

	for i := 0; i < maxSecretScanEntries+100; i++ {
		_ = r.cachedSecretMatches(fmt.Sprintf("content-%d", i))
	}
	r.secretScanMu.Lock()
	sLen := len(r.secretScanCache)
	r.secretScanMu.Unlock()
	if sLen > maxSecretScanEntries {
		t.Fatalf("secret scan cache exceeded cap: got %d > %d", sLen, maxSecretScanEntries)
	}
}

func TestHostHealthCircuitBreakerTracksAndResets(t *testing.T) {
	r := NewRunner("scan-health", nil, nil, nil, nil, nil, nil, config.DefaultScanConfig())
	targetURL := "https://flaky.example.test/api"

	for i := 0; i < 5; i++ {
		r.recordHostProbeHealth(targetURL, httpclient.RequestResponse{}, errors.New("connection reset"))
	}
	r.healthMu.Lock()
	st := r.hostHealth["flaky.example.test"]
	r.healthMu.Unlock()
	if st == nil || st.consecutiveFailures != 5 {
		t.Fatalf("expected 5 consecutive failures, got %+v", st)
	}

	r.recordHostProbeHealth(targetURL, httpclient.RequestResponse{
		Response: httpclient.ResponseRecord{StatusCode: 200},
	}, nil)
	r.healthMu.Lock()
	st = r.hostHealth["flaky.example.test"]
	r.healthMu.Unlock()
	if st == nil || st.consecutiveFailures != 0 || st.cooldownCount != 0 {
		t.Fatalf("expected healthy response to reset failure counters, got %+v", st)
	}

	// Non-transport errors (budget exhausted, context.Canceled, scope) must NOT increment failure counters
	r.recordHostProbeHealth(targetURL, httpclient.RequestResponse{}, errors.New("global request budget exhausted after 100 requests"))
	r.recordHostProbeHealth(targetURL, httpclient.RequestResponse{}, context.Canceled)
	r.recordHostProbeHealth(targetURL, httpclient.RequestResponse{}, errors.New("url out of scope"))
	r.healthMu.Lock()
	st = r.hostHealth["flaky.example.test"]
	r.healthMu.Unlock()
	if st != nil && st.consecutiveFailures != 0 {
		t.Fatalf("non-transport errors must not increment host failure counter, got %+v", st)
	}
}

func TestSQLiBaselineSingleFlightUnblocksWaitersOnFailure(t *testing.T) {
	r := NewRunner("scan-sqli-sf", nil, nil, nil, nil, nil, nil, config.DefaultScanConfig())
	target := ScanTarget{EndpointURL: "https://example.test/items?id=1", Method: "GET", Parameter: "id", Location: "query"}

	var wg sync.WaitGroup
	for i := 0; i < 6; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
			defer cancel()
			_, _, ok, _ := r.stableSQLiBaselineAndTiming(ctx, target)
			if ok {
				t.Errorf("expected nil-client baseline to fail cleanly")
			}
		}()
	}
	done := make(chan struct{})
	go func() {
		wg.Wait()
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("single-flight SQLi baseline waiters deadlocked")
	}
}
