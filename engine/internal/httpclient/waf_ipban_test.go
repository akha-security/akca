package httpclient

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"sync/atomic"
	"testing"
	"time"

	"github.com/akha-security/akca/engine/internal/config"
	"github.com/akha-security/akca/engine/internal/ratelimit"
	"github.com/akha-security/akca/engine/internal/scope"
)

func TestActiveScanSingleWAF403DoesNotParkHostWhenBenignPageHealthy(t *testing.T) {
	var cleanHits atomic.Int32
	var payloadHits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.RawQuery != "" {
			payloadHits.Add(1)
			w.Header().Set("Server", "cloudflare")
			w.WriteHeader(http.StatusForbidden)
			_, _ = w.Write([]byte("Attention Required! Cloudflare Ray ID: 999999"))
			return
		}
		cleanHits.Add(1)
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("healthy home page"))
	}))
	defer srv.Close()

	cfg := config.DefaultScanConfig()
	cfg.IncludeDomains = []string{srv.URL}
	client, err := New(cfg, scope.NewEngine(cfg), ratelimit.New(1000, 1000))
	if err != nil {
		t.Fatal(err)
	}

	// Seed healthy baseline first.
	if _, err := client.Do(context.Background(), http.MethodGet, srv.URL+"/", nil, nil); err != nil {
		t.Fatal(err)
	}

	activeCtx := WithActiveScan(context.Background())
	started := time.Now()
	for i := 0; i < 10; i++ {
		rr, err := client.Do(activeCtx, http.MethodGet, srv.URL+"/?q=payload", nil, nil)
		if err != nil {
			t.Fatalf("active request %d failed: %v", i, err)
		}
		if !rr.Response.WAFBlocked {
			t.Fatalf("expected WAFBlocked=true on request %d", i)
		}
	}
	if elapsed := time.Since(started); elapsed > 3*time.Second {
		t.Fatalf("active WAF payload blocks stalled the scanner for %s", elapsed)
	}
	if client.HostUnderPressure(srv.URL) {
		t.Fatal("host must not be marked under IP ban when clean page returns 200")
	}
	if payloadHits.Load() != 10 {
		t.Fatalf("payloadHits = %d, want 10", payloadHits.Load())
	}
	if cleanHits.Load() < 2 {
		t.Fatalf("expected clean ban-check probe to run, cleanHits = %d", cleanHits.Load())
	}
}

func TestActiveScanConfirmedIPBanOpensCircuitAndRecovers(t *testing.T) {
	var banned atomic.Bool
	banned.Store(true)
	var cleanChecks atomic.Int32

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.RawQuery == "" {
			cleanChecks.Add(1)
		}
		if banned.Load() {
			w.Header().Set("Server", "cloudflare")
			w.WriteHeader(http.StatusForbidden)
			_, _ = w.Write([]byte("Attention Required! Cloudflare Ray ID: ban123"))
			return
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("recovered"))
	}))
	defer srv.Close()

	cfg := config.DefaultScanConfig()
	cfg.IncludeDomains = []string{srv.URL}
	limiter := ratelimit.New(1000, 1000)
	client, err := New(cfg, scope.NewEngine(cfg), limiter)
	if err != nil {
		t.Fatal(err)
	}

	activeCtx := WithActiveScan(context.Background())
	for i := 0; i < 5; i++ {
		if _, err := client.Do(activeCtx, http.MethodGet, srv.URL+"/?q=sqli", nil, nil); err != nil {
			t.Fatalf("probe %d failed: %v", i, err)
		}
	}

	if !client.HostUnderPressure(srv.URL) {
		t.Fatal("expected real IP ban to open host circuit")
	}
	u, _ := url.Parse(srv.URL)
	if !client.isIPBanned(originKey(u)) {
		t.Fatal("expected ipBanned flag to be set")
	}

	// Lift the ban and shorten the remaining wait so the test verifies recovery quickly.
	banned.Store(false)
	client.blockMu.Lock()
	client.blockedUntil[originKey(u)] = time.Now().Add(30 * time.Millisecond)
	client.blockMu.Unlock()

	rr, err := client.Do(activeCtx, http.MethodGet, srv.URL+"/?q=after", nil, nil)
	if err != nil {
		t.Fatalf("post-recovery request failed: %v", err)
	}
	if rr.Response.StatusCode != http.StatusOK {
		t.Fatalf("status = %d, want 200", rr.Response.StatusCode)
	}
	if client.HostUnderPressure(srv.URL) || client.isIPBanned(originKey(u)) {
		t.Fatal("expected host circuit and ipBanned flag to clear after recovery")
	}
	_, _, wafMult := limiter.Rates()
	if wafMult != 1.0 {
		t.Fatalf("expected WAF multiplier reset to 1.0, got %v", wafMult)
	}
	if cleanChecks.Load() < 2 {
		t.Fatalf("expected clean ban checks during detection and recovery, got %d", cleanChecks.Load())
	}
}
