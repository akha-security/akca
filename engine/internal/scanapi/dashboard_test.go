package scanapi

import (
	"encoding/json"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
)

func TestLocalDashboard_LoopbackOnlyAndEndpoints(t *testing.T) {
	if _, err := StartLocalDashboard("0.0.0.0:0", nil, nil); err == nil {
		t.Fatal("expected non-loopback bind address to be rejected")
	}

	var stopped atomic.Bool
	d, err := StartLocalDashboard("127.0.0.1:0", func() LiveDashboardSnapshot {
		return LiveDashboardSnapshot{
			ScanID:          "scan-live-1",
			Target:          "https://app.example.test",
			Status:          "running",
			Phase:           "SQL Injection",
			ProgressPercent: 42,
			Requests:        120,
			Endpoints:       18,
			TotalFindings:   2,
			BySeverity:      map[string]int{"critical": 1, "high": 1},
		}
	}, func() {
		stopped.Store(true)
	})
	if err != nil {
		t.Fatalf("StartLocalDashboard failed: %v", err)
	}
	defer d.Close()

	base := "http://" + d.Addr()
	resp, err := http.Get(base + "/")
	if err != nil {
		t.Fatalf("GET / failed: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK || !strings.Contains(resp.Header.Get("Content-Type"), "text/html") {
		t.Fatalf("unexpected GET / response: status=%d ct=%s", resp.StatusCode, resp.Header.Get("Content-Type"))
	}

	liveResp, err := http.Get(base + "/api/live")
	if err != nil {
		t.Fatalf("GET /api/live failed: %v", err)
	}
	defer liveResp.Body.Close()
	var snap LiveDashboardSnapshot
	if err := json.NewDecoder(liveResp.Body).Decode(&snap); err != nil {
		t.Fatalf("decode /api/live failed: %v", err)
	}
	if snap.ScanID != "scan-live-1" || snap.ProgressPercent != 42 || snap.BySeverity["critical"] != 1 {
		t.Fatalf("unexpected live snapshot: %+v", snap)
	}

	// Non-loopback Host header (DNS rebinding) must be rejected.
	rebindReq, _ := http.NewRequest(http.MethodGet, base+"/api/live", nil)
	rebindReq.Host = "evil.example:8787"
	rebindResp, err := http.DefaultClient.Do(rebindReq)
	if err != nil {
		t.Fatalf("DNS rebinding check failed: %v", err)
	}
	rebindResp.Body.Close()
	if rebindResp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 for non-loopback Host header, got %d", rebindResp.StatusCode)
	}

	// POST /api/stop without custom header must be rejected.
	noHdrResp, err := http.Post(base+"/api/stop", "application/json", nil)
	if err != nil {
		t.Fatalf("POST /api/stop (no header) failed: %v", err)
	}
	noHdrResp.Body.Close()
	if noHdrResp.StatusCode != http.StatusForbidden || stopped.Load() {
		t.Fatalf("expected 403 and no stop without X-AKCA-Dashboard header, got %d", noHdrResp.StatusCode)
	}

	// Cross-origin POST /api/stop must be rejected even with header.
	crossReq, _ := http.NewRequest(http.MethodPost, base+"/api/stop", nil)
	crossReq.Header.Set("X-AKCA-Dashboard", "1")
	crossReq.Header.Set("Origin", "https://evil.example")
	crossResp, err := http.DefaultClient.Do(crossReq)
	if err != nil {
		t.Fatalf("cross-origin POST /api/stop failed: %v", err)
	}
	crossResp.Body.Close()
	if crossResp.StatusCode != http.StatusForbidden || stopped.Load() {
		t.Fatalf("expected 403 and no stop for cross-origin request, got %d", crossResp.StatusCode)
	}

	// Valid loopback POST /api/stop with X-AKCA-Dashboard header succeeds.
	stopReq, _ := http.NewRequest(http.MethodPost, base+"/api/stop", nil)
	stopReq.Header.Set("X-AKCA-Dashboard", "1")
	stopResp, err := http.DefaultClient.Do(stopReq)
	if err != nil {
		t.Fatalf("POST /api/stop failed: %v", err)
	}
	stopResp.Body.Close()
	if stopResp.StatusCode != http.StatusOK || !stopped.Load() {
		t.Fatalf("expected 200 and onStop callback to fire, got status=%d stopped=%v", stopResp.StatusCode, stopped.Load())
	}
}
