package httpclient

import (
	"context"
	"github.com/akha-security/akca/engine/internal/config"
	"github.com/akha-security/akca/engine/internal/scope"
	"net/http"
	"testing"
)

func TestRecoveryProbeRespectsScopeAndPhysicalBudget(t *testing.T) {
	cfg := config.DefaultScanConfig()
	cfg.IncludeDomains = []string{"a.test"}
	cfg.ExcludedPaths = []string{"/"}
	cfg.RequestBudget = 1
	hits := 0
	cfg.TestRoundTripper = fidelityTransport(func(r *http.Request) (*http.Response, error) { hits++; return fidelityResponse(r, 200, "ok"), nil })
	c, err := New(cfg, scope.NewEngine(cfg), nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err = c.probeHostClean(context.Background(), "https://a.test/"); err == nil || hits != 0 {
		t.Fatal("excluded probe sent")
	}
	if _, _, err = c.probeHostClean(context.Background(), "https://a.test/allowed"); err != nil {
		t.Fatal(err)
	}
	if _, _, err = c.probeHostClean(context.Background(), "https://a.test/allowed"); err == nil {
		t.Fatal("probe exceeded budget")
	}
	if hits != 1 || c.TotalRequests() != 1 {
		t.Fatalf("hits=%d counted=%d", hits, c.TotalRequests())
	}
}
