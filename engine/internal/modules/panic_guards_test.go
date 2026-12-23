package modules

import (
	"context"
	"testing"

	"github.com/akha-security/akca/engine/internal/config"
	"github.com/akha-security/akca/engine/internal/httpclient"
)

func TestPanicGuardsEmptyAndNilInputs(t *testing.T) {
	if got := stableResponseClass(nil); got != "" {
		t.Fatalf("expected empty class for nil responses, got %q", got)
	}
	if got := stableResponseClass([]httpclient.RequestResponse{}); got != "" {
		t.Fatalf("expected empty class for empty responses, got %q", got)
	}

	cfg := config.DefaultScanConfig()
	cfg.JWTExpiredTokens = []string{"", "singlepart", "a.b", "not..a..jwt", "eyJhbGciOiJub25lIn0.e30."}
	if got := capturedExpiredJWT(cfg); got != "" {
		t.Fatalf("expected empty expired JWT for malformed tokens, got %q", got)
	}

	r := &Runner{cfg: cfg, scope: nil}
	_ = r.runAutoOwnershipProof(context.Background(), ScanTarget{
		EndpointURL: "https://example.test/api/orders/123",
		Method:      "GET",
	}, "idor", "idor-auto", false)
}
