package browserpool

import (
	"context"
	"github.com/akha-security/akca/engine/internal/verification"
	"os"
	"testing"
	"time"
)

func TestRegressionPersistentRenderExecutesCanary(t *testing.T) {
	if os.Getenv("AKCA_RUN_REAL_BROWSER_TESTS") != "1" {
		t.Skip("explicit real-browser opt-in required")
	}
	r := NewHeadlessRenderer()
	if !r.Available() {
		t.Skip("Chromium unavailable")
	}
	r.SetPersistent(true)
	defer r.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	dom, err := r.Render(ctx, "data:text/html,<script>document.documentElement.setAttribute('data-akca-xss','executed')</script>")
	if err != nil {
		t.Fatal(err)
	}
	if !verification.CheckDOMExecution(dom) {
		t.Fatalf("execution missing from actual browser DOM: %s", dom)
	}
}
