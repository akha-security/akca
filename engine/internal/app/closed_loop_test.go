package app

import (
	"context"
	"io"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/akha-security/akca/engine/internal/config"
	"github.com/akha-security/akca/engine/internal/events"
	"github.com/akha-security/akca/engine/internal/httpclient"
	"github.com/akha-security/akca/engine/internal/ratelimit"
	"github.com/akha-security/akca/engine/internal/scope"
	"github.com/akha-security/akca/engine/internal/session"
	"github.com/akha-security/akca/engine/internal/storage"
	"github.com/akha-security/akca/engine/internal/verification"
)

func TestClosedLoopDeepeningScansOnlyNewlyUnlockedEndpoint(t *testing.T) {
	db, err := storage.Open(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if err := db.Migrate(); err != nil {
		t.Fatal(err)
	}

	cfg := config.DefaultScanConfig()
	cfg.ScanID = "closed-loop-scan"
	cfg.Targets = []string{"https://example.test"}
	cfg.IncludeDomains = []string{"example.test"}
	cfg.AllowedVulnerabilityClasses = []string{"xss"}
	cfg.EnableOAST = false
	cfg.EnableHeadlessCrawler = false
	cfg.RequestBudget = 0
	cfg.GlobalRateLimit, cfg.PerHostRateLimit = 10000, 10000
	if err := db.EnsureScan(cfg.ScanID); err != nil {
		t.Fatal(err)
	}

	var mu sync.Mutex
	hits := map[string]int{}
	cfg.TestRoundTripper = php2ShellTransportFunc(func(req *http.Request) (*http.Response, error) {
		mu.Lock()
		hits[req.URL.Path]++
		mu.Unlock()
		return &http.Response{
			StatusCode: 200,
			Header:     http.Header{"Content-Type": []string{"text/html"}},
			Body:       io.NopCloser(strings.NewReader("<html><body>ok</body></html>")),
			Request:    req,
		}, nil
	})
	sc := scope.NewEngine(cfg)
	client, err := httpclient.New(cfg, sc, ratelimit.New(10000, 10000))
	if err != nil {
		t.Fatal(err)
	}
	batcher := events.NewBatcher(noopWriter{}, 100, time.Hour)
	defer batcher.Close()
	e := &Engine{
		db: db, session: session.NewScanSession(cfg), client: client, scope: sc,
		verifier: verification.NewEngine(db, nil), batcher: batcher,
	}

	// Initial endpoint assessed in priority stage.
	_ = db.SaveDiscoveredEndpoint(cfg.ScanID, map[string]interface{}{
		"url": "https://example.test/initial?q=1", "method": "GET", "source": "crawler",
		"request_template": map[string]interface{}{
			"method": "GET", "url": "https://example.test/initial?q=1",
			"response_status": 200, "response_headers": map[string]string{"Content-Type": "text/html"},
			"response_body": "<html>initial</html>",
		},
	})
	if err := e.runVulnModulesStage(context.Background(), "priority"); err != nil {
		t.Fatal(err)
	}
	mu.Lock()
	initialCount := hits["/initial"]
	mu.Unlock()
	if initialCount == 0 {
		t.Fatal("expected initial endpoint to be scanned in priority stage")
	}

	// Simulate bypass403 unlocking a previously blocked endpoint.
	_ = db.SaveDiscoveredEndpoint(cfg.ScanID, map[string]interface{}{
		"url": "https://example.test/admin/search/?q=1", "method": "GET", "source": "bypass403_unlocked",
		"confidence": 0.98,
		"request_template": map[string]interface{}{
			"method": "GET", "url": "https://example.test/admin/search/?q=1",
			"response_status": 200, "response_headers": map[string]string{"Content-Type": "text/html"},
			"response_body": "<html>unlocked admin search</html>",
		},
	})

	e.runClosedLoopDeepening(context.Background(), 1)
	defer e.moduleRunner.Close()

	mu.Lock()
	defer mu.Unlock()
	if hits["/initial"] != initialCount {
		t.Fatalf("already-assessed /initial should not be re-scanned in deepening pass: before=%d after=%d", initialCount, hits["/initial"])
	}
	if hits["/admin/search/"] == 0 {
		t.Fatal("expected newly unlocked /admin/search/ endpoint to be scanned by closed-loop deepening")
	}
}
