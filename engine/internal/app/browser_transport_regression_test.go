package app

import (
	"fmt"
	"github.com/akha-security/akca/engine/internal/config"
	"github.com/akha-security/akca/engine/internal/session"
	"net/http"
	"testing"
)

type isolatedFixtureTransport struct{}

func (isolatedFixtureTransport) RoundTrip(*http.Request) (*http.Response, error) {
	return nil, fmt.Errorf("fixture-only transport")
}

func TestMockHTTPTransportDoesNotEnableRealModuleBrowser(t *testing.T) {
	cfg := config.DefaultScanConfig()
	cfg.EnableBrowserWorkerPool = true
	cfg.TestRoundTripper = isolatedFixtureTransport{}
	e := &Engine{session: session.NewScanSession(cfg)}
	if opts := e.moduleRunnerOpts(); len(opts) != 0 {
		t.Fatalf("custom HTTP transport got %d real-network module options without a browser bridge", len(opts))
	}
}
