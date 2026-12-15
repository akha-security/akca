package browserpool

import (
	"context"
	"path/filepath"
	"strings"
	"testing"

	"github.com/akha-security/akca/engine/internal/crawler"
)

func TestCrawlerBrowserUsesHTTPFallbackAndBuildsInstrumentedSnapshot(t *testing.T) {
	var calls int
	browser := &CrawlerBrowser{
		renderer: &HeadlessRenderer{},
		do: func(_ context.Context, rawURL string) (string, error) {
			calls++
			return `<script>fetch("/api/private"); new WebSocket("wss://example.test/socket")</script>`, nil
		},
	}
	snapshot, err := browser.FetchInstrumented(context.Background(), "https://example.test/app")
	if err != nil {
		t.Fatal(err)
	}
	if calls != 1 {
		t.Fatalf("HTTP fallback calls = %d, want 1", calls)
	}
	if snapshot.DOM == "" || len(snapshot.NetworkCalls) == 0 {
		t.Fatalf("expected instrumented fallback snapshot, got %#v", snapshot)
	}
	foundAPI := false
	for _, endpoint := range snapshot.NetworkCalls {
		if strings.Contains(endpoint.URL, "/api/private") {
			foundAPI = true
			if endpoint.Source != crawler.SourceBrowserXHR {
				t.Fatalf("endpoint source = %q, want %q", endpoint.Source, crawler.SourceBrowserXHR)
			}
		}
	}
	if !foundAPI {
		t.Fatalf("fallback snapshot did not discover API endpoint: %#v", snapshot.NetworkCalls)
	}
}

func TestCrawlerBrowserUsesCDPWithoutDuplicateRenderAttempt(t *testing.T) {
	missingBinary := filepath.Join(t.TempDir(), "missing-chrome")
	renderer := &HeadlessRenderer{
		binary:     missingBinary,
		persistent: true,
	}
	if !renderer.usesCDP() {
		t.Fatal("expected persistent renderer to report usesCDP() == true")
	}

	var fallbackCalls int
	browser := &CrawlerBrowser{
		renderer: renderer,
		do: func(_ context.Context, rawURL string) (string, error) {
			fallbackCalls++
			return `<script>fetch("/api/recovered")</script>`, nil
		},
	}
	snapshot, err := browser.FetchInstrumented(context.Background(), "https://example.test/app")
	if err != nil {
		t.Fatal(err)
	}
	if fallbackCalls != 1 {
		t.Fatalf("HTTP fallback calls = %d, want 1", fallbackCalls)
	}
	if !strings.Contains(snapshot.DOM, "/api/recovered") {
		t.Fatalf("expected HTTP fallback DOM after failed CDP launch, got %q", snapshot.DOM)
	}
}

func TestPersistentRendererClearsDeadSessionOnFailure(t *testing.T) {
	renderer := &HeadlessRenderer{
		binary:     filepath.Join(t.TempDir(), "missing-chrome"),
		persistent: true,
		session: &browserSession{
			client:  &cdpClient{done: make(chan struct{}), events: make(chan cdpMessage), pending: map[int]chan cdpMessage{}},
			profile: t.TempDir(),
		},
	}
	if _, err := renderer.Capture(context.Background(), "https://example.test/"); err == nil {
		t.Fatal("expected broken persistent session capture to fail")
	}
	if renderer.session != nil {
		t.Fatal("expected failed persistent capture to clear broken session so later navigations can recover")
	}
}
