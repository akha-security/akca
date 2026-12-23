package crawler

import (
	"context"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"testing"

	"github.com/akha-security/akca/engine/internal/config"
	"github.com/akha-security/akca/engine/internal/httpclient"
	"github.com/akha-security/akca/engine/internal/scope"
	"github.com/akha-security/akca/engine/internal/storage"
)

type explosionHTTPClient struct {
	mu        sync.Mutex
	responses map[string]httpclient.ResponseRecord
	fallback  func(rawURL string) httpclient.ResponseRecord
	requests  []string
}

func (c *explosionHTTPClient) Do(_ context.Context, method, rawURL string, _ []byte, _ map[string]string) (httpclient.RequestResponse, error) {
	c.mu.Lock()
	c.requests = append(c.requests, method+" "+rawURL)
	resp, ok := c.responses[rawURL]
	c.mu.Unlock()
	if !ok && c.fallback != nil {
		resp = c.fallback(rawURL)
		ok = true
	}
	if !ok {
		resp = httpclient.ResponseRecord{
			FinalURL:   rawURL,
			StatusCode: http.StatusNotFound,
			Headers:    map[string]string{"Content-Type": "text/plain"},
			Body:       "not found",
		}
	}
	if resp.FinalURL == "" {
		resp.FinalURL = rawURL
	}
	return httpclient.RequestResponse{
		Request:  httpclient.RequestRecord{Method: method, URL: rawURL},
		Response: resp,
	}, nil
}

func (c *explosionHTTPClient) RequestCount() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return len(c.requests)
}

func (c *explosionHTTPClient) RequestedURLs() []string {
	c.mu.Lock()
	defer c.mu.Unlock()
	out := make([]string, len(c.requests))
	copy(out, c.requests)
	return out
}

type countingInstrumentedBrowser struct {
	mu          sync.Mutex
	rendered    []string
	snapshotFor func(rawURL string) BrowserSnapshot
}

func (b *countingInstrumentedBrowser) Fetch(_ context.Context, rawURL string) (string, []DiscoveredEndpoint, error) {
	b.mu.Lock()
	b.rendered = append(b.rendered, rawURL)
	b.mu.Unlock()
	return "<html></html>", nil, nil
}

func (b *countingInstrumentedBrowser) FetchInstrumented(_ context.Context, rawURL string) (BrowserSnapshot, error) {
	b.mu.Lock()
	b.rendered = append(b.rendered, rawURL)
	b.mu.Unlock()
	if b.snapshotFor != nil {
		return b.snapshotFor(rawURL), nil
	}
	return BrowserSnapshot{URL: rawURL, DocumentStatus: http.StatusOK, DOM: "<html><body>rendered</body></html>"}, nil
}

func (b *countingInstrumentedBrowser) RenderedURLs() []string {
	b.mu.Lock()
	defer b.mu.Unlock()
	out := make([]string, len(b.rendered))
	copy(out, b.rendered)
	return out
}

func newTestCrawlerHarness(t *testing.T, target string, client HTTPDoer, enableBrowser bool, maxPages, reqBudget int) (*Crawler, *storage.DB) {
	t.Helper()
	db, err := storage.Open(t.TempDir() + "/explosion.db")
	if err != nil {
		t.Fatalf("storage.Open: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })
	if err := db.Migrate(); err != nil {
		t.Fatalf("db.Migrate: %v", err)
	}

	cfg := config.DefaultScanConfig()
	cfg.Targets = []string{target}
	cfg.EnableHeadlessCrawler = enableBrowser
	cfg.MaxPages = maxPages
	cfg.CrawlerRequestBudget = reqBudget
	scopeEngine := scope.NewEngine(cfg)
	c := New("scan-explosion-test", cfg, client, scopeEngine, db, nil)
	return c, db
}

func TestJSAndJSONResponsesNeverTriggerHTMLOrBrowserRendering(t *testing.T) {
	base := "https://example.test"
	client := &explosionHTTPClient{
		responses: map[string]httpclient.ResponseRecord{
			base + "/": {
				StatusCode: http.StatusOK,
				Headers:    map[string]string{"Content-Type": "text/html; charset=utf-8"},
				Body:       `<html><body><a href="/app.js">js</a><a href="/data.json">json</a></body></html>`,
			},
			base + "/app.js": {
				StatusCode: http.StatusOK,
				Headers:    map[string]string{"Content-Type": "text/javascript; charset=utf-8"},
				Body:       `var tpl = "<html><div id=\"root\"></div><a href=\"/phantom-from-js\">x</a></html>";`,
			},
			base + "/data.json": {
				StatusCode: http.StatusOK,
				Headers:    map[string]string{"Content-Type": "application/json"},
				Body:       `{"html":"<html><div id=\"root\"></div><a href=\"/phantom-from-json\">x</a></html>"}`,
			},
		},
	}

	c, _ := newTestCrawlerHarness(t, base+"/", client, true, 25, 40)
	browser := &countingInstrumentedBrowser{}
	c.SetBrowser(browser)

	if err := c.Crawl(context.Background(), []string{base + "/"}); err != nil {
		t.Fatalf("Crawl failed: %v", err)
	}

	for _, rendered := range browser.RenderedURLs() {
		if rendered == base+"/app.js" || rendered == base+"/data.json" {
			t.Fatalf("browser must never render JS or JSON responses, rendered: %s", rendered)
		}
	}
	for _, req := range client.RequestedURLs() {
		if strings.Contains(req, "phantom-from-js") || strings.Contains(req, "phantom-from-json") {
			t.Fatalf("phantom HTML link extracted from non-HTML response was requested: %s", req)
		}
	}
}

func TestSoft404AndRelativeAssetLoopStopsCold(t *testing.T) {
	base := "https://example.test"
	soft404Body := `<!doctype html><html><head><title>App Shell</title></head><body><div id="app">Catch-all shell</div><a href="sub/page">again</a><script src="assets/app.js"></script></body></html>`
	client := &explosionHTTPClient{
		responses: map[string]httpclient.ResponseRecord{
			base + "/": {
				StatusCode: http.StatusOK,
				Headers:    map[string]string{"Content-Type": "text/html"},
				Body:       `<!doctype html><html><head><title>Home</title></head><body><h1>Home</h1><a href="sub/page">start</a><script src="assets/app.js"></script></body></html>`,
			},
			base + "/robots.txt":  {StatusCode: http.StatusNotFound},
			base + "/sitemap.xml": {StatusCode: http.StatusNotFound},
		},
		fallback: func(rawURL string) httpclient.ResponseRecord {
			if strings.Contains(rawURL, "/openapi") || strings.Contains(rawURL, "/swagger") || strings.Contains(rawURL, "/graphql") || strings.Contains(rawURL, "/api-docs") || strings.Contains(rawURL, "/.well-known") {
				return httpclient.ResponseRecord{StatusCode: http.StatusNotFound}
			}
			return httpclient.ResponseRecord{
				StatusCode: http.StatusOK,
				Headers:    map[string]string{"Content-Type": "text/html"},
				Body:       soft404Body,
			}
		},
	}

	c, _ := newTestCrawlerHarness(t, base+"/", client, false, 100, 100)
	if err := c.Crawl(context.Background(), []string{base + "/"}); err != nil {
		t.Fatalf("Crawl failed: %v", err)
	}

	pages, _, _ := c.Stats()
	if pages > 25 {
		t.Fatalf("soft-404 crawl did not stop early: pages=%d requests=%v", pages, client.RequestedURLs())
	}
	for _, req := range client.RequestedURLs() {
		if strings.Contains(req, "/sub/sub/sub") || strings.Contains(req, "/assets/assets") {
			t.Fatalf("relative path explosion loop escaped soft-404 guard: %s", req)
		}
	}
}

func TestPathClusteringAndQueryCombinationCapBoundSmallSite(t *testing.T) {
	base := "https://example.test"
	var indexLinks strings.Builder
	indexLinks.WriteString("<html><body>")
	for i := 1; i <= 60; i++ {
		indexLinks.WriteString(fmt.Sprintf(`<a href="/products/%d">p%d</a>`, i, i))
		indexLinks.WriteString(fmt.Sprintf(`<a href="/blog/post-%d">b%d</a>`, i, i))
	}
	for i := 1; i <= 80; i++ {
		indexLinks.WriteString(fmt.Sprintf(`<a href="/search?q=term-%d&amp;sort=asc&amp;utm_source=test">s%d</a>`, i, i))
	}
	indexLinks.WriteString("</body></html>")

	responses := map[string]httpclient.ResponseRecord{
		base + "/": {
			StatusCode: http.StatusOK,
			Headers:    map[string]string{"Content-Type": "text/html"},
			Body:       indexLinks.String(),
		},
		base + "/robots.txt":  {StatusCode: http.StatusNotFound},
		base + "/sitemap.xml": {StatusCode: http.StatusNotFound},
	}
	client := &explosionHTTPClient{
		responses: responses,
		fallback: func(rawURL string) httpclient.ResponseRecord {
			if strings.HasPrefix(rawURL, base+"/products/") || strings.HasPrefix(rawURL, base+"/blog/") || strings.HasPrefix(rawURL, base+"/search") {
				return httpclient.ResponseRecord{
					StatusCode: http.StatusOK,
					Headers:    map[string]string{"Content-Type": "text/html"},
					Body:       fmt.Sprintf("<html><body><h1>%s</h1></body></html>", rawURL),
				}
			}
			return httpclient.ResponseRecord{StatusCode: http.StatusNotFound}
		},
	}

	c, _ := newTestCrawlerHarness(t, base+"/", client, false, 500, 500)
	if err := c.Crawl(context.Background(), []string{base + "/"}); err != nil {
		t.Fatalf("Crawl failed: %v", err)
	}

	var productsReqs, blogReqs, searchReqs int
	for _, entry := range client.RequestedURLs() {
		rawURL := strings.TrimPrefix(entry, "GET ")
		u, err := url.Parse(rawURL)
		if err != nil {
			continue
		}
		switch {
		case strings.HasPrefix(u.Path, "/products/"):
			productsReqs++
		case strings.HasPrefix(u.Path, "/blog/"):
			blogReqs++
		case u.Path == "/search":
			searchReqs++
		}
	}
	if productsReqs > maxPathPatternVariants {
		t.Fatalf("expected /products/:id variants <= %d, got %d", maxPathPatternVariants, productsReqs)
	}
	if blogReqs > maxSiblingLeavesPerPrefix {
		t.Fatalf("expected /blog/* sibling variants <= %d, got %d", maxSiblingLeavesPerPrefix, blogReqs)
	}
	if searchReqs > maxPathQueryVariants {
		t.Fatalf("expected /search query variants <= %d, got %d", maxPathQueryVariants, searchReqs)
	}
}

func TestPhantomHTMLExtractionEliminated(t *testing.T) {
	rawHTML := `<!doctype html>
<html>
<head>
  <link rel="preconnect" href="https://cdn.test">
  <link rel="dns-prefetch" href="https://fonts.test">
</head>
<body>
  <p>Plain prose with foo/bar/baz, application/json, and 2026/04/17 date text.</p>
  <div data-target="#modal" data-action="click->nav#toggle" data-url="https://app.test/real-api"></div>
  <select>
    <option value="tr/istanbul">Istanbul</option>
    <option value="/real-page">Page</option>
  </select>
  <img srcset="/img/1.jpg 1x, /img/2.jpg 2x">
</body>
</html>`

	eps := ExtractFromHTML("https://app.test/", rawHTML)
	seen := make(map[string]bool, len(eps))
	for _, ep := range eps {
		seen[ep.URL] = true
	}

	for _, phantom := range []string{
		"https://app.test/foo/bar/baz",
		"https://app.test/application/json",
		"https://app.test/2026/04/17",
		"https://app.test/#modal",
		"https://app.test/tr/istanbul",
		"https://cdn.test",
		"https://fonts.test",
		"https://app.test/img/2.jpg",
	} {
		if seen[phantom] {
			t.Fatalf("phantom URL %q should not have been extracted; got=%v", phantom, seen)
		}
	}
	for _, realURL := range []string{
		"https://app.test/real-api",
		"https://app.test/real-page",
	} {
		if !seen[realURL] {
			t.Fatalf("expected real URL %q to be extracted; got=%v", realURL, seen)
		}
	}

	robotsEps := ExtractFromRobots("https://app.test/robots.txt", "User-agent: *\nDisallow: /admin/* # comment\n")
	if len(robotsEps) != 1 || robotsEps[0].URL != "https://app.test/admin/" {
		t.Fatalf("unexpected robots extraction: %+v", robotsEps)
	}

	sitemapEps := ExtractFromSitemap(`<urlset><url><loc>  https://app.test/items?a=1&amp;b=2  </loc></url></urlset>`)
	if len(sitemapEps) != 1 || sitemapEps[0].URL != "https://app.test/items?a=1&b=2" {
		t.Fatalf("unexpected sitemap extraction: %+v", sitemapEps)
	}
}

func TestStaticMediaAssetsNotRecordedAsEndpoints(t *testing.T) {
	base := "https://example.test"
	client := &explosionHTTPClient{
		responses: map[string]httpclient.ResponseRecord{
			base + "/": {
				StatusCode: http.StatusOK,
				Headers:    map[string]string{"Content-Type": "text/html"},
				Body: `<html><body>
					<img src="/logo.png">
					<img src="/hero.jpg">
					<img src="/icon.svg">
					<link rel="stylesheet" href="/app.css">
					<link rel="preload" as="font" href="/font.woff2">
					<a href="/about">About</a>
					<a href="/api/health">Health</a>
				</body></html>`,
			},
			base + "/about": {
				StatusCode: http.StatusOK,
				Headers:    map[string]string{"Content-Type": "text/html"},
				Body:       `<html><body>About us</body></html>`,
			},
			base + "/api/health": {
				StatusCode: http.StatusOK,
				Headers:    map[string]string{"Content-Type": "application/json"},
				Body:       `{"ok":true}`,
			},
		},
	}

	c, db := newTestCrawlerHarness(t, base+"/", client, false, 30, 50)
	if err := c.Crawl(context.Background(), []string{base + "/"}); err != nil {
		t.Fatalf("Crawl failed: %v", err)
	}

	stored, err := db.ListDiscoveryEndpoints("scan-explosion-test", 500)
	if err != nil {
		t.Fatalf("ListDiscoveryEndpoints failed: %v", err)
	}
	recorded := make(map[string]bool, len(stored))
	for _, ep := range stored {
		recorded[ep.URL] = true
	}
	for _, skipped := range []string{base + "/logo.png", base + "/hero.jpg", base + "/font.woff2", base + "/icon.svg"} {
		if recorded[skipped] {
			t.Fatalf("static media/font asset %q should not be recorded in endpoints DB", skipped)
		}
	}
	for _, kept := range []string{base + "/about", base + "/api/health"} {
		if !recorded[kept] {
			t.Fatalf("expected endpoint %q in endpoints DB, got=%v", kept, recorded)
		}
	}
}

func TestBrowserRenderBudgetCapsPerRouteAndOrigin(t *testing.T) {
	base := "https://example.test"
	var indexLinks strings.Builder
	indexLinks.WriteString("<html><body>")
	for i := 1; i <= 10; i++ {
		indexLinks.WriteString(fmt.Sprintf(`<a href="/item/%d">i%d</a>`, i, i))
		indexLinks.WriteString(fmt.Sprintf(`<a href="/cat/%d">c%d</a>`, i, i))
	}
	for ch := 'a'; ch <= 't'; ch++ {
		indexLinks.WriteString(fmt.Sprintf(`<a href="/sec/%c">s%c</a>`, ch, ch))
	}
	indexLinks.WriteString("</body></html>")

	spaShell := `<!doctype html><html><body><div id="root"></div><script src="/bundle.js"></script></body></html>`
	client := &explosionHTTPClient{
		responses: map[string]httpclient.ResponseRecord{
			base + "/": {
				StatusCode: http.StatusOK,
				Headers:    map[string]string{"Content-Type": "text/html"},
				Body:       indexLinks.String(),
			},
			base + "/bundle.js": {
				StatusCode: http.StatusOK,
				Headers:    map[string]string{"Content-Type": "application/javascript"},
				Body:       `console.log("app");`,
			},
			base + "/robots.txt":  {StatusCode: http.StatusNotFound},
			base + "/sitemap.xml": {StatusCode: http.StatusNotFound},
		},
		fallback: func(rawURL string) httpclient.ResponseRecord {
			if strings.HasPrefix(rawURL, base+"/item/") || strings.HasPrefix(rawURL, base+"/cat/") || strings.HasPrefix(rawURL, base+"/sec/") {
				return httpclient.ResponseRecord{
					StatusCode: http.StatusOK,
					Headers:    map[string]string{"Content-Type": "text/html"},
					Body:       spaShell,
				}
			}
			return httpclient.ResponseRecord{StatusCode: http.StatusNotFound}
		},
	}

	c, _ := newTestCrawlerHarness(t, base+"/", client, true, 100, 100)
	browser := &countingInstrumentedBrowser{}
	c.SetBrowser(browser)

	if err := c.Crawl(context.Background(), []string{base + "/"}); err != nil {
		t.Fatalf("Crawl failed: %v", err)
	}

	rendered := browser.RenderedURLs()
	if len(rendered) > 25 {
		t.Fatalf("expected origin browser renders <= 25, got %d", len(rendered))
	}
	var itemRenders, catRenders int
	for _, u := range rendered {
		if strings.HasPrefix(u, base+"/item/") {
			itemRenders++
		}
		if strings.HasPrefix(u, base+"/cat/") {
			catRenders++
		}
	}
	if itemRenders > 2 || catRenders > 2 {
		t.Fatalf("expected <= 2 browser renders per parameterized route family, got item=%d cat=%d", itemRenders, catRenders)
	}
	if itemRenders == 0 || catRenders == 0 {
		t.Fatalf("expected SPA route families to be rendered at least once, got item=%d cat=%d", itemRenders, catRenders)
	}
}
