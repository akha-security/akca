package crawler

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	pathpkg "path"
	"sort"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/akha-security/akca/engine/internal/config"
	"github.com/akha-security/akca/engine/internal/findingevent"
	"github.com/akha-security/akca/engine/internal/httpclient"
	"github.com/akha-security/akca/engine/internal/queue"
	"github.com/akha-security/akca/engine/internal/scope"
	"github.com/akha-security/akca/engine/internal/secretscan"
	"github.com/akha-security/akca/engine/internal/stategraph"
	"github.com/akha-security/akca/engine/internal/storage"
	"github.com/akha-security/akca/engine/internal/urlutil"
	"golang.org/x/net/html"
)

const (
	// maxSecretScanBytes caps how much of a response body is scanned for secrets to
	// avoid pathological CPU usage on very large assets.
	maxSecretScanBytes = 3 * 1024 * 1024

	// The live HTTP client bounds a complete request at 30 seconds. The crawler's
	// guard must be wider so it does not truncate valid slow responses, redirects,
	// or retries while still bounding custom HTTPDoer implementations.
	crawlerRequestTimeout = 35 * time.Second
)

var ErrIncomplete = errors.New("crawl incomplete")

type HTTPDoer interface {
	Do(ctx context.Context, method, rawURL string, body []byte, headers map[string]string) (httpclient.RequestResponse, error)
}

type Crawler struct {
	mu                     sync.Mutex
	scanID                 string
	cfg                    config.ScanConfig
	client                 HTTPDoer
	scope                  *scope.Engine
	db                     *storage.DB
	q                      *queue.RequestQueue
	seen                   map[string]struct{}
	recorded               map[string]struct{}
	runtimeSeen            map[string]struct{}
	secretsSeen            map[string]struct{}
	queryVariants          map[string]map[string]struct{}
	pathQueryCounts        map[string]int
	pathQueryKeys          map[string]map[string]struct{}
	pathPatternCounts      map[string]int
	staticDirsByOrigin     map[string]int
	sitemapFilesCrawled    int
	sitemapURLsAccepted    int
	browserRendersByOrigin map[string]int
	browserRenderedRoutes  map[string]int
	browserDeniedByOrigin  map[string]int
	originSeedFP           map[string]string
	originBodyFPCount      map[string]map[string]int
	originSoft404          map[string]*soft404Profile
	linkedHostsSeen        map[string]struct{}
	browserBlocked         map[string]struct{}
	seeds                  []string
	emit                   EventSink
	browser                BrowserFetcher
	pagesVisited           int
	contentPages           int
	rejectedPages          int
	networkErrors          int
	networkErrorKinds      map[string]int
	requestsMade           int
	discovered             int
	runtimeFound           int
	browserAttempts        int
	browserRecovered       int
	failures               int
	startedAt              time.Time
	eventBatch             []map[string]interface{}
	stateGraph             *stategraph.Graph
	seedRequestsOnly       bool
	progressPhase          string
	origins                map[string]*originCoverage
	redirectOrigins        map[string]string
	omissions              map[string]int
}

func New(scanID string, cfg config.ScanConfig, client HTTPDoer, scopeEngine *scope.Engine, db *storage.DB, emit EventSink) *Crawler {
	if emit == nil {
		emit = func(string, string, map[string]interface{}) error { return nil }
	}
	linked := make(map[string]struct{})
	for _, inc := range cfg.IncludeDomains {
		if host := strings.ToLower(config.NormalizeDomain(inc)); host != "" {
			linked[host] = struct{}{}
		}
	}
	for _, t := range cfg.Targets {
		if u, err := url.Parse(t); err == nil && u.Hostname() != "" {
			linked[strings.ToLower(u.Hostname())] = struct{}{}
		}
	}
	return &Crawler{
		scanID:                 scanID,
		cfg:                    cfg,
		client:                 client,
		scope:                  scopeEngine,
		db:                     db,
		q:                      queue.NewRequestQueue(),
		seen:                   make(map[string]struct{}),
		recorded:               make(map[string]struct{}),
		runtimeSeen:            make(map[string]struct{}),
		secretsSeen:            make(map[string]struct{}),
		queryVariants:          make(map[string]map[string]struct{}),
		pathQueryCounts:        make(map[string]int),
		pathQueryKeys:          make(map[string]map[string]struct{}),
		pathPatternCounts:      make(map[string]int),
		staticDirsByOrigin:     make(map[string]int),
		browserRendersByOrigin: make(map[string]int),
		browserRenderedRoutes:  make(map[string]int),
		browserDeniedByOrigin:  make(map[string]int),
		originSeedFP:           make(map[string]string),
		originBodyFPCount:      make(map[string]map[string]int),
		originSoft404:          make(map[string]*soft404Profile),
		linkedHostsSeen:        linked,
		browserBlocked:         make(map[string]struct{}),
		networkErrorKinds:      make(map[string]int),
		emit:                   emit,
		stateGraph:             stategraph.New(db),
		progressPhase:          "crawling",
	}
}

func (c *Crawler) SetBrowser(browser BrowserFetcher) {
	c.browser = browser
}

func (c *Crawler) recordBrowserBlocked(resources []string) {
	if len(resources) == 0 {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.browserBlocked == nil {
		c.browserBlocked = make(map[string]struct{})
	}
	for _, resource := range resources {
		if resource = strings.TrimSpace(resource); resource != "" {
			c.browserBlocked[resource] = struct{}{}
		}
	}
}

// emitBrowserBlockedSummary keeps browser policy gaps useful without printing
// the same warning once for every rendered page. Exact URLs remain internal;
// the event exposes only hostnames so query strings cannot leak credentials.
func (c *Crawler) emitBrowserBlockedSummary() {
	c.mu.Lock()
	resources := make([]string, 0, len(c.browserBlocked))
	for resource := range c.browserBlocked {
		resources = append(resources, resource)
	}
	c.mu.Unlock()
	if len(resources) == 0 {
		return
	}

	hostSet := make(map[string]struct{})
	for _, resource := range resources {
		if parsed, err := url.Parse(resource); err == nil && parsed.Hostname() != "" {
			hostSet[strings.ToLower(parsed.Hostname())] = struct{}{}
		}
	}
	hosts := make([]string, 0, len(hostSet))
	for host := range hostSet {
		hosts = append(hosts, host)
	}
	sort.Strings(hosts)

	message := fmt.Sprintf("Browser coverage was limited: %d unique request(s) were blocked by scope or request budget", len(resources))
	if len(hosts) > 0 {
		displayedHosts := hosts
		if len(displayedHosts) > 5 {
			displayedHosts = displayedHosts[:5]
		}
		message += fmt.Sprintf(" across %d host(s) (%s", len(hosts), strings.Join(displayedHosts, ", "))
		if len(displayedHosts) < len(hosts) {
			message += fmt.Sprintf(", and %d more", len(hosts)-len(displayedHosts))
		}
		message += ")"
	}
	message += "; allow only required passive dependency hosts with browser_resource_domains, or increase request_budget if those hosts are already allowed"
	_ = c.emit("coverage_gap", message, map[string]interface{}{
		"phase": "crawling", "reason": "browser_request_policy", "blocked_requests": len(resources), "blocked_hosts": hosts,
	})
}

// IngestSeeds adds explicit in-scope URLs for later crawl phases.
func (c *Crawler) IngestSeeds(urls []string) int {
	c.mu.Lock()
	defer c.mu.Unlock()
	added := 0
	for _, raw := range urls {
		if !c.scope.IsInScope(raw) {
			continue
		}
		norm, err := NormalizeURL(raw)
		if err != nil {
			continue
		}
		key := dedupeKey("GET", norm)
		if _, ok := c.seen[key]; ok {
			continue
		}
		if limit := c.cfg.MaxEndpointsLimit(); limit > 0 && len(c.seen) >= limit {
			break
		}
		c.seeds = append(c.seeds, raw)
		c.seen[key] = struct{}{}
		c.q.Enqueue(queue.Item{URL: raw, Method: "GET", Priority: 1000, Depth: 0, Source: string(SourceSeedIngest)})
		added++
	}
	return added
}

func (c *Crawler) Crawl(ctx context.Context, seeds []string) (resultErr error) {
	c.seedRequestsOnly = false
	c.progressPhase = "crawling"
	c.mu.Lock()
	c.startedAt = time.Now()
	c.pagesVisited = 0
	c.contentPages = 0
	c.rejectedPages = 0
	c.networkErrors = 0
	c.networkErrorKinds = make(map[string]int)
	c.requestsMade = 0
	c.discovered = 0
	c.runtimeFound = 0
	c.browserAttempts = 0
	c.browserRecovered = 0
	c.failures = 0
	c.eventBatch = nil
	c.browserBlocked = make(map[string]struct{})
	c.pathQueryCounts = make(map[string]int)
	c.pathQueryKeys = make(map[string]map[string]struct{})
	c.pathPatternCounts = make(map[string]int)
	c.staticDirsByOrigin = make(map[string]int)
	c.sitemapFilesCrawled = 0
	c.sitemapURLsAccepted = 0
	c.browserRendersByOrigin = make(map[string]int)
	c.browserRenderedRoutes = make(map[string]int)
	c.browserDeniedByOrigin = make(map[string]int)
	c.originSeedFP = make(map[string]string)
	c.originBodyFPCount = make(map[string]map[string]int)
	c.originSoft404 = make(map[string]*soft404Profile)
	c.mu.Unlock()
	c.initOriginCoverage(seeds)
	defer func() {
		incomplete := c.emitCoverageAccounting()
		if resultErr == nil && incomplete > 0 {
			resultErr = fmt.Errorf("%w: no usable content for %d configured target entries", ErrIncomplete, incomplete)
		}
	}()

	_ = c.emit("crawler_started", "crawler started", map[string]interface{}{"scan_id": c.scanID})

	if err := c.db.EnsureScan(c.scanID); err != nil {
		return err
	}

	budget := Budget{
		MaxDepth:      c.cfg.MaxDepth,
		MaxPages:      c.cfg.EffectiveMaxPages(),
		RequestBudget: c.cfg.EffectiveCrawlerBudget(),
		TimeBudget:    c.cfg.TimeBudget,
	}
	for _, seed := range seeds {
		if u, err := url.Parse(seed); err == nil {
			c.linkedHostsSeen[strings.ToLower(u.Hostname())] = struct{}{}
		}
		c.enqueueCandidate(seed, "GET", 0, SourceSeed, 1.0, "initial seed", budget, nil, "")
	}
	seedQueueSize := c.q.Len()
	c.IngestSeeds(c.seeds)

	if c.q.Len() == 0 {
		message := "Crawler has no crawlable in-scope requests; verify the target URL and include/exclude domain rules"
		_ = c.emit("coverage_gap", message, map[string]interface{}{
			"scan_id": c.scanID, "phase": "crawling", "reason": "empty_initial_queue",
			"seed_count": len(seeds), "accepted_seed_requests": seedQueueSize,
		})
		_ = c.emit("crawler_finished", "crawler stopped without requests", map[string]interface{}{
			"scan_id": c.scanID, "pages": 0, "requests": 0, "discovered": c.discovered,
			"has_usable_content": false, "reason": "empty_initial_queue",
		})
		return fmt.Errorf("crawl incomplete: %s", strings.ToLower(message))
	}

	// Surface seed/well-known endpoints right away so the UI shows discoveries
	// before any (potentially slow) network round-trip completes.
	_ = c.flushEndpointEvents()
	_ = c.emit("scan_progress", "crawling", map[string]interface{}{
		"scan_id": c.scanID, "phase": "crawling",
		"queue_size": c.q.Len(), "discovered": c.discovered,
	})

	// Complete the entry requests before speculative paths can occupy workers
	// or consume a small crawl budget while the first page is still loading.
	bootstrapBudget := budget
	bootstrapBudget.MaxPages = c.q.Len()
	if budget.MaxPages > 0 {
		bootstrapBudget.MaxPages = min(bootstrapBudget.MaxPages, budget.MaxPages)
	}
	c.runWorkers(ctx, bootstrapBudget)
	if ctx.Err() == nil && !c.budgetExceeded(budget) {
		// Follow observed links and redirect landings before guessing paths.
		// This also lets a redirected entry page establish usable coverage.
		c.runWorkers(ctx, budget)
	}
	if ctx.Err() == nil && !c.budgetExceeded(budget) {
		// A blocked entry page does not prove other in-scope paths are blocked.
		// Keep bounded API and sitemap discovery available even when the entry
		// document cannot be fetched.
		c.fetchSpecialPaths(ctx, seeds, budget)
		c.runWorkers(ctx, budget)
	}
	c.emitBrowserBlockedSummary()
	c.mu.Lock()
	contentPages, rejectedPages, networkErrors := c.contentPages, c.rejectedPages, c.networkErrors
	networkErrorKinds := cloneCountMap(c.networkErrorKinds)
	c.mu.Unlock()

	_ = c.flushEndpointEvents()
	_ = c.emit("queue_updated", "crawl workers stopped", map[string]interface{}{
		"scan_id": c.scanID, "queue_size": c.q.Len(), "discovered": c.discovered,
	})
	_ = c.emit("crawler_finished", "crawler finished", map[string]interface{}{
		"scan_id": c.scanID, "pages": c.pagesVisited, "requests": c.requestsMade, "discovered": c.discovered,
		"errors":        c.failureCount(),
		"content_pages": contentPages, "rejected_pages": rejectedPages, "network_errors": networkErrors,
		"network_error_kinds": networkErrorKinds,
		"browser_attempts":    c.browserAttemptCount(), "browser_recovered_pages": c.browserRecoveryCount(),
		"has_usable_content": contentPages > 0,
	})
	if ctx.Err() != nil {
		return ctx.Err()
	}
	if c.q.Len() > 0 {
		reason := c.stopReason(budget)
		_ = c.emit("coverage_gap", "Crawl stopped before all queued URLs were visited", map[string]interface{}{"queue_remaining": c.q.Len(), "phase": "crawling", "reason": reason})
		return fmt.Errorf("%w: %d queued URLs remain (%s)", ErrIncomplete, c.q.Len(), reason)
	}
	if contentPages == 0 {
		detail := formatNetworkErrorKinds(networkErrorKinds)
		message := fmt.Sprintf("crawl incomplete: no usable page content received (%d rejected responses, %d network errors", rejectedPages, networkErrors)
		if detail != "" {
			message += ": " + detail
		}
		message += "); check target access, authentication and HTTP responses"
		_ = c.emit("coverage_gap", message, map[string]interface{}{
			"scan_id": c.scanID, "phase": "crawling", "reason": "no_usable_content",
			"rejected_pages": rejectedPages, "network_errors": networkErrors,
			"network_error_kinds": networkErrorKinds,
		})
		return errors.New(message)
	}
	if failed := c.failureCount(); failed > 0 {
		return fmt.Errorf("crawler completed with %d persistence errors", failed)
	}
	return nil
}

func (c *Crawler) recordNetworkError(err error, origin string) {
	kind := classifyNetworkError(err)
	c.mu.Lock()
	defer c.mu.Unlock()
	c.networkErrors++
	if c.networkErrorKinds == nil {
		c.networkErrorKinds = make(map[string]int)
	}
	c.networkErrorKinds[kind]++
	if state := c.origins[origin]; state != nil {
		state.networkErrors[kind]++
	}
}

func classifyNetworkError(err error) string {
	if err == nil {
		return "transport"
	}
	if errors.Is(err, context.Canceled) {
		return "canceled"
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return "timeout"
	}
	if errors.Is(err, httpclient.ErrHostDeferred) {
		return "host_deferred"
	}

	lower := strings.ToLower(err.Error())
	if strings.Contains(lower, "request budget exhausted") {
		return "request_budget"
	}
	if strings.Contains(lower, "proxy request") || strings.Contains(lower, "proxyconnect") ||
		strings.Contains(lower, "proxy error") {
		return "proxy"
	}

	var dnsErr *net.DNSError
	if errors.As(err, &dnsErr) {
		return "dns"
	}
	var networkErr net.Error
	if errors.As(err, &networkErr) && networkErr.Timeout() {
		return "timeout"
	}
	if errors.Is(err, syscall.ECONNREFUSED) {
		return "connection_refused"
	}
	if errors.Is(err, syscall.ECONNRESET) {
		return "connection_reset"
	}
	if errors.Is(err, syscall.EHOSTUNREACH) || errors.Is(err, syscall.ENETUNREACH) {
		return "network_unreachable"
	}
	if strings.Contains(lower, "x509:") || strings.Contains(lower, "tls handshake") ||
		strings.Contains(lower, "first record does not look like a tls handshake") ||
		strings.Contains(lower, "server gave http response to https client") {
		return "tls"
	}
	if strings.Contains(lower, "no such host") || strings.Contains(lower, "name resolution") {
		return "dns"
	}
	return "transport"
}

func cloneCountMap(input map[string]int) map[string]int {
	out := make(map[string]int, len(input))
	for key, value := range input {
		out[key] = value
	}
	return out
}

func formatNetworkErrorKinds(kinds map[string]int) string {
	type entry struct {
		kind  string
		count int
	}
	entries := make([]entry, 0, len(kinds))
	for kind, count := range kinds {
		if count > 0 {
			entries = append(entries, entry{kind: kind, count: count})
		}
	}
	sort.Slice(entries, func(i, j int) bool {
		if entries[i].count == entries[j].count {
			return entries[i].kind < entries[j].kind
		}
		return entries[i].count > entries[j].count
	})
	parts := make([]string, 0, len(entries))
	for _, item := range entries {
		parts = append(parts, fmt.Sprintf("%s=%d", item.kind, item.count))
	}
	return strings.Join(parts, ", ")
}

// runWorkers drains the priority queue with a bounded pool of concurrent
// fetchers. Per-host/global rate limiting is enforced inside the HTTP client, so
// concurrency here only removes the head-of-line blocking that made a single
// slow or timing-out target freeze the whole crawl. A periodic ticker flushes
// pending endpoint discoveries and emits live crawl progress so the UI keeps
// updating even while individual requests are still in flight.
func (c *Crawler) runWorkers(ctx context.Context, budget Budget) {
	workers := crawlerWorkerCount(c.cfg)

	done := make(chan struct{})
	var closeOnce sync.Once
	finish := func() { closeOnce.Do(func() { close(done) }) }

	progressStop := make(chan struct{})
	var progressWG sync.WaitGroup
	progressWG.Add(1)
	go func() {
		defer progressWG.Done()
		defer func() { _ = recover() }()
		t := time.NewTicker(750 * time.Millisecond)
		defer t.Stop()
		for {
			select {
			case <-progressStop:
				return
			case <-t.C:
				_ = c.flushEndpointEvents()
				pages, requests, discovered := c.Stats()
				_ = c.emit("scan_progress", "crawling", map[string]interface{}{
					"scan_id": c.scanID, "phase": c.progressPhase,
					"pages": pages, "requests": requests,
					"discovered": discovered, "queue_size": c.q.Len(),
				})
			}
		}
	}()

	var workMu sync.Mutex
	active := 0
	var wg sync.WaitGroup
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			defer func() {
				if r := recover(); r != nil {
					_ = c.emit("log", fmt.Sprintf("crawler worker recovered from panic: %v", r), map[string]interface{}{
						"scan_id": c.scanID,
					})
					finish()
				}
			}()
			for {
				select {
				case <-ctx.Done():
					finish()
					return
				case <-done:
					return
				default:
				}
				if c.budgetExceeded(budget) {
					finish()
					return
				}

				// Dequeue and in-flight accounting must be atomic with the drain
				// check; an empty queue alone does not mean discovery is finished.
				workMu.Lock()
				item, ok := c.q.Dequeue()
				if ok {
					if !c.reserveRequest(budget) {
						c.q.Requeue(item)
						finish()
						workMu.Unlock()
						continue
					}
					active++
				} else if active == 0 {
					finish()
				}
				workMu.Unlock()
				if !ok {
					select {
					case <-done:
						return
					case <-time.After(25 * time.Millisecond):
					}
					continue
				}

				if err := c.visit(ctx, item, budget, true); err != nil {
					_ = c.emit("log", "request failed: "+err.Error(), map[string]interface{}{
						"scan_id": c.scanID, "url": item.URL, "method": item.Method,
					})
				}
				workMu.Lock()
				active--
				workMu.Unlock()
			}
		}()
	}

	wg.Wait()
	close(progressStop)
	progressWG.Wait()
}

func crawlerWorkerCount(cfg config.ScanConfig) int {
	workers := cfg.MaxConcurrency
	if workers <= 0 {
		workers = 8
	}
	if workers > 48 {
		workers = 48
	}
	// A single origin should not start all scan-wide workers at once. On
	// guarded sites that turned otherwise quick HTML pages into a wave of
	// timeouts. Keep up to four workers per explicit target host while still
	// allowing different hosts to progress in parallel.
	hosts := make(map[string]struct{})
	for _, target := range cfg.Targets {
		if parsed, err := url.Parse(target); err == nil && parsed.Hostname() != "" {
			hosts[strings.ToLower(parsed.Hostname())] = struct{}{}
		}
	}
	if len(hosts) == 0 {
		hosts[""] = struct{}{}
	}
	perHost := cfg.PerHostConcurrency
	if perHost <= 0 || perHost > 4 {
		perHost = 4
	}
	if cap := perHost * len(hosts); workers > cap {
		workers = cap
	}
	return workers
}

func (c *Crawler) visit(ctx context.Context, item queue.Item, budget Budget, requestReserved bool) (visitErr error) {
	defer func() {
		if r := recover(); r != nil {
			_ = c.emit("log", fmt.Sprintf("crawler visit recovered from panic: %v", r), map[string]interface{}{
				"scan_id": c.scanID, "url": item.URL,
			})
			c.recordFailure()
			visitErr = fmt.Errorf("crawler visit panic: %v", r)
		}
	}()
	rawURL := item.URL
	method := item.Method
	depth := item.Depth
	if method == "" {
		method = http.MethodGet
	}
	if (!requestReserved && c.budgetExceeded(budget)) || (budget.MaxDepth > 0 && depth > budget.MaxDepth) {
		return nil
	}
	if !c.scope.IsInScope(rawURL) {
		return nil
	}
	if IsCrawlerTrap(rawURL) {
		return nil
	}

	source := DiscoverySource(item.Source)
	if source == "" {
		source = SourceLink
	}
	why := item.Why
	if why == "" {
		why = "visited page"
	}

	reqHeaders := cloneHeaderMap(item.Headers)
	if method == http.MethodGet {
		if reqHeaders == nil {
			reqHeaders = map[string]string{}
		}
		setHeaderDefault(reqHeaders, "Accept", "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8")
		setHeaderDefault(reqHeaders, "Accept-Language", "en-US,en;q=0.9")
		setHeaderDefault(reqHeaders, "Sec-Fetch-Mode", "navigate")
		setHeaderDefault(reqHeaders, "Sec-Fetch-Dest", "document")
		setHeaderDefault(reqHeaders, "Upgrade-Insecure-Requests", "1")
	}
	reqBody := append([]byte(nil), item.Body...)
	visitURL := rawURL
	if method == http.MethodGet && len(reqBody) == 0 && item.Headers == nil {
		// GET with query already encoded in URL from form templates.
	} else if method == http.MethodGet && strings.Contains(rawURL, "?") {
		visitURL = rawURL
	}

	if !requestReserved && !c.reserveRequest(budget) {
		c.q.Requeue(item)
		return nil
	}
	if c.seedRequestsOnly {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, 10*time.Second)
		defer cancel()
		// Inspect each redirect before fetching it so an API redirect to an
		// already-crawled login/root page does not download that page again.
		ctx = httpclient.WithoutRedirects(ctx)
	}
	requestTimeout := crawlerRequestTimeout
	if cooldownClient, ok := c.client.(interface{ HostCooldownRemaining(string) time.Duration }); ok {
		if remaining := cooldownClient.HostCooldownRemaining(visitURL); remaining > 0 {
			// The HTTP client waits for a WAF/Retry-After circuit before dialing.
			// That polite wait must not consume the crawler's network timeout.
			requestTimeout += remaining + 2*time.Second
		}
	}
	requestCtx, requestCancel := context.WithTimeout(ctx, requestTimeout)
	origin := DiagnosticOrigin(visitURL)
	c.mu.Lock()
	if sourceOrigin := c.redirectOrigins[rawURL]; sourceOrigin != "" {
		origin = sourceOrigin
	}
	c.originAttemptLocked(origin)
	c.mu.Unlock()
	rr, err := c.client.Do(requestCtx, method, visitURL, reqBody, reqHeaders)
	requestCancel()
	var recoveredSnapshot *BrowserSnapshot
	if err != nil {
		c.recordNetworkError(err, origin)
		// Entry pages can fail in the HTTP client before a status code exists
		// (TLS, proxy, or a slow challenge). Give only an explicit GET seed one
		// bounded browser navigation; speculative paths must not multiply the
		// same failure or keep probing a host already under pressure.
		if method != http.MethodGet || (source != SourceSeed && source != SourceSeedIngest) ||
			!c.cfg.EnableHeadlessCrawler || c.browser == nil || ctx.Err() != nil ||
			errors.Is(err, httpclient.ErrHostDeferred) ||
			strings.Contains(strings.ToLower(err.Error()), "request budget exhausted") ||
			strings.Contains(strings.ToLower(err.Error()), "out of scope") {
			return err
		}
		instrumented, ok := c.browser.(InstrumentedBrowserFetcher)
		if !ok || !c.browserAvailable() {
			return err
		}
		c.mu.Lock()
		c.browserAttempts++
		c.mu.Unlock()
		browserCtx, browserCancel := context.WithTimeout(ctx, 25*time.Second)
		snapshot, browserErr := instrumented.FetchInstrumented(browserCtx, rawURL)
		browserCancel()
		c.recordBrowserBlocked(snapshot.BlockedResources)
		if browserErr != nil || snapshot.DocumentStatus < 200 || snapshot.DocumentStatus >= 300 ||
			strings.TrimSpace(snapshot.DOM) == "" || !c.scope.IsInScope(snapshot.URL) {
			_ = c.emit("coverage_gap", "Crawler entry page unavailable through HTTP and browser navigation", map[string]interface{}{
				"phase": "crawling", "url": rawURL, "reason": "entry_transport_and_browser_failed",
			})
			return err
		}
		c.mu.Lock()
		c.browserRecovered++
		c.mu.Unlock()
		recoveredSnapshot = &snapshot
		// The document status and body are from Chromium. This synthetic
		// exchange is used only by the discovery pipeline, never raw traffic.
		rr = httpclient.RequestResponse{
			Request: httpclient.RequestRecord{Method: method, URL: rawURL},
			Response: httpclient.ResponseRecord{StatusCode: snapshot.DocumentStatus,
				Headers: map[string]string{"Content-Type": "text/html"}, Body: snapshot.DOM, FinalURL: snapshot.URL},
		}
		_ = c.emit("log", "Crawler recovered entry page through browser navigation after HTTP transport failure", map[string]interface{}{
			"phase": "crawling", "url": rawURL,
		})
	}

	c.mu.Lock()
	c.pagesVisited++
	blockedByPolicy := rr.Response.WAFBlocked || rr.Response.StatusCode == http.StatusTooManyRequests
	usable := !blockedByPolicy && rr.Response.StatusCode >= 200 && rr.Response.StatusCode < 300 && strings.TrimSpace(rr.Response.Body) != "" &&
		(usableApplicationSource(source) || isHTMLDocumentResponse(rr.Response.Headers, rr.Response.Body))
	if usable {
		c.contentPages++
	}
	c.originResponseLocked(origin, rr.Response.StatusCode, usable)
	if blockedByPolicy {
		if state := c.origins[origin]; state != nil {
			state.policyBlocked = true
		}
	}
	if blockedByPolicy || rr.Response.StatusCode >= 400 {
		c.rejectedPages++
	}
	c.mu.Unlock()
	recoveredDocument := false
	if (source == SourceSeed || item.Why == "redirect landing page") && (blockedByPolicy || rr.Response.StatusCode >= 400) {
		defer func() {
			if !recoveredDocument {
				_ = c.emit("coverage_gap", fmt.Sprintf("Crawler could not use the entry response: HTTP %d. Discovery is incomplete.", rr.Response.StatusCode), map[string]interface{}{
					"phase": "crawling", "target": origin, "status_code": rr.Response.StatusCode,
				})
			}
		}()
	}
	var endpointID *int64
	if id, idErr := c.db.GetEndpointID(c.scanID, rawURL, method); idErr == nil {
		endpointID = &id
	}
	if c.cfg.EnableRawTrafficStorage && recoveredSnapshot == nil {
		if _, saveErr := c.db.SaveRequestResponse(c.scanID, endpointID, rr); saveErr != nil {
			c.recordFailure()
			_ = c.emit("scan_error", "crawler traffic could not be persisted: "+saveErr.Error(), map[string]interface{}{
				"scan_id": c.scanID, "phase": "crawling", "url": rawURL,
			})
		}
	}

	body := rr.Response.Body
	contentType := ""
	for k, v := range rr.Response.Headers {
		if strings.EqualFold(k, "Content-Type") {
			contentType = v
			break
		}
	}

	responseUsable := !blockedByPolicy && rr.Response.StatusCode >= 200 && rr.Response.StatusCode < 300

	c.recordEndpoint(rawURL, method, source, 1.0, depth, why, &RequestTemplate{
		Method: method, URL: visitURL, Headers: mergeHeaderMaps(reqHeaders, rr.Request.Headers),
		Body: string(reqBody), ContentType: headerContentType(reqHeaders),
		ResponseStatus: rr.Response.StatusCode, ResponseHeaders: rr.Response.Headers,
		ResponseBody: rr.Response.Body, FetchedViaGETFallback: false,
	})
	// A recognized block page is not application content, even with HTTP 200.
	// Allow one browser attempt only when the status is browser-recoverable
	// (e.g. anti-bot 403/429/503 challenges) and a real browser is available.
	recoverableBlockedChallenge := c.cfg.EnableHeadlessCrawler && c.browserAvailable() &&
		browserRecoverableDocumentStatus(rr.Response.StatusCode) && method == http.MethodGet &&
		(source == SourceSeed || source == SourceSeedIngest || source == SourceLink || source == SourceBrowserXHR)
	if blockedByPolicy && rr.Response.StatusCode != http.StatusTooManyRequests && !recoverableBlockedChallenge {
		return nil
	}

	// Auto-adopt redirect landing hosts into active scope with strict policy (apex <-> www by default)
	if loc := rr.Response.Headers["Location"]; loc != "" {
		if u, err := url.Parse(loc); err == nil && u.Hostname() != "" {
			if curr, err := url.Parse(rawURL); err == nil && curr.Hostname() != "" {
				c.tryAdoptRedirectHost(u.Hostname(), curr.Hostname(), "location_header")
			}
		}
	}
	if rr.Request.URL != "" && rr.Request.URL != visitURL {
		if land, err := url.Parse(rr.Request.URL); err == nil && land.Hostname() != "" {
			if curr, err := url.Parse(visitURL); err == nil && curr.Hostname() != "" {
				c.tryAdoptRedirectHost(land.Hostname(), curr.Hostname(), "final_request_url")
			}
		}
	}

	// Request.URL records the original request; FinalURL is the document base
	// after redirects (including directory redirects such as /app -> /app/).
	pageURL := rawURL
	if finalURL := rr.Response.FinalURL; finalURL != "" && c.scope.IsInScope(finalURL) {
		pageURL = finalURL
	}
	if c.cfg.FollowRedirects && rr.Response.StatusCode >= 300 && rr.Response.StatusCode < 400 {
		for name, location := range rr.Response.Headers {
			if !strings.EqualFold(name, "Location") {
				continue
			}
			if landing, err := ResolveReference(pageURL, location); err == nil && landing != "" {
				from, _ := url.Parse(pageURL)
				to, _ := url.Parse(landing)
				if from != nil && to != nil {
					c.tryAdoptRedirectHost(to.Hostname(), from.Hostname(), "location_header")
				}
				c.mu.Lock()
				if c.redirectOrigins == nil {
					c.redirectOrigins = map[string]string{}
				}
				c.redirectOrigins[landing] = origin
				c.mu.Unlock()
				c.enqueueCandidate(landing, http.MethodGet, depth, SourceLink, 1, "redirect landing page", budget, nil, rawURL)
			}
		}
	}
	// This follow-up phase validates new JS API requests. Parsing an HTML
	// fallback here would start another site crawl and repeat browser work.
	if c.seedRequestsOnly {
		return nil
	}
	for _, linkURL := range extractLinkHeaderURLs(pageURL, rr.Response.Headers) {
		if responseUsable {
			c.enqueueCandidate(linkURL, http.MethodGet, depth+1, SourceLinkHeader, 0.75, "Link response header", budget, nil, rawURL)
		}
	}
	if rr.Response.StatusCode >= 300 && rr.Response.StatusCode < 400 {
		return nil
	}
	if rr.Response.StatusCode >= 400 && !browserRecoverableDocumentStatus(rr.Response.StatusCode) {
		return nil
	}
	lowerCT := strings.ToLower(contentType)
	lowerPath := strings.ToLower(rawURL)
	if u, parseErr := url.Parse(rawURL); parseErr == nil {
		lowerPath = strings.ToLower(u.Path)
	}
	isJS := responseUsable && (strings.Contains(lowerCT, "javascript") || strings.Contains(lowerCT, "ecmascript") ||
		strings.HasSuffix(lowerPath, ".js") || strings.HasSuffix(lowerPath, ".mjs") || strings.HasSuffix(lowerPath, ".cjs"))
	isRobots := strings.Contains(lowerPath, "robots.txt")
	isSitemap := strings.Contains(lowerPath, "sitemap")
	isHTML := responseUsable && !isJS && !isRobots && !isSitemap && isHTMLContentOrSniff(lowerCT, body)

	// Scan every response body (HTML, JSON, JS, plain text, ...) for leaked
	// secrets and inspect HTML script references for supply chain / SRI risks.
	if responseUsable {
		c.scanSecrets(rawURL, body)
	}

	var discovered []DiscoveredEndpoint
	if isHTML {
		_, isSoft404Match, dropAsNotFound := c.checkAndCalibrateSoft404(ctx, origin, rawURL, source, body, budget)
		if dropAsNotFound {
			norm, _ := NormalizeURL(rawURL)
			c.deleteSpeculativeEndpoint(rawURL, method, norm)
			return nil
		}
		doc, parseErr := html.Parse(strings.NewReader(body))
		if parseErr != nil {
			doc = nil
		}
		htmlEps, scriptRefs, inlineScripts := ExtractFromHTMLDoc(pageURL, body, doc)
		c.scanSupplyChainRefs(rawURL, body, scriptRefs)
		c.scanThirdPartyScriptIntegrityRefs(rawURL, body, scriptRefs)
		if !isSoft404Match {
			if rr.Response.StatusCode >= 200 && rr.Response.StatusCode < 300 {
				c.adoptPassiveBrowserDependencies(pageURL, body, rr.Response.Headers)
			}
			discovered = append(discovered, htmlEps...)
			// Inline <script> blocks frequently contain fetch/axios/XHR calls.
			for _, block := range inlineScripts {
				discovered = append(discovered, ExtractASTFromJSBundle(pageURL, block)...)
			}
		}
	} else if responseUsable && docHasScriptTags(body) {
		c.scanSupplyChain(rawURL, body)
		c.scanThirdPartyScriptIntegrity(rawURL, body)
	}
	if isJS {
		discovered = append(discovered, ExtractFromJSBundle(pageURL, body)...)
		// AST pass complements the regex pass for multiline/template-literal calls.
		discovered = append(discovered, ExtractASTFromJSBundle(pageURL, body)...)
	}
	if isRobots {
		discovered = append(discovered, ExtractFromRobots(rawURL, body)...)
	}
	if isSitemap {
		const (
			maxSitemapFiles      = 10
			maxSitemapCandidates = 250
		)
		c.mu.Lock()
		c.sitemapFilesCrawled++
		filesCrawled := c.sitemapFilesCrawled
		c.mu.Unlock()
		if !c.discoveryIsBounded(budget) || filesCrawled <= maxSitemapFiles {
			sitemapEps := ExtractFromSitemap(body)
			if c.discoveryIsBounded(budget) {
				sitemapEps = c.capBoundedSitemapEntries(sitemapEps, maxSitemapCandidates)
			}
			discovered = append(discovered, sitemapEps...)
		}
	}
	// Publish links from the received response before Chromium navigation.
	// Browser rendering can take tens of seconds; delaying these observed URLs
	// made a running scan appear empty and left no inventory if it was stopped.
	staticDiscoveryCount := len(discovered)
	c.enqueueCandidatesBatch(discovered, depth+1, budget, rawURL)

	var browserState *BrowserSnapshot
	if recoveredSnapshot != nil {
		browserState = recoveredSnapshot
		discovered = append(discovered, recoveredSnapshot.NetworkCalls...)
		discovered = append(discovered, endpointsFromBrowserSPA(pageURL, recoveredSnapshot)...)
	}
	// Retry browser-only authentication and anti-bot responses once through the
	// configured browser. Do not launch browsers for speculative API-doc probes
	// or non-seed 429 rate-limit responses.
	isSeedSource := source == SourceSeed || source == SourceSeedIngest
	deniedDocument := false
	if browserRecoverableDocumentStatus(rr.Response.StatusCode) && method == http.MethodGet {
		if isSeedSource {
			deniedDocument = true
		} else if rr.Response.StatusCode != http.StatusTooManyRequests &&
			(source == SourceLink || source == SourceBrowserXHR) &&
			c.cfg.EnableHeadlessCrawler && c.browserAvailable() &&
			c.allowDeniedBrowserAttempt(origin) {
			deniedDocument = true
		}
	}
	// A script tag alone is not evidence that Chromium will reveal anything new:
	// analytics, widgets and progressively-enhanced multi-page sites all have
	// scripts. Rendering every such page doubled the network work and made the
	// crawler wait on browser navigation for otherwise static documents. Always
	// render scripted entry pages, but render linked pages only when their HTML
	// has an application-shell/runtime signal and stays within per-route/origin caps.
	needsRuntimeRender := isHTML && shouldRenderWithBrowser(body, source, method, rr.Response.StatusCode) &&
		c.allowBrowserRender(rawURL, origin, source, budget)
	if recoveredSnapshot == nil && (needsRuntimeRender || deniedDocument) && c.cfg.EnableHeadlessCrawler && c.browser != nil {
		if !c.browserAvailable() {
			if deniedDocument {
				_ = c.emit("coverage_gap", "Browser discovery unavailable: headless browser binary unavailable", map[string]interface{}{"url": rawURL, "phase": "crawling"})
			}
		} else {
			c.mu.Lock()
			c.browserAttempts++
			c.mu.Unlock()
			if instrumented, ok := c.browser.(InstrumentedBrowserFetcher); ok {
				snapshot, browserErr := instrumented.FetchInstrumented(ctx, rawURL)
				c.recordBrowserBlocked(snapshot.BlockedResources)
				if browserErr == nil && snapshot.URL != "" && !c.scope.IsInScope(snapshot.URL) {
					browserErr = errors.New("browser document is outside the configured scope")
				}
				if deniedDocument && browserErr == nil {
					if snapshot.DocumentStatus < 200 || snapshot.DocumentStatus >= 300 ||
						strings.TrimSpace(snapshot.DOM) == "" || !c.scope.IsInScope(snapshot.URL) {
						browserErr = fmt.Errorf("browser did not return a successful in-scope document (HTTP %d)", snapshot.DocumentStatus)
					} else {
						c.mu.Lock()
						c.contentPages++
						c.browserRecovered++
						c.originResponseLocked(origin, snapshot.DocumentStatus, true)
						c.mu.Unlock()
						recoveredDocument = true
						c.recordEndpoint(rawURL, method, source, 1, depth, "browser document after HTTP rejection", &RequestTemplate{
							Method: method, URL: snapshot.URL, ResponseStatus: snapshot.DocumentStatus,
							ResponseBody: snapshot.DOM, ResponseHeaders: map[string]string{"Content-Type": "text/html"},
						})
						_ = c.emit("log", "Crawler recovered page content through browser navigation", map[string]interface{}{"url": rawURL, "phase": "crawling"})
					}
				}
				if browserErr != nil {
					_ = c.emit("coverage_gap", "Browser discovery unavailable: "+browserErr.Error(), map[string]interface{}{"url": rawURL, "phase": "crawling"})
				}
				if browserErr == nil {
					browserState = &snapshot
					discovered = append(discovered, snapshot.NetworkCalls...)
					base := pageURL
					if snapshot.URL != "" && c.scope.IsInScope(snapshot.URL) {
						base = snapshot.URL
					}
					discovered = append(discovered, endpointsFromBrowserSPA(base, &snapshot)...)
					discovered = append(discovered, ExtractFromHTML(base, snapshot.DOM)...)
				}
			} else if !deniedDocument {
				dom, xhr, browserErr := c.browser.Fetch(ctx, rawURL)
				if browserErr == nil {
					discovered = append(discovered, xhr...)
					discovered = append(discovered, ExtractFromHTML(pageURL, dom)...)
				}
			}
		}
	}
	if rr.Response.StatusCode >= 400 && browserState == nil {
		return nil
	}

	apiCalls := make([]string, 0, len(discovered))
	for _, ep := range discovered {
		if ep.Source == SourceBrowserXHR || ep.Source == SourceGraphQL || ep.Source == SourceWebSocket ||
			ep.Source == SourceEventSource || strings.Contains(strings.ToLower(ep.URL), "/api/") {
			apiCalls = append(apiCalls, ep.URL)
		}
	}
	identity := c.graphIdentity()
	graphHTML := body
	var cookies, sessionStorage, localStorage map[string]string
	var actions, forms, webSockets []string
	if browserState != nil {
		if browserState.DOM != "" {
			graphHTML = browserState.DOM
		}
		cookies, sessionStorage, localStorage = browserState.Cookies, browserState.SessionStorage, browserState.LocalStorage
		actions, forms, webSockets = browserState.VisibleActions, browserState.Forms, browserState.WebSockets
		apiCalls = append(apiCalls, browserState.ServiceWorkers...)
	}
	var serviceWorkers, domSinkEvents []string
	if browserState != nil {
		serviceWorkers, domSinkEvents = browserState.ServiceWorkers, browserState.DOMSinkEvents
	}
	node, graphErr := c.stateGraph.ObserveInstrumentedPage(c.scanID, rawURL, graphHTML, identity,
		cookies, sessionStorage, localStorage, actions, forms, apiCalls, webSockets, serviceWorkers, domSinkEvents)
	if graphErr == nil {
		fromID := ""
		if item.ParentURL != "" {
			if parent, ok := c.stateGraph.FindByURL(item.ParentURL, identity); ok {
				fromID = parent.ID
			}
		}
		_, _ = c.stateGraph.AddTransition(c.scanID, fromID, node.ID,
			strings.ToLower(method)+" "+string(source),
			map[string]interface{}{"method": method, "url": visitURL, "headers": crawlerMetadataHeaders(reqHeaders)},
			nil, nil, method == http.MethodGet || method == http.MethodHead)
		if browserState != nil && len(browserState.StateTransitions) > 0 {
			for _, tr := range browserState.StateTransitions {
				if !tr.DOMChanged && (tr.ToURL == "" || tr.ToURL == tr.FromURL) && len(tr.TriggeredAPIs) == 0 {
					continue
				}
				targetURL := tr.ToURL
				if targetURL == "" {
					targetURL = rawURL
				}
				childAPIs := append(append([]string(nil), apiCalls...), tr.TriggeredAPIs...)
				childHTML := graphHTML + "<!--akca-ui-state:" + tr.Action + ":" + tr.Selector + "-->"
				childNode, childErr := c.stateGraph.ObserveInstrumentedPage(c.scanID, targetURL, childHTML, identity,
					cookies, sessionStorage, localStorage, actions, forms, childAPIs, webSockets, serviceWorkers, domSinkEvents)
				if childErr == nil {
					_, _ = c.stateGraph.AddTransition(c.scanID, node.ID, childNode.ID,
						"ui_click:"+tr.Action,
						map[string]interface{}{
							"selector":       tr.Selector,
							"from_url":       tr.FromURL,
							"to_url":         targetURL,
							"triggered_apis": tr.TriggeredAPIs,
						},
						nil, tr.TriggeredAPIs, true)
				}
			}
		}
	}

	c.enqueueCandidatesBatch(discovered[staticDiscoveryCount:], depth+1, budget, rawURL)
	return nil
}

func endpointsFromBrowserSPA(baseURL string, snapshot *BrowserSnapshot) []DiscoveredEndpoint {
	if snapshot == nil {
		return nil
	}
	seen := map[string]struct{}{}
	var out []DiscoveredEndpoint
	add := func(raw string) {
		raw = strings.TrimSpace(raw)
		if raw == "" {
			return
		}
		resolved, err := ResolveReference(baseURL, raw)
		if err != nil || resolved == "" || resolved == baseURL {
			return
		}
		if _, dup := seen[resolved]; dup {
			return
		}
		seen[resolved] = struct{}{}
		out = append(out, DiscoveredEndpoint{
			URL:           resolved,
			Method:        http.MethodGet,
			NormalizedURL: resolved,
			Source:        SourceBrowserXHR,
			Confidence:    0.9,
			WhyDiscovered: "browser SPA route transition",
		})
	}
	for _, r := range snapshot.SPARoutes {
		add(r)
	}
	for _, tr := range snapshot.StateTransitions {
		add(tr.ToURL)
		for _, link := range tr.NewLinks {
			add(link)
		}
	}
	return out
}

func (c *Crawler) browserAvailable() bool {
	if c.browser == nil {
		return false
	}
	if avail, ok := c.browser.(BrowserAvailability); ok {
		return avail.Available()
	}
	return true
}

func browserRecoverableDocumentStatus(status int) bool {
	switch status {
	case http.StatusUnauthorized, http.StatusForbidden, http.StatusTooManyRequests, http.StatusServiceUnavailable:
		return true
	default:
		// Custom gateway/WAF statuses (such as 556) are frequently tied to the
		// raw HTTP client profile or root path. Give the instrumented browser one
		// chance to recover the actual application before accepting the gap.
		return status >= 500 && status <= 599 && http.StatusText(status) == ""
	}
}

// shouldRenderWithBrowser selects documents where JavaScript execution is
// likely to add coverage beyond the static HTML/JS extractors. Authentication
// and anti-bot recovery is handled separately by browserRecoverableDocumentStatus.
func shouldRenderWithBrowser(body string, source DiscoverySource, method string, status int) bool {
	if method != http.MethodGet || status < 200 || status >= 300 {
		return false
	}
	lower := strings.ToLower(body)
	if !strings.Contains(lower, "<script") {
		return false
	}
	if source == SourceSeed || source == SourceSeedIngest {
		return true
	}

	// Strong SPA/application-shell markers. These pages frequently expose their
	// routes and API calls only after the runtime has booted.
	for _, marker := range []string{
		`id="root"`, `id='root'`, `id="app"`, `id='app'`, `id="__next"`, `id='__next'`,
		"__next_data__", "data-reactroot", "ng-version", "webpack", "vite/client",
		`type="module"`, `type='module'`,
	} {
		if strings.Contains(lower, marker) {
			return true
		}
	}

	// A scripted document without ordinary navigation or forms is typically an
	// empty application shell. Chromium is valuable here; on conventional pages
	// the static extractor already sees the navigable surface.
	hasNavigation := strings.Contains(lower, "<a ") || strings.Contains(lower, "<a\n") ||
		strings.Contains(lower, "<a\t") || strings.Contains(lower, "<form")
	return !hasNavigation
}

// Browser credentials remain inside Chromium's origin/path-scoped jar.
func (c *Crawler) graphIdentity() string {
	if len(c.cfg.AuthProfiles) > 0 {
		if id := strings.TrimSpace(c.cfg.AuthProfiles[0].ID); id != "" {
			return "auth_profile:" + id
		}
		return "auth_profile:default"
	}
	if len(c.cfg.SessionCookies) > 0 || len(c.cfg.Authentication) > 0 {
		return "default_authenticated"
	}
	for key := range c.cfg.CustomHeaders {
		if strings.EqualFold(key, "Authorization") || strings.EqualFold(key, "X-API-Key") ||
			strings.EqualFold(key, "X-Auth-Token") {
			return "default_authenticated"
		}
	}
	return "anonymous"
}

func setHeaderDefault(headers map[string]string, name, value string) {
	for key := range headers {
		if strings.EqualFold(key, name) {
			return
		}
	}
	headers[name] = value
}

func cloneHeaderMap(in map[string]string) map[string]string {
	if len(in) == 0 {
		return nil
	}
	out := make(map[string]string, len(in))
	for k, v := range in {
		out[k] = v
	}
	return out
}

// crawlerMetadataHeaders removes credentials from stored discovery metadata, not the wire request.
func crawlerMetadataHeaders(headers map[string]string) map[string]string {
	out := cloneHeaderMap(headers)
	for name := range out {
		switch strings.ToLower(strings.TrimSpace(name)) {
		case "authorization", "proxy-authorization", "cookie", "set-cookie", "set-cookie2",
			"x-api-key", "api-key", "x-auth-token", "x-csrf-token", "x-xsrf-token",
			"authentication-info", "proxy-authentication-info":
			delete(out, name)
		}
	}
	return out
}

func crawlerMetadataURL(raw string) string {
	u, err := url.Parse(raw)
	if err != nil {
		return ""
	}
	u.User, u.RawQuery, u.Fragment, u.RawFragment, u.ForceQuery = nil, "", "", "", false
	return u.String()
}

func mergeHeaderMaps(a, b map[string]string) map[string]string {
	if len(a) == 0 && len(b) == 0 {
		return nil
	}
	out := cloneHeaderMap(a)
	if out == nil {
		out = make(map[string]string, len(b))
	}
	for k, v := range b {
		out[k] = v
	}
	return out
}

func headerContentType(headers map[string]string) string {
	for k, v := range headers {
		if strings.EqualFold(k, "Content-Type") {
			return v
		}
	}
	return ""
}

func (c *Crawler) fetchSpecialPaths(_ context.Context, seeds []string, budget Budget) {
	pressureClient, hasPressure := c.client.(interface{ HostUnderPressure(string) bool })
	for _, seed := range seeds {
		base := strings.TrimRight(seed, "/")
		origin := base
		if u, err := url.Parse(seed); err == nil && u.Scheme != "" && u.Host != "" {
			origin = u.Scheme + "://" + u.Host
		}
		if !hasPressure || !pressureClient.HostUnderPressure(seed) {
			for _, ep := range CommonAPIDocPaths(origin) {
				c.enqueueCandidate(ep.URL, ep.Method, 0, ep.Source, ep.Confidence, ep.WhyDiscovered, budget, nil, "")
			}
			if origin != base {
				for _, ep := range CommonAPIDocPaths(base) {
					c.enqueueCandidate(ep.URL, ep.Method, 0, ep.Source, ep.Confidence, ep.WhyDiscovered, budget, nil, "")
				}
			}
		}
		c.enqueueCandidate(origin+"/robots.txt", http.MethodGet, 0, SourceRobots, 0.9, "well-known robots.txt", budget, nil, "")
		c.enqueueCandidate(origin+"/sitemap.xml", http.MethodGet, 0, SourceSitemap, 0.9, "well-known sitemap.xml", budget, nil, "")
		if origin != base {
			c.enqueueCandidate(base+"/robots.txt", http.MethodGet, 0, SourceRobots, 0.9, "app path robots.txt", budget, nil, "")
			c.enqueueCandidate(base+"/sitemap.xml", http.MethodGet, 0, SourceSitemap, 0.9, "app path sitemap.xml", budget, nil, "")
		}
	}
}

// CrawlEndpointSeeds enqueues discovered endpoints with their HTTP methods (used for JS API re-crawl).
func (c *Crawler) CrawlEndpointSeeds(ctx context.Context, seeds []DiscoveredEndpoint, budget Budget) error {
	c.seedRequestsOnly = true
	c.progressPhase = "js_api_crawl"
	c.mu.Lock()
	c.startedAt = time.Now()
	c.mu.Unlock()
	if budget.MaxDepth <= 0 && c.cfg.MaxDepth > 0 {
		budget.MaxDepth = c.cfg.MaxDepth
	}
	c.enqueueCandidatesBatch(seeds, 0, budget, "")
	_ = c.emit("scan_progress", "validating JS API requests", map[string]interface{}{
		"scan_id": c.scanID, "phase": c.progressPhase, "queue_size": c.q.Len(), "seeds": len(seeds),
	})
	c.runWorkers(ctx, budget)
	_ = c.flushEndpointEvents()
	if ctx.Err() != nil {
		return ctx.Err()
	}
	if c.q.Len() > 0 || c.failureCount() > 0 || c.networkErrors > 0 {
		return fmt.Errorf("%w: JS API validation has %d queued URLs, %d request errors and %d persistence/worker errors", ErrIncomplete, c.q.Len(), c.networkErrors, c.failureCount())
	}
	return nil
}

func (c *Crawler) enqueueCandidate(rawURL, method string, depth int, source DiscoverySource, confidence float64, why string, budget Budget, tmpl *RequestTemplate, parentURL string) {
	item, recordEp, staticDirs := c.prepareCandidate(rawURL, method, depth, source, confidence, why, budget, tmpl, parentURL)
	if recordEp != nil {
		c.recordEndpoint(recordEp.URL, recordEp.Method, recordEp.Source, recordEp.Confidence, recordEp.Depth, recordEp.WhyDiscovered, recordEp.RequestTemplate)
	}
	if item != nil {
		c.q.Enqueue(*item)
	}
	for _, directoryURL := range staticDirs {
		c.enqueueCandidate(directoryURL, http.MethodGet, depth+1, SourceStaticRoot, 0.75,
			"parent directory inferred from observed static asset", budget, nil, rawURL)
	}
}

func (c *Crawler) enqueueCandidatesBatch(eps []DiscoveredEndpoint, depth int, budget Budget, parentURL string) {
	if len(eps) == 0 {
		return
	}
	toRecord := make([]DiscoveredEndpoint, 0, len(eps))
	toQueue := make([]queue.Item, 0, len(eps))
	type staticParentJob struct {
		dirURL string
		parent string
	}
	var staticDirs []staticParentJob
	for _, ep := range eps {
		item, recordEp, dirs := c.prepareCandidate(ep.URL, ep.Method, depth, ep.Source, ep.Confidence, ep.WhyDiscovered, budget, ep.RequestTemplate, parentURL)
		if recordEp != nil {
			toRecord = append(toRecord, *recordEp)
		}
		if item != nil {
			toQueue = append(toQueue, *item)
		}
		for _, dirURL := range dirs {
			staticDirs = append(staticDirs, staticParentJob{dirURL: dirURL, parent: ep.URL})
		}
	}
	if len(toRecord) > 0 {
		c.recordEndpointsBatch(toRecord)
	}
	for _, item := range toQueue {
		c.q.Enqueue(item)
	}
	for _, job := range staticDirs {
		c.enqueueCandidate(job.dirURL, http.MethodGet, depth+1, SourceStaticRoot, 0.75,
			"parent directory inferred from observed static asset", budget, nil, job.parent)
	}
}

func speculativePreRecordSkipped(source DiscoverySource, method, why string) bool {
	if method != http.MethodGet {
		return false
	}
	return source == SourceStaticRoot ||
		(source == SourceAPIDoc && strings.Contains(why, "common API/OIDC/AsyncAPI discovery path"))
}

func (c *Crawler) prepareCandidate(rawURL, method string, depth int, source DiscoverySource, confidence float64, why string, budget Budget, tmpl *RequestTemplate, parentURL string) (*queue.Item, *DiscoveredEndpoint, []string) {
	if rawURL == "" || !urlutil.IsPlausibleEndpointURL(rawURL) {
		return nil, nil, nil
	}
	if method == "" {
		method = "GET"
	}
	method = strings.ToUpper(method)
	if method == http.MethodGet && tmpl != nil && tmpl.URL != "" {
		rawURL = tmpl.URL
	}
	if !c.scope.IsInScope(rawURL) {
		return nil, nil, nil
	}
	if c.seedRequestsOnly && urlutil.HasPathTemplate(rawURL) {
		return nil, nil, nil
	}
	if budget.MaxDepth > 0 && depth > budget.MaxDepth {
		c.mu.Lock()
		if c.omissions != nil {
			c.omissions["depth_limit"]++
		}
		c.mu.Unlock()
		return nil, nil, nil
	}
	// Low confidence candidates (< 0.35) or low-confidence SPA guesses (< 0.50)
	// are skipped before touching seen/DB to prevent crawling arbitrary noise.
	if confidence < 0.35 || (source == SourceSPARoute && confidence < 0.50) {
		return nil, nil, nil
	}
	if IsCrawlerTrap(rawURL) {
		c.mu.Lock()
		if c.omissions != nil {
			c.omissions["crawler_trap"]++
		}
		c.mu.Unlock()
		if c.emit != nil {
			_ = c.emit("url_skipped", fmt.Sprintf("bounded by crawler trap heuristic: %s", rawURL), map[string]interface{}{
				"url":    rawURL,
				"reason": "skipped_crawler_trap",
			})
		}
		return nil, nil, nil
	}
	if c.seedRequestsOnly && c.db != nil {
		var status int
		_ = c.db.Conn().QueryRow(`SELECT COALESCE(json_extract(discovery_trail_json, '$.request_template.response_status'), 0) FROM endpoints WHERE scan_id = ? AND url = ? AND method = ?`, c.scanID, rawURL, method).Scan(&status)
		if status > 0 {
			return nil, nil, nil
		}
	}

	// Skip static binary assets (images, fonts, media, binary downloads, css)
	// without recording them as endpoints or counting them against MaxEndpoints.
	if isStaticMediaAsset(rawURL) {
		if c.seedRequestsOnly || source == SourceStaticRoot || depth > 2 {
			return nil, nil, nil
		}
		origin := DiagnosticOrigin(rawURL)
		if c.isSoft404Origin(origin) {
			return nil, nil, nil
		}
		var dirs []string
		c.mu.Lock()
		if c.staticDirsByOrigin == nil {
			c.staticDirsByOrigin = make(map[string]int)
		}
		if c.staticDirsByOrigin[origin] < 16 {
			for _, directoryURL := range staticAssetDirectoryURLs(rawURL, 1) {
				if c.staticDirsByOrigin[origin] >= 16 {
					break
				}
				normDir, normErr := NormalizeURL(directoryURL)
				if normErr != nil {
					continue
				}
				if _, alreadySeen := c.seen[crawlDedupeKey(http.MethodGet, normDir)]; alreadySeen {
					continue
				}
				c.staticDirsByOrigin[origin]++
				dirs = append(dirs, directoryURL)
			}
		}
		c.mu.Unlock()
		return nil, nil, dirs
	}

	// When a newly discovered linked host/subdomain is encountered, probe its API docs & robots.txt
	if u, err := url.Parse(rawURL); !c.seedRequestsOnly && err == nil && u.Host != "" {
		host := strings.ToLower(u.Hostname())
		c.mu.Lock()
		if _, seenHost := c.linkedHostsSeen[host]; !seenHost {
			c.linkedHostsSeen[host] = struct{}{}
			c.mu.Unlock()
			scheme := u.Scheme
			if scheme == "" {
				scheme = "https"
			}
			apiOrigin := scheme + "://" + u.Host
			for _, ep := range CommonAPIDocPaths(apiOrigin) {
				c.enqueueCandidate(ep.URL, ep.Method, depth, ep.Source, ep.Confidence, ep.WhyDiscovered, budget, nil, rawURL)
			}
			c.enqueueCandidate(apiOrigin+"/robots.txt", http.MethodGet, depth, SourceRobots, 0.85, "linked host robots.txt", budget, nil, rawURL)
		} else {
			c.mu.Unlock()
		}
	}

	norm, err := NormalizeURL(rawURL)
	if err != nil {
		return nil, nil, nil
	}
	key := crawlDedupeKey(method, norm)
	c.mu.Lock()
	if _, ok := c.seen[key]; ok {
		c.mu.Unlock()
		// A visited URL may later acquire a captured request. Deduplicate work,
		// not the richer evidence needed to replay it in subsequent phases.
		if tmpl != nil {
			rec := DiscoveredEndpoint{
				URL: rawURL, Method: method, NormalizedURL: norm, Source: source,
				Confidence: confidence, Depth: depth, WhyDiscovered: why,
				RequestTemplate: previewTemplate(rawURL, method, tmpl),
			}
			return nil, &rec, nil
		}
		return nil, nil, nil
	}
	// The hard endpoint cap applies to queued candidates, not only successfully
	// visited endpoints. Counting only c.discovered allowed a single page with a
	// huge link set to allocate an effectively unbounded queue before any of the
	// links had been fetched.
	if limit := c.cfg.MaxEndpointsLimit(); limit > 0 && len(c.seen) >= limit {
		if c.omissions != nil {
			c.omissions["endpoint_limit"]++
		}
		c.mu.Unlock()
		return nil, nil, nil
	}
	// Explicitly bounded crawls retain a per-route variant guard and route-family
	// clustering so faceted or repetitive routes cannot consume the budget.
	if c.discoveryIsBounded(budget) {
		acceptedQuery, isNewQueryKey := c.acceptQueryVariantWithKeyFlagLocked(norm, method)
		if !acceptedQuery {
			if c.omissions != nil {
				c.omissions["variant_limit"]++
			}
			c.mu.Unlock()
			return nil, nil, nil
		}
		if !c.acceptPathPatternLocked(norm, method, source, isNewQueryKey) {
			if c.omissions != nil {
				c.omissions["route_family_limit"]++
			}
			c.mu.Unlock()
			return nil, nil, nil
		}
	}
	c.seen[key] = struct{}{}
	c.mu.Unlock()

	ep := DiscoveredEndpoint{
		URL: rawURL, Method: method, NormalizedURL: norm, Source: source,
		Confidence: confidence, Depth: depth, WhyDiscovered: why,
		RequestTemplate: previewTemplate(rawURL, method, tmpl),
	}
	ep.Priority = ScoreEndpoint(ep)
	// Fetch entry pages before speculative API-doc paths consume the budget.
	if source == SourceSeed || source == SourceSeedIngest || why == "redirect landing page" {
		ep.Priority = 1000
	}
	var recordEp *DiscoveredEndpoint
	if !speculativePreRecordSkipped(source, method, why) {
		copyEp := ep
		recordEp = &copyEp
	}
	if method != http.MethodGet && method != http.MethodHead && method != http.MethodOptions {
		return nil, recordEp, nil
	}
	item := &queue.Item{
		URL: rawURL, Method: method, Priority: ep.Priority, Depth: depth,
		Source: string(source), Why: why, ParentURL: parentURL,
	}
	if tmpl != nil {
		item.Body = []byte(tmpl.Body)
		item.Headers = cloneHeaderMap(tmpl.Headers)
		if item.Headers == nil && tmpl.ContentType != "" {
			item.Headers = map[string]string{"Content-Type": tmpl.ContentType}
		}
		if method == http.MethodGet && tmpl.URL != "" {
			item.URL = tmpl.URL
		}
	}
	return item, recordEp, nil
}

func (c *Crawler) discoveryIsBounded(budget Budget) bool {
	return budget.MaxPages > 0 || budget.RequestBudget > 0 || c.cfg.MaxEndpointsLimit() > 0
}

// acceptQueryVariantLocked must be called with c.mu held.
func (c *Crawler) acceptQueryVariantLocked(normalizedURL, method string) bool {
	accepted, _ := c.acceptQueryVariantWithKeyFlagLocked(normalizedURL, method)
	return accepted
}

// acceptQueryVariantWithKeyFlagLocked must be called with c.mu held.
func (c *Crawler) acceptQueryVariantWithKeyFlagLocked(normalizedURL, method string) (accepted bool, isNewKey bool) {
	route, variant := routeQueryVariant(normalizedURL, method)
	if route == "" {
		return true, false
	}
	if c.queryVariants == nil {
		c.queryVariants = make(map[string]map[string]struct{})
	}
	variants := c.queryVariants[route]
	if variants == nil {
		variants = make(map[string]struct{})
		c.queryVariants[route] = variants
	}
	if _, exists := variants[variant]; exists {
		return true, false
	}
	if len(variants) >= maxRouteQueryVariants {
		return false, false
	}

	basePath, keys := routeBasePathAndKeys(normalizedURL, method)
	if basePath != "" && len(keys) > 0 {
		if c.pathQueryCounts == nil {
			c.pathQueryCounts = make(map[string]int)
		}
		if c.pathQueryKeys == nil {
			c.pathQueryKeys = make(map[string]map[string]struct{})
		}
		seenKeys := c.pathQueryKeys[basePath]
		if seenKeys == nil {
			seenKeys = make(map[string]struct{})
			c.pathQueryKeys[basePath] = seenKeys
		}
		for _, k := range keys {
			if _, ok := seenKeys[k]; !ok {
				isNewKey = true
				break
			}
		}
		count := c.pathQueryCounts[basePath]
		if isNewKey {
			if count >= maxPathQueryHardCap {
				return false, false
			}
		} else if count >= maxPathQueryVariants {
			return false, false
		}
		c.pathQueryCounts[basePath] = count + 1
		for _, k := range keys {
			seenKeys[k] = struct{}{}
		}
	}

	variants[variant] = struct{}{}
	return true, isNewKey
}

// acceptPathPatternLocked must be called with c.mu held.
func (c *Crawler) acceptPathPatternLocked(normalizedURL, method string, source DiscoverySource, hasNewQueryKey bool) bool {
	if hasNewQueryKey {
		return true
	}
	switch source {
	case SourceSeed, SourceSeedIngest, SourceForm, SourceBrowserXHR, SourceGraphQL, SourceWebSocket:
		return true
	}
	family, capLimit, ok := pathFamilyKey(normalizedURL, method)
	if !ok {
		return true
	}
	if c.pathPatternCounts == nil {
		c.pathPatternCounts = make(map[string]int)
	}
	if c.pathPatternCounts[family] >= capLimit {
		return false
	}
	c.pathPatternCounts[family]++
	return true
}

func previewTemplate(rawURL, method string, tmpl *RequestTemplate) *RequestTemplate {
	if tmpl == nil {
		return nil
	}
	out := *tmpl
	if out.URL == "" {
		out.URL = rawURL
	}
	if out.Method == "" {
		out.Method = method
	}
	return &out
}

func (c *Crawler) recordEndpoint(rawURL, method string, source DiscoverySource, confidence float64, depth int, why string, tmpl *RequestTemplate) {
	norm, err := NormalizeURL(rawURL)
	if err != nil {
		return
	}
	if tmpl != nil {
		copy := *tmpl
		// Captured headers are encrypted by storage for local replay.
		copy.ResponseHeaders = crawlerMetadataHeaders(copy.ResponseHeaders)
		if len(copy.ResponseBody) > 4096 {
			copy.ResponseBody = copy.ResponseBody[:4096] + "...[truncated]"
		}
		tmpl = &copy
	}

	isSeed := source == SourceSeed || source == SourceSeedIngest
	hasFailedStatus := tmpl != nil && (tmpl.ResponseStatus == 404 || tmpl.ResponseStatus == 410 ||
		tmpl.ResponseStatus == 429 || tmpl.ResponseStatus >= 500)

	// Exclude known missing, throttled and server-error routes from active
	// scanning. Keep 400 responses: API routes often need a request body.
	// Preserve failed seed status for coverage reporting, but remove failed
	// speculative discoveries from the endpoint inventory.
	if hasFailedStatus {
		if c.db != nil {
			if !isSeed {
				if _, err := c.db.Conn().Exec(
					"DELETE FROM endpoints WHERE scan_id = ? AND url = ? AND method = ? AND COALESCE(discovery_source,'') <> 'api_import'",
					c.scanID, rawURL, method,
				); err != nil {
					c.recordFailure()
				}
			}
			// Imported endpoints are retained, with the failed status attached so
			// later target queries can exclude them. Other failed links need no
			// extra insert/update before deletion.
			_, retainedErr := c.db.GetEndpointID(c.scanID, rawURL, method)
			if isSeed || retainedErr == nil {
				failed := DiscoveredEndpoint{
					URL: rawURL, Method: method, NormalizedURL: norm, Source: source,
					Confidence: confidence, Depth: depth, WhyDiscovered: why, RequestTemplate: tmpl,
				}
				if err := c.db.SaveDiscoveredEndpoint(c.scanID, failed); err != nil {
					c.recordFailure()
				}
			}
		}
		if !isSeed {
			key := dedupeKey(method, norm)
			c.mu.Lock()
			if _, alreadyRecorded := c.recorded[key]; alreadyRecorded {
				delete(c.recorded, key)
				if c.discovered > 0 {
					c.discovered--
				}
			}
			c.mu.Unlock()
		}
		return
	}

	// Discovery is retained even when depth, confidence or budget prevents a visit.

	ep := DiscoveredEndpoint{
		URL: rawURL, Method: method, NormalizedURL: norm, Source: source,
		Confidence: confidence, Depth: depth, WhyDiscovered: why, RequestTemplate: tmpl,
	}

	key := dedupeKey(method, norm)

	c.mu.Lock()
	_, alreadyRecorded := c.recorded[key]
	if runtimeDiscoverySource(source) {
		if _, seenAtRuntime := c.runtimeSeen[key]; !seenAtRuntime {
			c.runtimeSeen[key] = struct{}{}
			c.runtimeFound++
		}
	}
	c.mu.Unlock()

	if alreadyRecorded && tmpl == nil {
		return
	}

	if c.db != nil {
		if err := c.db.SaveDiscoveredEndpoint(c.scanID, ep); err != nil {
			c.recordFailure()
			_ = c.emit("scan_error", "crawler endpoint could not be persisted: "+err.Error(), map[string]interface{}{
				"scan_id": c.scanID, "phase": "crawling", "url": rawURL, "method": method,
			})
			return
		}
	}

	c.mu.Lock()
	if !alreadyRecorded {
		c.recorded[key] = struct{}{}
		c.discovered++
		c.eventBatch = append(c.eventBatch, map[string]interface{}{
			"url": norm, "method": method, "source": string(source), "confidence": confidence,
		})
	}
	shouldFlush := len(c.eventBatch) >= 25
	c.mu.Unlock()
	if shouldFlush {
		_ = c.flushEndpointEvents()
	}
}

func (c *Crawler) recordEndpointsBatch(eps []DiscoveredEndpoint) {
	if len(eps) == 0 {
		return
	}
	if len(eps) == 1 {
		ep := eps[0]
		c.recordEndpoint(ep.URL, ep.Method, ep.Source, ep.Confidence, ep.Depth, ep.WhyDiscovered, ep.RequestTemplate)
		return
	}
	type prepared struct {
		ep  DiscoveredEndpoint
		key string
	}
	var toPersist []prepared
	c.mu.Lock()
	for _, ep := range eps {
		norm := ep.NormalizedURL
		if norm == "" {
			var err error
			norm, err = NormalizeURL(ep.URL)
			if err != nil {
				continue
			}
			ep.NormalizedURL = norm
		}
		if ep.Method == "" {
			ep.Method = "GET"
		}
		if ep.RequestTemplate != nil {
			copyTmpl := *ep.RequestTemplate
			copyTmpl.ResponseHeaders = crawlerMetadataHeaders(copyTmpl.ResponseHeaders)
			if len(copyTmpl.ResponseBody) > 4096 {
				copyTmpl.ResponseBody = copyTmpl.ResponseBody[:4096] + "...[truncated]"
			}
			ep.RequestTemplate = &copyTmpl
		}
		key := dedupeKey(ep.Method, norm)
		_, alreadyRecorded := c.recorded[key]
		if runtimeDiscoverySource(ep.Source) {
			if _, seenAtRuntime := c.runtimeSeen[key]; !seenAtRuntime {
				c.runtimeSeen[key] = struct{}{}
				c.runtimeFound++
			}
		}
		if alreadyRecorded && ep.RequestTemplate == nil {
			continue
		}
		toPersist = append(toPersist, prepared{ep: ep, key: key})
	}
	c.mu.Unlock()

	if len(toPersist) == 0 {
		return
	}
	if c.db != nil {
		payload := make([]interface{}, len(toPersist))
		for i, item := range toPersist {
			payload[i] = item.ep
		}
		if err := c.db.SaveDiscoveredEndpointsBatch(c.scanID, payload); err != nil {
			c.recordFailure()
			_ = c.emit("scan_error", "crawler endpoints could not be persisted: "+err.Error(), map[string]interface{}{
				"scan_id": c.scanID, "phase": "crawling", "count": len(toPersist),
			})
			return
		}
	}

	c.mu.Lock()
	for _, item := range toPersist {
		if _, alreadyRecorded := c.recorded[item.key]; !alreadyRecorded {
			c.recorded[item.key] = struct{}{}
			c.discovered++
			c.eventBatch = append(c.eventBatch, map[string]interface{}{
				"url": item.ep.NormalizedURL, "method": item.ep.Method,
				"source": string(item.ep.Source), "confidence": item.ep.Confidence,
			})
		}
	}
	shouldFlush := len(c.eventBatch) >= 25
	c.mu.Unlock()
	if shouldFlush {
		_ = c.flushEndpointEvents()
	}
}

func (c *Crawler) deleteSpeculativeEndpoint(rawURL, method, norm string) {
	if c.db != nil {
		if _, err := c.db.Conn().Exec(
			"DELETE FROM endpoints WHERE scan_id = ? AND url = ? AND method = ? AND COALESCE(discovery_source,'') <> 'api_import'",
			c.scanID, rawURL, method,
		); err != nil {
			c.recordFailure()
		}
	}
	if norm == "" {
		return
	}
	key := dedupeKey(method, norm)
	c.mu.Lock()
	if _, alreadyRecorded := c.recorded[key]; alreadyRecorded {
		delete(c.recorded, key)
		if c.discovered > 0 {
			c.discovered--
		}
	}
	c.mu.Unlock()
}

// scanSecrets inspects a response body for leaked credentials and records each
// unique finding once per scan.
func (c *Crawler) scanSecrets(sourceURL, body string) {
	if !c.cfg.AllowsModule("secret_exposure") || body == "" {
		return
	}
	content := body
	if len(content) > maxSecretScanBytes {
		content = content[:maxSecretScanBytes]
	}
	for _, m := range secretscan.Detect(content) {
		if !secretscan.IsReportable(m) {
			continue
		}
		key := fmt.Sprintf("%s:%x", m.Kind, sha256.Sum256([]byte(m.Value)))
		c.mu.Lock()
		if _, ok := c.secretsSeen[key]; ok {
			c.mu.Unlock()
			continue
		}
		c.secretsSeen[key] = struct{}{}
		c.mu.Unlock()

		sev := secretscan.Severity(m.Confidence)
		title := "Secret exposed in response (" + m.Kind + ")"
		reportURL := crawlerMetadataURL(sourceURL)
		desc := m.Kind + " detected in response body: " + m.Value
		evidence := secretscan.EvidenceJSONWithResponse(m.Kind, m.Value, reportURL, m.Line, content)
		findingID, err := c.db.SaveFinding(c.scanID,
			title,
			sev,
			"secret_exposure",
			desc,
			reportURL, "", m.Confidence, evidence)
		if err != nil {
			c.mu.Lock()
			delete(c.secretsSeen, key)
			c.mu.Unlock()
			_ = c.emit("log", "passive secret finding could not be persisted", map[string]interface{}{
				"scan_id": c.scanID, "url": reportURL, "kind": m.Kind, "error": err.Error(),
			})
			continue
		}
		_ = c.emit("finding_detected", title, findingevent.Payload(findingevent.Data{
			FindingID: findingID, ScanID: c.scanID, Title: title, Severity: sev,
			VulnClass: "secret_exposure", Endpoint: reportURL, Location: "response_body",
			Method: "GET", Payload: m.Value, Signal: "passive_secret", Score: m.Confidence,
			Passive: true,
		}))
		_ = c.emit("secret_detected", m.Kind, map[string]interface{}{
			"scan_id": c.scanID, "kind": m.Kind, "value": m.Value, "redacted": m.Value,
			"url": reportURL, "confidence": m.Confidence, "line": m.Line,
			"severity": sev, "title": title,
			"vuln_class": "secret_exposure", "endpoint": reportURL,
		})
	}
}

var supplyChainBadDomains = []struct {
	domain string
	name   string
}{
	{"polyfill.io", "Polyfill.io Supply Chain Domain (CWE-829)"},
	{"bootcdn.net", "Compromised BootCDN Supply Chain Domain (CWE-829)"},
	{"bootcss.com", "Compromised BootCSS Supply Chain Domain (CWE-829)"},
	{"staticfile.org", "Compromised StaticFile Supply Chain Domain (CWE-829)"},
	{"staticfile.net", "Compromised StaticFile Supply Chain Domain (CWE-829)"},
	{"kuery.net", "Compromised Kuery.net Supply Chain Domain (CWE-829)"},
}

func (c *Crawler) scanSupplyChain(sourceURL, body string) {
	if body == "" || len(body) > maxSecretScanBytes {
		return
	}
	c.scanSupplyChainRefs(sourceURL, body, scriptReferences(body))
}

func (c *Crawler) scanSupplyChainRefs(sourceURL, body string, refs []scriptReference) {
	if body == "" || len(body) > maxSecretScanBytes || len(refs) == 0 {
		return
	}
	for _, bad := range supplyChainBadDomains {
		if refsReferenceDomain(refs, bad.domain) {
			key := "supply_chain|" + bad.domain
			c.mu.Lock()
			if _, ok := c.secretsSeen[key]; ok {
				c.mu.Unlock()
				continue
			}
			c.secretsSeen[key] = struct{}{}
			c.mu.Unlock()

			title := "Supply Chain Security Risk: " + bad.name
			sev := "high"
			desc := "The page references a known compromised third-party script/CDN domain (" + bad.domain + ") vulnerable to supply chain attacks (CWE-829)."
			evidenceBytes, _ := json.Marshal(map[string]interface{}{
				"module": "supply_chain", "signal": "compromised_supply_chain_domain",
				"payload": map[string]string{"value": bad.domain}, "location": "response_body",
				"request":          map[string]string{"method": "GET", "url": sourceURL},
				"resp_body":        body,
				"response_markers": []string{bad.domain}, "cwe": "CWE-829",
			})
			evidence := string(evidenceBytes)
			findingID, err := c.db.SaveFinding(c.scanID, title, sev, "supply_chain", desc, sourceURL, "", 0.95, evidence)
			if err == nil {
				_ = c.emit("finding_detected", title, findingevent.Payload(findingevent.Data{
					FindingID: findingID, ScanID: c.scanID, Title: title, Severity: sev,
					VulnClass: "supply_chain", Endpoint: sourceURL, Location: "script_source",
					Method: "GET", Payload: bad.domain, Signal: "compromised_supply_chain_domain", Score: 0.95,
					Passive: true,
				}))
			}
		}
	}
}

type scriptReference struct {
	src          string
	hasIntegrity bool
}

func scriptReferences(body string) []scriptReference {
	tokenizer := html.NewTokenizer(strings.NewReader(body))
	var refs []scriptReference
	for {
		tokenType := tokenizer.Next()
		if tokenType == html.ErrorToken {
			return refs
		}
		if tokenType != html.StartTagToken && tokenType != html.SelfClosingTagToken {
			continue
		}
		token := tokenizer.Token()
		if !strings.EqualFold(token.Data, "script") {
			continue
		}
		ref := scriptReference{}
		for _, attr := range token.Attr {
			switch strings.ToLower(attr.Key) {
			case "src":
				ref.src = strings.TrimSpace(attr.Val)
			case "integrity":
				ref.hasIntegrity = strings.TrimSpace(attr.Val) != ""
			}
		}
		if ref.src != "" {
			refs = append(refs, ref)
		}
	}
}

func (c *Crawler) scanThirdPartyScriptIntegrity(sourceURL, body string) {
	if body == "" || len(body) > maxSecretScanBytes {
		return
	}
	c.scanThirdPartyScriptIntegrityRefs(sourceURL, body, scriptReferences(body))
}

func (c *Crawler) scanThirdPartyScriptIntegrityRefs(sourceURL, body string, refs []scriptReference) {
	if body == "" || len(body) > maxSecretScanBytes || len(refs) == 0 {
		return
	}
	page, err := url.Parse(sourceURL)
	if err != nil || page.Hostname() == "" {
		return
	}
	for _, ref := range refs {
		if ref.hasIntegrity {
			continue
		}
		src := ref.src
		if src == "" {
			continue
		}
		scriptURL, err := page.Parse(src)
		if err != nil || scriptURL.Hostname() == "" || sameHost(scriptURL.Hostname(), page.Hostname()) {
			continue
		}
		// Known compromised CDNs are already reported with a higher-confidence,
		// high-severity signal.  Do not add a weaker duplicate.
		if isKnownSupplyChainDomain(scriptURL.Hostname()) {
			continue
		}
		key := "third_party_script_without_sri|" + strings.ToLower(scriptURL.String())
		c.mu.Lock()
		if _, ok := c.secretsSeen[key]; ok {
			c.mu.Unlock()
			continue
		}
		c.secretsSeen[key] = struct{}{}
		c.mu.Unlock()

		title := "Third-party script is missing Subresource Integrity"
		desc := "The page loads a third-party script without an integrity attribute. A compromised CDN or package publisher could alter code executed by visitors."
		marker := src
		evidenceBytes, _ := json.Marshal(map[string]interface{}{
			"module": "supply_chain", "signal": "third_party_script_missing_sri",
			"payload": map[string]string{"value": marker}, "location": "response_body",
			"request":          map[string]string{"method": "GET", "url": sourceURL},
			"resp_body":        body,
			"response_markers": []string{marker}, "script_url": scriptURL.String(),
			"control": "subresource_integrity", "cwe": "CWE-353",
		})
		evidence := string(evidenceBytes)
		findingID, err := c.db.SaveFinding(c.scanID, title, "low", "supply_chain", desc, sourceURL, "", 0.78, evidence)
		if err != nil {
			_ = c.emit("log", "passive SRI finding could not be persisted", map[string]interface{}{
				"scan_id": c.scanID, "url": sourceURL, "script_url": scriptURL.String(), "error": err.Error(),
			})
			continue
		}
		_ = c.emit("finding_detected", title, findingevent.Payload(findingevent.Data{
			FindingID: findingID, ScanID: c.scanID, Title: title, Severity: "low",
			VulnClass: "supply_chain", Endpoint: sourceURL, Location: "script_source",
			Method: "GET", Payload: scriptURL.String(), Signal: "third_party_script_missing_sri", Score: 0.78,
			Passive: true,
		}))
	}
}

func sameHost(left, right string) bool {
	return strings.EqualFold(strings.TrimSuffix(left, "."), strings.TrimSuffix(right, "."))
}

func isKnownSupplyChainDomain(host string) bool {
	host = strings.ToLower(host)
	for _, bad := range supplyChainBadDomains {
		if host == bad.domain || strings.HasSuffix(host, "."+bad.domain) {
			return true
		}
	}
	return false
}

// responseReferencesDomain accepts an actual URL reference, not a domain name
// merely mentioned in prose, a comment, or an example string.
func responseReferencesDomain(body, domain string) bool {
	return refsReferenceDomain(scriptReferences(body), domain)
}

func refsReferenceDomain(refs []scriptReference, domain string) bool {
	domain = strings.ToLower(domain)
	for _, ref := range refs {
		raw := ref.src
		if strings.HasPrefix(raw, "//") {
			raw = "https:" + raw
		}
		u, err := url.Parse(raw)
		if err != nil {
			continue
		}
		host := strings.ToLower(u.Hostname())
		if host == domain || strings.HasSuffix(host, "."+domain) {
			return true
		}
	}
	return false
}

func (c *Crawler) flushEndpointEvents() error {
	c.mu.Lock()
	batch := c.eventBatch
	c.eventBatch = nil
	c.mu.Unlock()
	if len(batch) == 0 {
		return nil
	}
	return c.emit("endpoint_discovered", "endpoint batch", map[string]interface{}{
		"scan_id": c.scanID, "count": len(batch), "endpoints": batch,
	})
}

func (c *Crawler) budgetExceeded(budget Budget) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	if budget.MaxPages > 0 && c.requestsMade >= budget.MaxPages {
		return true
	}
	if budget.RequestBudget > 0 && c.requestsMade >= budget.RequestBudget {
		return true
	}
	if budget.TimeBudget > 0 && time.Since(c.startedAt) >= budget.TimeBudget {
		return true
	}
	return false
}

func (c *Crawler) stopReason(budget Budget) string {
	c.mu.Lock()
	defer c.mu.Unlock()
	if budget.MaxPages > 0 && c.requestsMade >= budget.MaxPages {
		return "max_pages_reached"
	}
	if budget.RequestBudget > 0 && c.requestsMade >= budget.RequestBudget {
		return "crawler_request_budget_reached"
	}
	if budget.TimeBudget > 0 && time.Since(c.startedAt) >= budget.TimeBudget {
		return "time_budget_reached"
	}
	return "worker_or_context_stopped"
}

func (c *Crawler) reserveRequest(budget Budget) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	if budget.MaxPages > 0 && c.requestsMade >= budget.MaxPages {
		return false
	}
	if budget.RequestBudget > 0 && c.requestsMade >= budget.RequestBudget {
		return false
	}
	if budget.TimeBudget > 0 && time.Since(c.startedAt) >= budget.TimeBudget {
		return false
	}
	c.requestsMade++
	return true
}

func isNonHTMLContentType(lowerCT string) bool {
	if lowerCT == "" {
		return false
	}
	if strings.Contains(lowerCT, "xhtml") {
		return false
	}
	for _, marker := range []string{
		"javascript", "ecmascript", "json", "text/css", "text/plain",
		"image/", "font/", "audio/", "video/",
		"application/octet-stream", "application/pdf", "application/wasm",
		"xml",
	} {
		if strings.Contains(lowerCT, marker) {
			return true
		}
	}
	return false
}

func isHTMLContentOrSniff(lowerCT, body string) bool {
	if strings.Contains(lowerCT, "html") || strings.Contains(lowerCT, "xhtml") {
		return true
	}
	if isNonHTMLContentType(lowerCT) {
		return false
	}
	lowerBody := strings.ToLower(body)
	for _, marker := range []string{
		"<html", "<!doctype", "<body", "<head", "<div", "<table",
		"<form", "<a ", "<a\n", "<a\t", "<script", "<link", "<iframe", "<!--",
	} {
		if strings.Contains(lowerBody, marker) {
			return true
		}
	}
	return false
}

func docHasScriptTags(body string) bool {
	return strings.Contains(strings.ToLower(body), "<script")
}

func (c *Crawler) capBoundedSitemapEntries(eps []DiscoveredEndpoint, maxPages int) []DiscoveredEndpoint {
	if len(eps) == 0 {
		return nil
	}
	out := make([]DiscoveredEndpoint, 0, len(eps))
	c.mu.Lock()
	defer c.mu.Unlock()
	for _, ep := range eps {
		lower := strings.ToLower(ep.URL)
		if strings.Contains(lower, "sitemap") && strings.HasSuffix(lower, ".xml") {
			out = append(out, ep)
			continue
		}
		if c.sitemapURLsAccepted >= maxPages {
			if c.omissions != nil {
				c.omissions["sitemap_limit"]++
			}
			continue
		}
		c.sitemapURLsAccepted++
		out = append(out, ep)
	}
	return out
}

func (c *Crawler) allowDeniedBrowserAttempt(origin string) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	if state := c.origins[origin]; state != nil && state.content > 0 {
		return false
	}
	if c.browserDeniedByOrigin == nil {
		c.browserDeniedByOrigin = make(map[string]int)
	}
	if c.browserDeniedByOrigin[origin] >= 3 {
		return false
	}
	c.browserDeniedByOrigin[origin]++
	return true
}

func (c *Crawler) allowBrowserRender(rawURL, origin string, source DiscoverySource, budget Budget) bool {
	if source == SourceSeed || source == SourceSeedIngest || !c.discoveryIsBounded(budget) {
		return true
	}
	const (
		maxBrowserRendersPerOrigin = 25
		maxBrowserRendersPerRoute  = 2
	)
	routeKey := rawURL
	if norm, err := NormalizeURL(rawURL); err == nil {
		if family, _, ok := pathFamilyKey(norm, http.MethodGet); ok {
			routeKey = family
		} else if base, _ := routeBasePathAndKeys(norm, http.MethodGet); base != "" {
			routeKey = base
		} else {
			routeKey = norm
		}
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.browserRendersByOrigin == nil {
		c.browserRendersByOrigin = make(map[string]int)
	}
	if c.browserRenderedRoutes == nil {
		c.browserRenderedRoutes = make(map[string]int)
	}
	if c.browserRendersByOrigin[origin] >= maxBrowserRendersPerOrigin {
		return false
	}
	if c.browserRenderedRoutes[routeKey] >= maxBrowserRendersPerRoute {
		return false
	}
	c.browserRendersByOrigin[origin]++
	c.browserRenderedRoutes[routeKey]++
	return true
}

func usableApplicationSource(source DiscoverySource) bool {
	return source != SourceRobots && source != SourceSitemap && source != SourceScript && source != SourceAPIDoc
}

func isHTMLDocumentResponse(headers map[string]string, body string) bool {
	for name, value := range headers {
		if strings.EqualFold(name, "Content-Type") && strings.Contains(strings.ToLower(value), "text/html") {
			return true
		}
	}
	preview := strings.ToLower(strings.TrimSpace(body))
	if len(preview) > 1024 {
		preview = preview[:1024]
	}
	return strings.Contains(preview, "<!doctype html") || strings.Contains(preview, "<html") ||
		strings.Contains(preview, "<head") || strings.Contains(preview, "<body")
}

func (c *Crawler) Stats() (pages, requests, discovered int) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.pagesVisited, c.requestsMade, c.discovered
}

func (c *Crawler) recordFailure() {
	c.mu.Lock()
	c.failures++
	c.mu.Unlock()
}

func (c *Crawler) failureCount() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.failures
}

// RuntimeCoverage reports unique API and realtime endpoints observed by the
// instrumented browser. This makes authenticated SPA coverage independently
// measurable from static link and JavaScript extraction.
func (c *Crawler) RuntimeCoverage() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.runtimeFound
}

func (c *Crawler) browserAttemptCount() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.browserAttempts
}

func (c *Crawler) browserRecoveryCount() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.browserRecovered
}

func runtimeDiscoverySource(source DiscoverySource) bool {
	switch source {
	case SourceBrowserXHR, SourceGraphQL, SourceWebSocket, SourceEventSource:
		return true
	default:
		return false
	}
}

func isStaticMediaAsset(rawURL string) bool {
	u, err := url.Parse(rawURL)
	if err != nil {
		return false
	}
	clean := strings.ToLower(u.Path)
	if i := strings.IndexAny(clean, "?#"); i >= 0 {
		clean = clean[:i]
	}
	for _, ext := range staticNoiseExtensions {
		if strings.HasSuffix(clean, ext) {
			return true
		}
	}
	return false
}

func staticAssetDirectoryURLs(rawURL string, limit int) []string {
	if limit <= 0 {
		return nil
	}
	u, err := url.Parse(rawURL)
	if err != nil || u.Scheme == "" || u.Host == "" || u.Path == "" {
		return nil
	}
	dir := pathpkg.Dir(u.Path)
	var out []string
	seen := make(map[string]struct{})
	for len(out) < limit && dir != "." && dir != "/" && dir != "" {
		candidate := *u
		candidate.Path = strings.TrimSuffix(dir, "/") + "/"
		candidate.RawPath = ""
		candidate.RawQuery = ""
		candidate.Fragment = ""
		value := candidate.String()
		if _, ok := seen[value]; !ok {
			seen[value] = struct{}{}
			out = append(out, value)
		}
		dir = pathpkg.Dir(dir)
	}
	return out
}

func isApexWwwPair(h1, h2 string) bool {
	h1 = strings.ToLower(strings.TrimSpace(h1))
	h2 = strings.ToLower(strings.TrimSpace(h2))
	if h1 == h2 || h1 == "" || h2 == "" {
		return false
	}
	return h1 == "www."+h2 || h2 == "www."+h1
}

func (c *Crawler) tryAdoptRedirectHost(targetHost, originHost, reason string) {
	targetHost = strings.ToLower(strings.TrimSpace(targetHost))
	originHost = strings.ToLower(strings.TrimSpace(originHost))
	if targetHost == "" || originHost == "" || targetHost == originHost || c.scope == nil {
		return
	}
	// By default, only canonical apex <-> www pairs are adopted automatically.
	// Wider same-root subdomain adoption requires explicit cfg.AutoAdoptSameRootRedirects.
	allowed := isApexWwwPair(targetHost, originHost)
	if !allowed && c.cfg.AutoAdoptSameRootRedirects && scope.SameRootDomain(targetHost, originHost) {
		allowed = true
	}
	if allowed {
		c.scope.AdoptHost(targetHost)
		if c.emit != nil {
			_ = c.emit("scope_expanded", fmt.Sprintf("adopted redirect host %s from %s (%s)", targetHost, originHost, reason), map[string]interface{}{
				"adopted_host": targetHost,
				"origin_host":  originHost,
				"reason":       reason,
			})
		}
	}
}
