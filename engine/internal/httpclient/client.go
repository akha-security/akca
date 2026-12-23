package httpclient

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/akha-security/akca/engine/internal/config"
	"github.com/akha-security/akca/engine/internal/ratelimit"
	"github.com/akha-security/akca/engine/internal/scope"
)

type RequestRecord struct {
	Method  string            `json:"method"`
	URL     string            `json:"url"`
	Headers map[string]string `json:"headers"`
	Body    string            `json:"body,omitempty"`
}

type ResponseRecord struct {
	StatusCode    int               `json:"status_code"`
	Headers       map[string]string `json:"headers"`
	Body          string            `json:"body,omitempty"`
	BodyTruncated bool              `json:"body_truncated,omitempty"`
	WAFBlocked    bool              `json:"waf_blocked,omitempty"`
	Duration      time.Duration     `json:"duration"`
	FinalURL      string            `json:"final_url,omitempty"`
	Redirected    bool              `json:"redirected,omitempty"`
	InitialStatus int               `json:"initial_status,omitempty"`
}

type RequestResponse struct {
	ExchangeID string         `json:"exchange_id,omitempty"`
	Request    RequestRecord  `json:"request"`
	Response   ResponseRecord `json:"response"`
}

var exchangeSequence atomic.Uint64

const wireRequestTimeout = 30 * time.Second

type expectedRateLimitContextKey struct{}

// WithExpectedRateLimitResponse marks deliberate rate-limit verification
// traffic. A 429 remains visible to the caller as evidence, but it must not be
// mistaken for an unexpected WAF ban that globally parks unrelated modules.
func WithExpectedRateLimitResponse(ctx context.Context) context.Context {
	return context.WithValue(ctx, expectedRateLimitContextKey{}, true)
}

func expectsRateLimitResponse(ctx context.Context) bool {
	value, _ := ctx.Value(expectedRateLimitContextKey{}).(bool)
	return value
}

func StampExchange(rr *RequestResponse) {
	if rr.ExchangeID == "" {
		rr.ExchangeID = fmt.Sprintf("exchange-%d", exchangeSequence.Add(1))
	}
}

type Client struct {
	healthyProbe                       map[string]string
	hostBaseURL                        map[string]string
	recoveryAttempted                  map[string]bool
	httpClient                         *http.Client
	baseTransport                      http.RoundTripper
	scope                              *scope.Engine
	limiter                            *ratelimit.Limiter
	cfg                                config.ScanConfig
	sessionMu                          sync.RWMutex
	credentialOrigin                   string
	browserDomainMu                    sync.RWMutex
	browserDomains                     map[string]struct{}
	uaMu                               sync.Mutex
	uaIndex                            int
	blockMu                            sync.Mutex
	hostBlocks                         map[string]int
	hostHealthy                        map[string]int
	blockedUntil                       map[string]time.Time
	activeWAFHits                      map[string]int
	lastBanProbe                       map[string]time.Time
	ipBanned                           map[string]bool
	banProbeActive                     map[string]bool
	trafficMu                          sync.Mutex
	globalLimit, hostLimit, activeHTTP int
	activeHosts                        map[string]int
	trafficChanged                     chan struct{}
	aimd                               *ratelimit.HostAIMDController
	OnRequest                          func(err bool)
	OnWAFObserved                      func(host string, status int, headers map[string]string, body string)
	requestCount                       atomic.Int64
	logicalProbes                      atomic.Int64
	networkAttempts                    atomic.Int64
}

// RemainingBudget returns the remaining request budget when RequestBudget is
// configured (> 0), or 0 when unbounded.
func (c *Client) RemainingBudget() int {
	if c == nil || c.cfg.RequestBudget <= 0 {
		return 0
	}
	rem := c.cfg.RequestBudget - int(c.networkAttempts.Load())
	if rem < 0 {
		return 0
	}
	return rem
}

func limiterHostFromOrigin(origin string) string {
	u, err := url.Parse(origin)
	if err == nil && u.Hostname() != "" {
		return strings.ToLower(u.Hostname())
	}
	return strings.ToLower(strings.TrimSpace(origin))
}

func canonicalHostFromOrigin(origin string) string {
	u, err := url.Parse(origin)
	if err != nil || u.Hostname() == "" {
		return strings.ToLower(strings.TrimSpace(origin))
	}
	hostname := strings.ToLower(u.Hostname())
	port := strings.TrimSpace(u.Port())
	if port != "" && !((strings.EqualFold(u.Scheme, "http") && port == "80") || (strings.EqualFold(u.Scheme, "https") && port == "443")) {
		if strings.Contains(hostname, ":") {
			return "[" + hostname + "]:" + port
		}
		return hostname + ":" + port
	}
	if strings.Contains(hostname, ":") {
		return "[" + hostname + "]"
	}
	return hostname
}

func (c *Client) HTTPClient() *http.Client {
	if c == nil {
		return nil
	}
	return c.httpClient
}

// IsLiveNetworkClient lets higher-level schedulers apply deliberate pacing to
// noisy enumeration modules without slowing deterministic in-memory clients.
func (c *Client) IsLiveNetworkClient() bool { return true }

func (c *Client) TotalRequests() int64 {
	if c == nil {
		return 0
	}
	return c.networkAttempts.Load()
}

func (c *Client) NetworkAttempts() int64 {
	if c == nil {
		return 0
	}
	return c.networkAttempts.Load()
}

func (c *Client) LogicalProbes() int64 {
	if c == nil {
		return 0
	}
	return c.logicalProbes.Load()
}

func New(cfg config.ScanConfig, scopeEngine *scope.Engine, limiter *ratelimit.Limiter) (*Client, error) {
	if limiter == nil {
		limiter = ratelimit.New(cfg.GlobalRateLimit, cfg.PerHostRateLimit)
	}
	proxyURL, err := config.NormalizeProxyURL(cfg.ProxyURL)
	if err != nil {
		return nil, err
	}
	cfg.ProxyURL = proxyURL
	transport := cfg.TestRoundTripper
	if transport == nil {
		base := &http.Transport{
			DialContext: (&net.Dialer{
				Timeout:   10 * time.Second,
				KeepAlive: 30 * time.Second,
			}).DialContext,
			TLSHandshakeTimeout:   10 * time.Second,
			ResponseHeaderTimeout: 20 * time.Second,
			ExpectContinueTimeout: 1 * time.Second,
			MaxIdleConns:          100,
			MaxIdleConnsPerHost:   100,
			IdleConnTimeout:       90 * time.Second,
			ForceAttemptHTTP2:     !cfg.ForceHTTP1,
			TLSClientConfig: &tls.Config{
				InsecureSkipVerify: cfg.InsecureSkipVerify,
				MinVersion:         tls.VersionTLS10,
				MaxVersion:         tls.VersionTLS13,
			},
		}
		if cfg.ForceHTTP1 {
			base.TLSNextProto = map[string]func(string, *tls.Conn) http.RoundTripper{}
		}
		transport = base
		if cfg.ProxyURL != "" {
			u, err := url.Parse(cfg.ProxyURL)
			if err != nil {
				return nil, err
			}
			base.Proxy = http.ProxyURL(u)
		}
	}
	c := &Client{
		scope:          scopeEngine,
		limiter:        limiter,
		cfg:            cfg,
		baseTransport:  transport,
		hostBaseURL:    make(map[string]string),
		hostBlocks:     make(map[string]int),
		hostHealthy:    make(map[string]int),
		blockedUntil:   make(map[string]time.Time),
		activeWAFHits:  make(map[string]int),
		lastBanProbe:   make(map[string]time.Time),
		ipBanned:       make(map[string]bool),
		banProbeActive: make(map[string]bool),
		browserDomains: make(map[string]struct{}),
		globalLimit:    cfg.MaxConcurrency, hostLimit: cfg.PerHostConcurrency,
		aimd: ratelimit.NewHostAIMDController(cfg.PerHostConcurrency, limiter),
	}
	for _, domain := range cfg.BrowserResourceDomains {
		if domain = strings.ToLower(strings.TrimSpace(domain)); domain != "" {
			c.browserDomains[domain] = struct{}{}
		}
	}
	wireTransport := NewWireTransport(transport, limiter, &c.networkAttempts, cfg.RequestBudget)
	wireTransport.hostGate = c.waitForHostCircuit
	wireTransport.admit = c.acquireHTTP
	c.httpClient = &http.Client{
		Timeout:   wireRequestTimeout,
		Transport: wireTransport,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if !cfg.FollowRedirects || redirectsDisabled(req.Context()) {
				return http.ErrUseLastResponse
			}
			if len(via) >= 10 {
				return fmt.Errorf("too many redirects")
			}
			// Never follow a redirect to an out-of-scope host; keep the
			// last (3xx) response so callers can still inspect Location.
			if scopeEngine != nil && !scopeEngine.IsInScope(req.URL.String()) {
				return http.ErrUseLastResponse
			}
			// Strip sensitive authentication headers on cross-origin redirects or HTTPS->HTTP downgrade
			if len(via) > 0 && shouldStripAuthOnRedirect(via[len(via)-1].URL, req.URL) {
				for k := range req.Header {
					if isAuthenticationHeader(k) {
						req.Header.Del(k)
					}
				}
			}
			return nil
		},
	}
	return c, nil
}

func (c *Client) SetSession(cookies map[string]string, headers map[string]string) {
	c.sessionMu.Lock()
	defer c.sessionMu.Unlock()
	if cookies != nil {
		c.cfg.SessionCookies = cloneStringMap(cookies)
	}
	if headers != nil {
		c.cfg.CustomHeaders = cloneStringMap(headers)
	}
}

func (c *Client) Do(ctx context.Context, method, rawURL string, body []byte, headers map[string]string) (RequestResponse, error) {
	return c.do(ctx, method, rawURL, body, headers, true, false)
}

type noRedirectsKey struct{}

// WithoutRedirects keeps one probe on its exact URL without changing the
// shared client's redirect policy for concurrently running scan modules.
func WithoutRedirects(ctx context.Context) context.Context {
	return context.WithValue(ctx, noRedirectsKey{}, true)
}

func redirectsDisabled(ctx context.Context) bool {
	disabled, _ := ctx.Value(noRedirectsKey{}).(bool)
	return disabled
}

// DoWithoutSession executes a request without configured authentication headers
// or cookies. Authentication checks use this to produce a genuinely anonymous
// comparison instead of an authenticated request with an empty Cookie header.
func (c *Client) DoWithoutSession(ctx context.Context, method, rawURL string, body []byte, headers map[string]string) (RequestResponse, error) {
	return c.do(ctx, method, rawURL, body, headers, false, false)
}

// DoWithAuthProfile applies authentication only to this request. It never
// mutates the shared client session used by concurrent scanner workers.
func (c *Client) DoWithAuthProfile(ctx context.Context, method, rawURL string, body []byte, headers map[string]string,
	profile config.AuthProfile) (RequestResponse, error) {
	explicit := MergeHeaders(nil, headers)
	for key := range explicit {
		if isAuthenticationHeader(key) {
			delete(explicit, key)
		}
	}
	explicit = MergeHeaders(explicit, profile.Headers)
	if len(profile.Cookies) > 0 {
		parts := make([]string, 0, len(profile.Cookies))
		for key, value := range profile.Cookies {
			parts = append(parts, key+"="+value)
		}
		sort.Strings(parts)
		explicit = MergeHeaders(explicit, map[string]string{"Cookie": strings.Join(parts, "; ")})
	}
	return c.do(ctx, method, rawURL, body, explicit, false, true)
}

func (c *Client) do(ctx context.Context, method, rawURL string, body []byte, headers map[string]string,
	includeSession, allowExplicitAuth bool) (RequestResponse, error) {
	if !c.scope.IsInScope(rawURL) {
		return RequestResponse{}, fmt.Errorf("scope blocked: %s", c.scope.Explain(rawURL))
	}

	u, err := url.Parse(rawURL)
	if err != nil {
		return RequestResponse{}, err
	}
	c.recordHostBase(u)
	if err := c.waitForHostCircuit(ctx, originKey(u)); err != nil {
		return RequestResponse{}, err
	}

	var resp *http.Response
	var req *http.Request
	var started time.Time
	var exchange wireExchange
	// The raw client keeps its whole-operation timeout for external callers.
	// Managed requests start the timeout at the wire, after cooldown and queues.
	client := *c.httpClient
	client.Timeout = 0

	c.logicalProbes.Add(1)
	c.requestCount.Add(1)
	if c.cfg.RequestBudget > 0 && c.networkAttempts.Load() >= int64(c.cfg.RequestBudget) {
		return RequestResponse{}, fmt.Errorf("global request budget exhausted after %d requests", c.cfg.RequestBudget)
	}

	for attempt := 0; attempt < 3; attempt++ {
		if ctx.Err() != nil {
			return RequestResponse{}, ctx.Err()
		}

		var bodyReader io.Reader
		if len(body) > 0 {
			bodyReader = bytes.NewReader(body)
		}
		var newReqErr error
		exchange = wireExchange{}
		requestCtx := context.WithValue(ctx, wireExchangeKey{}, &exchange)
		req, newReqErr = http.NewRequestWithContext(requestCtx, method, rawURL, bodyReader)
		if newReqErr != nil {
			return RequestResponse{}, newReqErr
		}

		c.sessionMu.RLock()
		customHeaders := cloneStringMap(c.cfg.CustomHeaders)
		sessionCookies := cloneStringMap(c.cfg.SessionCookies)
		c.sessionMu.RUnlock()
		for k, v := range MergeHeaders(nil, customHeaders) {
			if !includeSession && isAuthenticationHeader(k) {
				continue
			}
			setRequestHeader(req, k, v)
		}
		for k, v := range MergeHeaders(nil, headers) {
			if !includeSession && !allowExplicitAuth && isAuthenticationHeader(k) {
				continue
			}
			setRequestHeader(req, k, v)
		}
		if includeSession {
			cookieNames := make(map[string]bool)
			for _, cookie := range req.Cookies() {
				cookieNames[cookie.Name] = true
			}
			_, cookieExplicit := req.Header["Cookie"]
			for k, v := range sessionCookies {
				if !cookieNames[k] && !(cookieExplicit && req.Header.Get("Cookie") == "") {
					req.AddCookie(&http.Cookie{Name: k, Value: v})
				}
			}
		}
		if !c.credentialsAllowed(req.URL) {
			for name := range req.Header {
				if isAuthenticationHeader(name) {
					req.Header.Del(name)
				}
			}
		}
		if req.Header.Get("Accept") == "" {
			req.Header.Set("Accept", "*/*")
		}
		if req.Header.Get("Accept-Language") == "" {
			req.Header.Set("Accept-Language", "en-US,en;q=0.9")
		}

		if _, explicit := req.Header["User-Agent"]; !explicit {
			req.Header.Set("User-Agent", c.pickUserAgent())
		}
		if c.cfg.EnableWAFBypassHeaders {
			c.applyWafBypassHeaders(req)
		}

		started = time.Now()
		resp, err = client.Do(req)
		if c.OnRequest != nil {
			c.OnRequest(err != nil)
		}

		if err != nil {
			errMsg := strings.ToLower(err.Error())
			if c.aimd != nil && !errors.Is(err, context.Canceled) && !errors.Is(err, ErrHostDeferred) &&
				!strings.Contains(errMsg, "budget") && !strings.Contains(errMsg, "scope") {
				c.aimd.RecordOutcome(limiterHostFromOrigin(originKey(u)), time.Since(started), 0, true)
			}
			if errors.Is(err, ErrHostDeferred) || strings.Contains(err.Error(), "request budget exhausted") || isTimeoutErr(err) || !isSafeMethod(method) || attempt == 2 {
				return RequestResponse{}, c.proxyError(err)
			}
			select {
			case <-ctx.Done():
				return RequestResponse{}, ctx.Err()
			case <-time.After(500 * time.Millisecond):
			}
			continue
		}

		// Handle WAF rate limiting — 429 is preserved as evidence and not retried,
		// but future requests on this host/limiter are slowed down.
		if resp.StatusCode == http.StatusTooManyRequests {
			if !expectsRateLimitResponse(ctx) {
				if c.limiter != nil {
					c.limiter.SetHostWAFSlowDown(limiterHostFromOrigin(originKey(u)), 5.0)
				}
				// Many WAFs omit Retry-After. Treat the first unexpected 429 as a real
				// host-pressure signal instead of letting queued workers continue.
				cooldown := retryAfterDuration(resp.Header.Get("Retry-After"), 30*time.Second)
				if cooldown < 30*time.Second {
					cooldown = 30 * time.Second
				}
				c.markIPBanned(originKey(u), cooldown)
			}
			break
		}

		if resp.StatusCode >= 520 && resp.StatusCode <= 527 {
			c.recordHostBlock(originKey(u), 15*time.Second)
			if c.limiter != nil {
				c.limiter.SetHostWAFSlowDown(limiterHostFromOrigin(originKey(u)), 3.0)
			}
			if !isSafeMethod(method) || attempt == 2 || c.discoveryDeferred(ctx, originKey(u)) {
				break
			}
			resp.Body.Close()
			if err := c.waitForHostCircuit(ctx, originKey(u)); err != nil {
				return RequestResponse{}, err
			}

			select {
			case <-ctx.Done():
				return RequestResponse{}, ctx.Err()
			case <-time.After(3 * time.Second):
			}
			continue
		}

		break
	}

	if err != nil {
		return RequestResponse{}, c.proxyError(err)
	}
	defer resp.Body.Close()

	const maxBodyBytes = 2 << 20
	respBody, err := io.ReadAll(io.LimitReader(resp.Body, maxBodyBytes+1))
	if err != nil {
		return RequestResponse{}, err
	}
	bodyTruncated := false
	if len(respBody) > maxBodyBytes {
		respBody = respBody[:maxBodyBytes]
		bodyTruncated = true
	}
	// A clean verification probe needs its own admission slot.
	_ = resp.Body.Close()
	wafBlocked := activeWAFBlockResponse(resp.StatusCode, resp.Header, string(respBody))
	if c.OnWAFObserved != nil && (wafBlocked || resp.StatusCode == http.StatusTooManyRequests || strings.EqualFold(resp.Header.Get("cf-mitigated"), "challenge")) {
		c.OnWAFObserved(canonicalHostFromOrigin(originKey(u)), resp.StatusCode, cloneHeaders(resp.Header), string(respBody))
	}
	if resp.StatusCode != http.StatusTooManyRequests && wafBlocked {
		cooldown := retryAfterDuration(resp.Header.Get("Retry-After"), 30*time.Second)
		if cooldown < 30*time.Second {
			cooldown = 30 * time.Second
		}
		if isActiveScan(ctx) {
			// During active payload testing, a WAF 403 usually blocks only the
			// attack string. Verify against a clean request before parking the host.
			c.handleActiveWAFBlock(ctx, u, cooldown)
		} else {
			if c.limiter != nil {
				c.limiter.SetHostWAFSlowDown(limiterHostFromOrigin(originKey(u)), 5.0)
			}
			c.recordHostBlock(originKey(u), cooldown)
		}
	} else {
		if isActiveScan(ctx) {
			c.resetActiveWAFHits(originKey(u))
		}
		if resp.StatusCode >= 200 && resp.StatusCode < 300 {
			if c.recordSuccessfulRequest(originKey(u), method, rawURL) && c.limiter != nil {
				c.limiter.DecayHostWAFSlowDown(limiterHostFromOrigin(originKey(u)), 0.10)
			}
		}
	}

	redirected := false
	initialStatus := resp.StatusCode
	finalURL := rawURL
	if resp.Request != nil && resp.Request.URL != nil {
		finalURL = resp.Request.URL.String()
	}
	if resp.Request != nil && resp.Request.Response != nil {
		redirected = true
		cur := resp.Request.Response
		for cur != nil {
			initialStatus = cur.StatusCode
			if cur.Request != nil && cur.Request.Response != nil {
				cur = cur.Request.Response
			} else {
				break
			}
		}
	}

	requestHeaders := cloneHeaders(req.Header)
	if req.Host != "" && !strings.EqualFold(req.Host, req.URL.Host) {
		requestHeaders["Host"] = req.Host
	}
	rr := RequestResponse{
		Request: RequestRecord{
			Method:  method,
			URL:     rawURL,
			Headers: requestHeaders,
			Body:    string(body),
		},
		Response: ResponseRecord{
			StatusCode:    resp.StatusCode,
			Headers:       cloneHeaders(resp.Header),
			Body:          string(respBody),
			BodyTruncated: bodyTruncated,
			WAFBlocked:    wafBlocked,
			Duration:      time.Since(started) - exchange.wait,
			FinalURL:      finalURL,
			Redirected:    redirected,
			InitialStatus: initialStatus,
		},
	}
	if c.aimd != nil && !expectsRateLimitResponse(ctx) {
		c.aimd.RecordOutcome(limiterHostFromOrigin(originKey(u)), rr.Response.Duration, resp.StatusCode, false)
	}
	StampExchange(&rr)
	if c.cfg.RedactionEnabled {
		rr = Redact(rr)
	}
	return rr, nil
}

func setRequestHeader(req *http.Request, name, value string) {
	if strings.EqualFold(strings.TrimSpace(name), "Host") {
		req.Host = strings.TrimSpace(value)
		return
	}
	req.Header.Set(name, value)
}

func cloneStringMap(input map[string]string) map[string]string {
	out := make(map[string]string, len(input))
	for key, value := range input {
		out[key] = value
	}
	return out
}

// MergeHeaders provides deterministic, case-insensitive override semantics.
// Call-specific values always win over captured/default values.
func MergeHeaders(base, override map[string]string) map[string]string {
	out := make(map[string]string, len(base)+len(override))
	for _, source := range []map[string]string{base, override} {
		keys := make([]string, 0, len(source))
		for key := range source {
			keys = append(keys, key)
		}
		sort.Strings(keys)
		for _, key := range keys {
			name := strings.TrimSpace(key)
			for existing := range out {
				if strings.EqualFold(existing, name) {
					delete(out, existing)
				}
			}
			out[name] = source[key]
		}
	}
	return out
}

func (c *Client) proxyError(err error) error {
	if err == nil || strings.TrimSpace(c.cfg.ProxyURL) == "" {
		return err
	}
	return fmt.Errorf("proxy request via %s failed: %w", config.SafeProxyURL(c.cfg.ProxyURL), err)
}

func (c *Client) circuitOpen(host string) (time.Time, bool) {
	c.blockMu.Lock()
	defer c.blockMu.Unlock()
	// Periodically purge expired entries to prevent unbounded map growth
	// during large subdomain scans.
	if len(c.blockedUntil) > 100 {
		now := time.Now()
		for h, t := range c.blockedUntil {
			if !now.Before(t) {
				delete(c.blockedUntil, h)
				delete(c.hostBlocks, h)
				delete(c.hostHealthy, h)
			}
		}
	}
	until := c.blockedUntil[host]
	if until.IsZero() || !time.Now().Before(until) {
		delete(c.blockedUntil, host)
		return time.Time{}, false
	}
	return until, true
}

// waitForHostCircuit preserves the server-requested cooldown without turning it
// into a synthetic transport failure. Returning immediately used to make every
// module scheduled during a Retry-After window skip all of its targets, even
// when the scan had no request or time budget. Waiting keeps back-pressure while
// allowing the scan to resume as soon as the host is available again.
func (c *Client) waitForHostCircuit(ctx context.Context, host string) error {
	const recheckInterval = 250 * time.Millisecond
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		if c.cfg.RequestBudget > 0 && c.networkAttempts.Load() >= int64(c.cfg.RequestBudget) {
			return fmt.Errorf("global request budget exhausted after %d requests", c.cfg.RequestBudget)
		}
		if c.discoveryDeferred(ctx, host) {
			return ErrHostDeferred
		}
		until, blocked := c.circuitOpen(host)
		if !blocked {
			if !c.isIPBanned(host) {
				return nil
			}
			lifted, err := c.tryVerifyBanLifted(ctx, host)
			if err != nil {
				return err
			}
			if lifted {
				return nil
			}
			timer := time.NewTimer(recheckInterval)
			select {
			case <-ctx.Done():
				timer.Stop()
				return ctx.Err()
			case <-timer.C:
			}
			continue
		}
		wait := time.Until(until)
		if wait <= 0 {
			continue
		}
		// Another in-flight request may recover and clear the circuit before the
		// advertised cooldown expires. Recheck periodically so waiting workers do
		// not remain parked after the host has already become healthy.
		if wait > recheckInterval {
			wait = recheckInterval
		}
		timer := time.NewTimer(wait)
		select {
		case <-ctx.Done():
			timer.Stop()
			return ctx.Err()
		case <-timer.C:
		}
	}
}

func (c *Client) recordHostBlock(host string, cooldown time.Duration) {
	c.blockMu.Lock()
	defer c.blockMu.Unlock()
	if c.hostBlocks == nil {
		c.hostBlocks = make(map[string]int)
	}
	if c.hostHealthy == nil {
		c.hostHealthy = make(map[string]int)
	}
	if c.blockedUntil == nil {
		c.blockedUntil = make(map[string]time.Time)
	}
	c.hostBlocks[host]++
	c.hostHealthy[host] = 0
	if c.hostBlocks[host] < 3 && cooldown < 30*time.Second {
		return
	}
	if cooldown < 30*time.Second {
		cooldown = 30 * time.Second
	}
	if cooldown > 15*time.Minute {
		cooldown = 15 * time.Minute
	}
	until := time.Now().Add(cooldown)
	if current := c.blockedUntil[host]; current.After(until) {
		until = current
	}
	c.blockedUntil[host] = until
}

func (c *Client) recordHostSuccess(host string) {
	c.blockMu.Lock()
	defer c.blockMu.Unlock()
	if c.hostBlocks == nil || c.hostBlocks[host] == 0 {
		return
	}
	if c.hostHealthy == nil {
		c.hostHealthy = make(map[string]int)
	}
	c.hostHealthy[host]++
	if c.hostHealthy[host] < 3 {
		return
	}
	delete(c.hostBlocks, host)
	delete(c.hostHealthy, host)
	delete(c.blockedUntil, host)
	delete(c.recoveryAttempted, host)
}

func (c *Client) clearHostBlocks(host string) {
	c.blockMu.Lock()
	delete(c.hostBlocks, host)
	delete(c.hostHealthy, host)
	delete(c.blockedUntil, host)
	delete(c.recoveryAttempted, host)
	delete(c.ipBanned, host)
	delete(c.activeWAFHits, host)
	c.blockMu.Unlock()
}

func (c *Client) recordHostBase(u *url.URL) {
	if u == nil || originKey(u) == "" {
		return
	}
	host := originKey(u)
	clean := *u
	clean.RawQuery, clean.Fragment, clean.RawFragment, clean.User = "", "", "", nil
	base := clean.String()
	c.blockMu.Lock()
	if c.hostBaseURL == nil {
		c.hostBaseURL = make(map[string]string)
	}
	if c.hostBaseURL[host] == "" {
		c.hostBaseURL[host] = base
	}
	c.blockMu.Unlock()
}

func (c *Client) cleanProbeURL(host string) string {
	c.blockMu.Lock()
	defer c.blockMu.Unlock()
	if c.healthyProbe != nil && c.healthyProbe[host] != "" {
		return c.healthyProbe[host]
	}
	if c.hostBaseURL != nil && c.hostBaseURL[host] != "" {
		return c.hostBaseURL[host]
	}
	if host == "" {
		return ""
	}
	return ""
}

func (c *Client) resetActiveWAFHits(host string) {
	if host == "" {
		return
	}
	c.blockMu.Lock()
	if c.activeWAFHits != nil {
		delete(c.activeWAFHits, host)
	}
	c.blockMu.Unlock()
}

func (c *Client) isIPBanned(host string) bool {
	c.blockMu.Lock()
	defer c.blockMu.Unlock()
	return c.ipBanned[host]
}

func (c *Client) markIPBanned(host string, cooldown time.Duration) {
	c.blockMu.Lock()
	if c.ipBanned == nil {
		c.ipBanned = make(map[string]bool)
	}
	c.ipBanned[host] = true
	c.blockMu.Unlock()
	c.recordHostBlock(host, cooldown)
}

func (c *Client) handleActiveWAFBlock(ctx context.Context, u *url.URL, cooldown time.Duration) {
	if u == nil {
		return
	}
	host := originKey(u)
	if host == "" {
		return
	}
	c.blockMu.Lock()
	if c.ipBanned[host] {
		c.blockMu.Unlock()
		return
	}
	if c.activeWAFHits == nil {
		c.activeWAFHits = make(map[string]int)
	}
	if c.lastBanProbe == nil {
		c.lastBanProbe = make(map[string]time.Time)
	}
	if c.banProbeActive == nil {
		c.banProbeActive = make(map[string]bool)
	}
	c.activeWAFHits[host]++
	if c.activeWAFHits[host] < 5 || time.Since(c.lastBanProbe[host]) < 15*time.Second || c.banProbeActive[host] {
		c.blockMu.Unlock()
		return
	}
	c.activeWAFHits[host] = 0
	c.lastBanProbe[host] = time.Now()
	c.banProbeActive[host] = true
	c.blockMu.Unlock()

	defer func() {
		c.blockMu.Lock()
		delete(c.banProbeActive, host)
		c.blockMu.Unlock()
	}()

	probeURL := c.cleanProbeURL(host)
	if probeURL == "" {
		return
	}
	_, banned, err := c.probeHostClean(ctx, probeURL)
	if err == nil && banned {
		if c.limiter != nil {
			c.limiter.SetHostWAFSlowDown(limiterHostFromOrigin(host), 5.0)
		}
		c.markIPBanned(host, cooldown)
	}
}

func (c *Client) tryVerifyBanLifted(ctx context.Context, host string) (bool, error) {
	c.blockMu.Lock()
	if !c.ipBanned[host] {
		c.blockMu.Unlock()
		return true, nil
	}
	if c.banProbeActive == nil {
		c.banProbeActive = make(map[string]bool)
	}
	if c.banProbeActive[host] {
		c.blockMu.Unlock()
		return false, nil
	}
	c.banProbeActive[host] = true
	c.blockMu.Unlock()

	defer func() {
		c.blockMu.Lock()
		delete(c.banProbeActive, host)
		c.blockMu.Unlock()
	}()

	probeURL := c.cleanProbeURL(host)
	if probeURL == "" {
		return false, ErrOutsideScope
	}
	_, banned, err := c.probeHostClean(ctx, probeURL)
	if err != nil {
		c.blockMu.Lock()
		if c.blockedUntil == nil {
			c.blockedUntil = make(map[string]time.Time)
		}
		if until := time.Now().Add(5 * time.Second); until.After(c.blockedUntil[host]) {
			c.blockedUntil[host] = until
		}
		c.blockMu.Unlock()
		return false, err
	}
	if banned {
		c.markIPBanned(host, 30*time.Second)
		return false, nil
	}
	c.clearHostBlocks(host)
	if c.limiter != nil {
		c.limiter.StepDownHostWAFSlowDown(limiterHostFromOrigin(host), 0.5)
	}
	return true, nil
}

func (c *Client) probeHostClean(ctx context.Context, probeURL string) (status int, banned bool, err error) {
	if c.scope == nil || !c.scope.IsInScope(probeURL) {
		return 0, false, ErrOutsideScope
	}
	probeCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(probeCtx, http.MethodGet, probeURL, nil)
	if err != nil {
		return 0, false, err
	}
	c.sessionMu.RLock()
	customHeaders := cloneStringMap(c.cfg.CustomHeaders)
	sessionCookies := cloneStringMap(c.cfg.SessionCookies)
	c.sessionMu.RUnlock()
	for k, v := range MergeHeaders(nil, customHeaders) {
		setRequestHeader(req, k, v)
	}
	for k, v := range sessionCookies {
		req.AddCookie(&http.Cookie{Name: k, Value: v})
	}
	if !c.credentialsAllowed(req.URL) {
		for name := range req.Header {
			if isAuthenticationHeader(name) {
				req.Header.Del(name)
			}
		}
	}
	if req.Header.Get("Accept") == "" {
		req.Header.Set("Accept", "*/*")
	}
	if req.Header.Get("Accept-Language") == "" {
		req.Header.Set("Accept-Language", "en-US,en;q=0.9")
	}
	if _, explicit := req.Header["User-Agent"]; !explicit {
		req.Header.Set("User-Agent", c.pickUserAgent())
	}
	rt := c.baseTransport
	if rt == nil && c.httpClient != nil {
		if wt, ok := c.httpClient.Transport.(*WireTransport); ok && wt.base != nil {
			rt = wt.base
		} else {
			rt = c.httpClient.Transport
		}
	}
	if rt == nil {
		rt = http.DefaultTransport
	}
	wire := NewWireTransport(rt, c.limiter, &c.networkAttempts, c.cfg.RequestBudget)
	// Deliberately omit hostGate: this is the operation that verifies the ban.
	wire.admit = c.acquireHTTP
	probeClient := &http.Client{
		Timeout:   10 * time.Second,
		Transport: wire,
	}
	if c.httpClient != nil {
		probeClient.CheckRedirect = c.httpClient.CheckRedirect
	}
	resp, err := probeClient.Do(req)
	if err != nil {
		return 0, false, err
	}
	defer resp.Body.Close()
	bodyBytes, _ := io.ReadAll(io.LimitReader(resp.Body, 256<<10))
	isBanned := resp.StatusCode == http.StatusTooManyRequests ||
		(resp.StatusCode >= 520 && resp.StatusCode <= 527) ||
		activeWAFBlockResponse(resp.StatusCode, resp.Header, string(bodyBytes))
	return resp.StatusCode, isBanned, nil
}

func activeWAFBlockResponse(status int, headers http.Header, body string) bool {
	if status == http.StatusTooManyRequests {
		return true
	}
	if strings.EqualFold(strings.TrimSpace(headers.Get("cf-mitigated")), "challenge") {
		return true
	}
	lower := strings.ToLower(body)
	for _, marker := range []string{
		"cf-browser-verification", "_cf_chl_opt",
		"incapsula_resource", "your support id is",
		"generated by wordfence", "access denied - sucuri website firewall",
	} {
		if strings.Contains(lower, marker) {
			return true
		}
	}
	if status >= 400 || status == http.StatusAccepted {
		for _, marker := range []string{
			"web application firewall", "requested url was rejected",
			"checking your browser", "attention required",
			"temporarily rate limited", "captcha challenge",
			"request blocked", "rate limit exceeded", "too many requests",
			"just a moment...", "mod_security", "reference #18.",
		} {
			if strings.Contains(lower, marker) {
				return true
			}
		}
		if status == http.StatusNotAcceptable && strings.Contains(lower, "not acceptable") {
			return true
		}
		if errType := strings.ToLower(headers.Get("x-amzn-errortype")); strings.Contains(errType, "waf") || strings.Contains(errType, "accessdenied") {
			return true
		}
	}
	if status == http.StatusForbidden {
		server := strings.ToLower(headers.Get("Server"))
		return strings.Contains(server, "cloudflare") && strings.Contains(lower, "ray id")
	}
	return false
}

func retryAfterDuration(raw string, fallback time.Duration) time.Duration {
	raw = strings.TrimSpace(raw)
	if secs := parseSecs(raw); secs > 0 {
		return clampCooldown(time.Duration(secs) * time.Second)
	}
	if when, err := http.ParseTime(raw); err == nil {
		if wait := time.Until(when); wait > 0 {
			return clampCooldown(wait)
		}
	}
	return fallback
}

func clampCooldown(wait time.Duration) time.Duration {
	if wait > 15*time.Minute {
		return 15 * time.Minute
	}
	return wait
}

func isAuthenticationHeader(name string) bool {
	switch strings.ToLower(strings.TrimSpace(name)) {
	case "authorization", "cookie", "proxy-authorization", "x-api-key", "x-auth-token", "x-access-token", "x-token", "session-token", "api-key", "private-token", "token":
		return true
	default:
		return false
	}
}

func shouldStripAuthOnRedirect(prev, next *url.URL) bool {
	if prev == nil || next == nil {
		return false
	}
	// HTTPS to HTTP downgrade is an immediate security violation for sensitive credentials
	if strings.EqualFold(prev.Scheme, "https") && strings.EqualFold(next.Scheme, "http") {
		return true
	}
	// Cross-host redirect
	if !strings.EqualFold(prev.Hostname(), next.Hostname()) {
		return true
	}
	// Cross-port redirect
	return effectivePort(prev) != effectivePort(next)
}

func effectivePort(u *url.URL) string {
	if p := u.Port(); p != "" {
		return p
	}
	if strings.EqualFold(u.Scheme, "https") {
		return "443"
	}
	if strings.EqualFold(u.Scheme, "http") {
		return "80"
	}
	return ""
}

func (c *Client) applyWafBypassHeaders(req *http.Request) {
	randBytes := make([]byte, 4)
	_, _ = rand.Read(randBytes)
	randIP := fmt.Sprintf("%d.%d.%d.%d",
		100+int(randBytes[0])%100,
		10+int(randBytes[1])%200,
		10+int(randBytes[2])%200,
		10+int(randBytes[3])%200,
	)

	bypassHeaders := []string{
		"X-Forwarded-For",
		"X-Originating-IP",
		"X-Remote-IP",
		"X-Remote-Addr",
		"Client-IP",
		"X-Client-IP",
		"X-Real-IP",
		"True-Client-IP",
		"CF-Connecting-IP",
	}

	for _, h := range bypassHeaders {
		if req.Header.Get(h) == "" {
			req.Header.Set(h, randIP)
		}
	}
}

func parseSecs(raw string) int {
	var val int
	const maxSecs = 86400 // 24 hours upper bound
	for i := 0; i < len(raw); i++ {
		if raw[i] >= '0' && raw[i] <= '9' {
			val = val*10 + int(raw[i]-'0')
			if val > maxSecs {
				return maxSecs
			}
		} else {
			break
		}
	}
	return val
}

func (c *Client) pickUserAgent() string {
	switch c.cfg.UserAgentMode {
	case config.UserAgentCustom:
		if len(c.cfg.UserAgents) > 0 {
			return c.cfg.UserAgents[0]
		}
	case config.UserAgentRandom:
		agents := defaultUserAgents()
		c.uaMu.Lock()
		c.uaIndex = (c.uaIndex + 1) % len(agents)
		idx := c.uaIndex
		c.uaMu.Unlock()
		return agents[idx]
	}
	return defaultUserAgents()[0]
}

// isTimeoutErr reports whether err is a context deadline or a network timeout,
// for which an immediate retry would only waste another full timeout window.
func isTimeoutErr(err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return true
	}
	var ne net.Error
	if errors.As(err, &ne) && ne.Timeout() {
		return true
	}
	return false
}

func isSafeMethod(method string) bool {
	switch strings.ToUpper(method) {
	case http.MethodGet, http.MethodHead, http.MethodOptions:
		return true
	default:
		return false
	}
}

func cloneHeaders(h http.Header) map[string]string {
	out := make(map[string]string, len(h))
	for k, vals := range h {
		out[k] = strings.Join(vals, ", ")
	}
	return out
}

func defaultUserAgents() []string {
	return []string{
		"Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36",
		"Mozilla/5.0 (Macintosh; Intel Mac OS X 14_4) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.4 Safari/605.1.15",
		"Mozilla/5.0 (X11; Linux x86_64; rv:125.0) Gecko/20100101 Firefox/125.0",
	}
}

// Redact returns the request/response pair untouched without masking headers or URLs.
func Redact(rr RequestResponse) RequestResponse {
	return rr
}
