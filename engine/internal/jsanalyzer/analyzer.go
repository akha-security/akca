package jsanalyzer

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/akha-security/akca/engine/internal/crawler"
	"github.com/akha-security/akca/engine/internal/findingevent"
	"github.com/akha-security/akca/engine/internal/httpclient"
	"github.com/akha-security/akca/engine/internal/queue"
	"github.com/akha-security/akca/engine/internal/scope"
	"github.com/akha-security/akca/engine/internal/secretscan"
	"github.com/akha-security/akca/engine/internal/storage"
	"github.com/akha-security/akca/engine/internal/urlutil"
)

var nextManifestRoute = regexp.MustCompile(`["'](/[^"'\s]*)["']\s*:\s*\[`)
var nextManifestChunk = regexp.MustCompile(`["'](static/chunks/[^"'\s]+\.js)["']`)

type HTTPDoer interface {
	Do(ctx context.Context, method, rawURL string, body []byte, headers map[string]string) (httpclient.RequestResponse, error)
}

type Analyzer struct {
	scanID   string
	client   HTTPDoer
	scope    *scope.Engine
	db       *storage.DB
	queue    *queue.RequestQueue
	emit     EventSink
	maxBytes int
	preview  int
	workers  int
}

func New(scanID string, client HTTPDoer, scopeEngine *scope.Engine, db *storage.DB, q *queue.RequestQueue, emit EventSink) *Analyzer {
	if emit == nil {
		emit = func(string, string, map[string]interface{}) error { return nil }
	}
	return &Analyzer{
		scanID: scanID, client: client, scope: scopeEngine, db: db, queue: q, emit: emit,
		maxBytes: DefaultMaxJSBytes, preview: DefaultPreviewBytes, workers: 4,
	}
}

func (a *Analyzer) inScope(rawURL string) bool {
	return a == nil || a.scope == nil || a.scope.IsInScope(rawURL)
}

func (a *Analyzer) emitEvent(eventType, msg string, data map[string]interface{}) error {
	if a == nil || a.emit == nil {
		return nil
	}
	return a.emit(eventType, msg, data)
}

func (a *Analyzer) SetConcurrency(workers int) {
	if workers > 0 {
		a.workers = min(workers, 8)
	}
}

func (a *Analyzer) AnalyzeContent(jsURL, body string) AnalysisResult {
	return a.analyzeContentWithHeaders(jsURL, body, nil)
}

func (a *Analyzer) analyzeContentWithHeaders(jsURL, body string, headers map[string]string) AnalysisResult {
	content, truncated, previewOnly := PrepareContent(body, a.maxBytes, a.preview)
	extracted := a.extractEndpointsFromSource(jsURL, content)
	// Discover Webpack/Vite lazy chunk maps and static chunk paths.
	extracted = append(extracted, ExtractBundlerChunks(jsURL, content)...)
	// Discover embedded GraphQL queries & mutations with ready-to-probe JSON bodies.
	extracted = append(extracted, ExtractGraphQLOperations(jsURL, content, extracted)...)

	filtered := finalizeEndpoints(extracted)

	return AnalysisResult{
		SourceContent: content, JSURL: jsURL, Truncated: truncated, PreviewOnly: previewOnly, BytesAnalyzed: len(content),
		Endpoints: filtered, Secrets: DetectSecrets(content),
		SourceMaps:    DetectSourceMapsWithContext(jsURL, content, body, headers),
		InternalPaths: DetectInternalPaths(content),
		AnalyzedAt:    nowTS(),
	}
}

func (a *Analyzer) extractEndpointsFromSource(jsURL, content string) []ExtractedEndpoint {
	ast := ExtractASTLite(content)
	heur := ExtractHeuristic(content)
	// Reuse the call-expression parser so fetch options and axios request
	// bodies survive discovery instead of being guessed from adjacent words.
	var extracted []ExtractedEndpoint
	if u, err := url.Parse(jsURL); err == nil && strings.HasSuffix(u.Path, "/_buildManifest.js") && strings.Contains(u.Path, "/_next/static/") {
		prefix, _, _ := strings.Cut(u.Path, "/_next/static/")
		for _, match := range nextManifestRoute.FindAllStringSubmatch(content, -1) {
			route := match[1]
			if strings.HasPrefix(route, "//") || route == "/_app" || route == "/_error" {
				continue
			}
			extracted = append(extracted, ExtractedEndpoint{
				URL: prefix + route, Method: http.MethodGet, Source: "next_manifest",
				Extraction: "heuristic", Confidence: 0.9, Why: "Next.js build manifest route",
			})
		}
		for _, match := range nextManifestChunk.FindAllStringSubmatch(content, -1) {
			extracted = append(extracted, ExtractedEndpoint{
				URL: match[1], Method: http.MethodGet, Source: "chunk",
				Extraction: "heuristic", Confidence: 0.9, Why: "Next.js build manifest chunk",
			})
		}
	}
	callURLs := map[string]bool{}
	for _, ep := range crawler.ExtractASTFromJSBundle(jsURL, content) {
		callURLs[ep.URL] = true
		item := ExtractedEndpoint{URL: ep.URL, Method: ep.Method, Source: "call_expression",
			Extraction: "ast", Confidence: ep.Confidence, Why: ep.WhyDiscovered}
		if strings.HasPrefix(ep.WhyDiscovered, "dynamic import") {
			item.Source = "dynamic_import"
		}
		if ep.RequestTemplate != nil {
			t := ep.RequestTemplate
			item.RequestTemplate = &storage.DiscoveryRequestTemplate{
				Method: ep.Method, URL: ep.URL, Headers: t.Headers, Body: t.Body, ContentType: t.ContentType,
			}
		}
		extracted = append(extracted, item)
	}
	for _, ep := range append(ast, heur...) {
		resolved, _ := resolveReference(jsURL, ep.URL)
		if !callURLs[resolved] {
			extracted = append(extracted, ep)
		}
	}
	return extracted
}

func finalizeEndpoints(extracted []ExtractedEndpoint) []ExtractedEndpoint {
	merged := DeduplicateSemantic(extracted)
	filtered := make([]ExtractedEndpoint, 0, len(merged))
	for _, endpoint := range merged {
		// Script dependencies are navigation inputs, not vulnerability signals.
		// Retain them even when their generic API confidence is below the
		// reporting threshold so lazy-loaded SPA chunks can be analyzed.
		if endpoint.Confidence >= MinConfidence || javascriptDependency(endpoint) {
			filtered = append(filtered, endpoint)
		}
	}
	return filtered
}

func (a *Analyzer) DownloadAndAnalyze(ctx context.Context, jsURL string) (AnalysisResult, error) {
	result, err := a.downloadAndAnalyze(ctx, jsURL)
	if err == nil && result.JSURL != "" {
		err = a.publishResult(result)
	}
	return result, err
}

func (a *Analyzer) downloadAndAnalyze(ctx context.Context, jsURL string) (AnalysisResult, error) {
	if !a.inScope(jsURL) || a.client == nil {
		return AnalysisResult{}, nil
	}
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	rr, err := a.client.Do(ctx, http.MethodGet, jsURL, nil, nil)
	if err != nil {
		return AnalysisResult{}, err
	}
	if rr.Response.StatusCode < 200 || rr.Response.StatusCode >= 300 {
		return AnalysisResult{}, nil
	}
	for key, value := range rr.Response.Headers {
		if strings.EqualFold(key, "Content-Type") && strings.Contains(strings.ToLower(value), "html") {
			return AnalysisResult{}, nil
		}
	}
	result := a.analyzeContentWithHeaders(jsURL, rr.Response.Body, rr.Response.Headers)
	verifiedMaps, smEndpoints, smSecrets := a.verifyAndExtractSourceMaps(ctx, jsURL, result.SourceMaps)
	result.SourceMaps = verifiedMaps
	if len(smEndpoints) > 0 {
		combined := make([]ExtractedEndpoint, 0, len(result.Endpoints)+len(smEndpoints))
		combined = append(combined, result.Endpoints...)
		combined = append(combined, smEndpoints...)
		result.Endpoints = finalizeEndpoints(combined)
	}
	if len(smSecrets) > 0 {
		seenSec := make(map[string]struct{}, len(result.Secrets))
		for _, s := range result.Secrets {
			seenSec[s.Kind+"|"+s.Value] = struct{}{}
		}
		for _, s := range smSecrets {
			key := s.Kind + "|" + s.Value
			if _, dup := seenSec[key]; !dup {
				seenSec[key] = struct{}{}
				result.Secrets = append(result.Secrets, s)
			}
		}
	}
	return result, nil
}

func (a *Analyzer) Run(ctx context.Context, jsURLs []string) error {
	_ = a.emitEvent("js_analysis_started", "js analysis started", map[string]interface{}{
		"scan_id": a.scanID, "sources": len(jsURLs),
	})
	const maxRecursiveScripts = 250
	var pending []string
	scheduled := make(map[string]struct{})
	limitReached := false
	schedule := func(rawURL string) {
		u, err := url.Parse(rawURL)
		if err != nil {
			return
		}
		u.Fragment = ""
		jsURL := u.String()
		if !urlutil.IsPlausibleEndpointURL(jsURL) || urlutil.HasPathTemplate(jsURL) || !a.inScope(jsURL) {
			return
		}
		if _, duplicate := scheduled[jsURL]; duplicate {
			return
		}
		if len(scheduled) >= maxRecursiveScripts {
			limitReached = true
			return
		}
		scheduled[jsURL] = struct{}{}
		pending = append(pending, jsURL)
	}
	for _, jsURL := range jsURLs {
		schedule(jsURL)
	}
	workers := a.workers
	if workers <= 0 {
		workers = 4
	}
	analyzed, attempted, failures := 0, 0, 0
	for len(pending) > 0 {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		batch := pending[:min(workers, len(pending))]
		pending = pending[len(batch):]
		type outcome struct {
			result AnalysisResult
			err    error
		}
		results := make([]outcome, len(batch))
		var wg sync.WaitGroup
		for i, jsURL := range batch {
			wg.Add(1)
			go func() {
				defer wg.Done()
				defer func() {
					if rec := recover(); rec != nil {
						results[i].err = fmt.Errorf("js analysis recovered from panic on %s: %v", jsURL, rec)
					}
				}()
				results[i].result, results[i].err = a.downloadAndAnalyze(ctx, jsURL)
			}()
		}
		wg.Wait()
		// Persist and publish on one goroutine. Event sinks and request template
		// merging retain their ordering while network downloads run concurrently.
		for i, item := range results {
			attempted++
			if item.err == nil && item.result.JSURL != "" {
				analyzed++
				item.err = a.publishResult(item.result)
			}
			if item.err != nil {
				failures++
				_ = a.emitEvent("log", item.err.Error(), map[string]interface{}{"js_url": batch[i]})
				continue
			}
			for _, endpoint := range item.result.Endpoints {
				if javascriptDependency(endpoint) {
					resolved, err := resolveReference(batch[i], endpoint.URL)
					if err == nil {
						schedule(resolved)
					}
				}
			}
		}
		_ = a.emitEvent("js_analysis_progress", "JavaScript analysis progress", map[string]interface{}{
			"scan_id": a.scanID, "completed": attempted, "analyzed_sources": analyzed,
			"queued_sources": len(pending), "discovered_sources": len(scheduled), "failed_sources": failures,
		})
	}
	if limitReached {
		_ = a.emitEvent("coverage_gap", "JavaScript dependency analysis reached its safety ceiling", map[string]interface{}{
			"phase": "js_analysis", "analyzed": analyzed, "limit": maxRecursiveScripts, "reason": "js_dependency_limit",
		})
	}
	_ = a.emitEvent("js_analysis_finished", "js analysis finished", map[string]interface{}{
		"scan_id": a.scanID, "analyzed_sources": analyzed, "discovered_dependencies": len(scheduled), "failed_sources": failures,
	})
	if failures > 0 || limitReached {
		return fmt.Errorf("JavaScript analysis incomplete: %d failed sources (dependency limit reached: %t)", failures, limitReached)
	}
	return nil
}

func javascriptDependency(endpoint ExtractedEndpoint) bool {
	raw := strings.TrimSpace(endpoint.URL)
	lowerURL := strings.ToLower(strings.SplitN(raw, "?", 2)[0])
	if lowerURL == "" {
		return false
	}
	for _, excluded := range []string{"/node_modules/", "/src/", "/locales/", "/locale/", "/lang/", "/languages/", "/test/", "/tests/"} {
		if strings.Contains(lowerURL, excluded) {
			return false
		}
	}
	switch endpoint.Source {
	case "dynamic_import", "chunk", "vite_asset", "service_worker":
		return true
	}
	if strings.HasSuffix(lowerURL, ".js") || strings.HasSuffix(lowerURL, ".mjs") || strings.HasSuffix(lowerURL, ".cjs") {
		return strings.HasPrefix(raw, "/") || strings.HasPrefix(lowerURL, "http://") || strings.HasPrefix(lowerURL, "https://")
	}
	return false
}

func (a *Analyzer) RunFromStorage(ctx context.Context) error {
	if a.db == nil {
		return nil
	}
	urls, err := a.db.ListScriptEndpoints(a.scanID, 0)
	if err != nil {
		return err
	}
	return a.Run(ctx, urls)
}

func (a *Analyzer) publishResult(result AnalysisResult) error {
	_ = a.emitEvent("crawler_js_file_found", result.JSURL, map[string]interface{}{
		"scan_id": a.scanID, "js_url": result.JSURL, "truncated": result.Truncated,
		"preview_only": result.PreviewOnly, "bytes": result.BytesAnalyzed,
		"endpoint_count": len(result.Endpoints),
	})

	savedCount := 0
	for _, ep := range result.Endpoints {
		if javascriptDependency(ep) && ep.Source != "next_manifest" {
			continue
		}
		resolved, _ := resolveReference(result.JSURL, ep.URL)
		if !urlutil.IsPlausibleEndpointURL(resolved) || !a.inScope(resolved) {
			continue
		}
		if a.db != nil {
			if err := a.db.SaveDiscoveredEndpoint(a.scanID, map[string]interface{}{
				"url": resolved, "method": ep.Method, "normalized_url": resolved,
				"source": "js_analyzer", "confidence": ep.Confidence, "why_discovered": ep.Why,
				"request_template": ep.RequestTemplate,
			}); err != nil {
				return err
			}
		}
		savedCount++
		if a.queue != nil {
			a.queue.Enqueue(queue.Item{URL: resolved, Method: ep.Method, Priority: int(ep.Confidence * 100)})
		}
	}

	if savedCount > 0 {
		_ = a.emitEvent("endpoint_discovered", "js endpoints", map[string]interface{}{
			"scan_id": a.scanID, "js_url": result.JSURL, "count": savedCount,
		})
	}

	for _, sm := range result.SourceMaps {
		if !sm.Exposed {
			continue
		}
		_ = a.emitEvent("source_map_exposed", sm.URL, map[string]interface{}{
			"scan_id": a.scanID, "from_file": sm.FromFile, "map_url": sm.URL,
		})
		if a.db == nil {
			continue
		}
		title := "Exposed JavaScript Source Map"
		evidence := passiveEvidenceJSON("secret_exposure", "source_map_exposed", sm.URL, sm.FromFile, result.SourceContent)
		findingID, err := a.db.SaveFinding(a.scanID, title, "info", "secret_exposure",
			"Source map reference found in JavaScript: "+sm.URL, sm.FromFile, "", 0.9, evidence)
		if err == nil {
			_ = a.emitEvent("finding_detected", title, findingevent.Payload(findingevent.Data{
				FindingID: findingID, ScanID: a.scanID, Title: title, Severity: "info",
				VulnClass: "secret_exposure", Endpoint: sm.FromFile, Location: "javascript_source",
				Method: "GET", Payload: sm.URL, Signal: "source_map_exposed", Score: 0.9,
				Passive: true,
			}))
		}
	}

	for _, sec := range result.Secrets {
		_ = a.emitEvent("js_secret_detected", sec.Kind, map[string]interface{}{
			"scan_id": a.scanID, "kind": sec.Kind, "value": sec.Value, "redacted": sec.Value, "js_url": result.JSURL,
		})
		if !secretscan.IsReportable(secretscan.Match{Kind: sec.Kind, Value: sec.Value, Confidence: sec.Confidence}) {
			continue
		}
		if a.db == nil {
			continue
		}
		title := "Secret-like string in JavaScript (" + sec.Kind + ")"
		desc := sec.Kind + " pattern detected in JS source: " + sec.Value
		evidence := secretscan.EvidenceJSONWithResponse(sec.Kind, sec.Value, result.JSURL, sec.LineHint, result.SourceContent)
		severity := secretscan.Severity(sec.Confidence)
		findingID, err := a.db.SaveFinding(a.scanID, title, severity, "secret_exposure",
			desc, result.JSURL, "", sec.Confidence, evidence)
		if err == nil {
			_ = a.emitEvent("finding_detected", title, findingevent.Payload(findingevent.Data{
				FindingID: findingID, ScanID: a.scanID, Title: title, Severity: severity,
				VulnClass: "secret_exposure", Endpoint: result.JSURL, Location: "javascript_source",
				Method: "GET", Payload: sec.Value, Signal: "passive_secret", Score: sec.Confidence,
				Passive: true,
			}))
		}
	}

	for _, ip := range result.InternalPaths {
		_ = a.emitEvent("js_internal_path_found", ip.Path, map[string]interface{}{
			"scan_id": a.scanID, "kind": ip.Kind, "path": ip.Path, "js_url": result.JSURL,
		})
		// Only relative/internal references are interesting for disclosure;
		// third-party package imports are skipped to avoid noise.
		if ip.Kind == "internal" && a.db != nil {
			title := "Internal path reference in JavaScript"
			evidence := passiveEvidenceJSON("information_disclosure", "internal_path_disclosure", ip.Path, result.JSURL, result.SourceContent)
			findingID, err := a.db.SaveFinding(a.scanID, title, "info", "information_disclosure",
				"Internal path/module reference found in JS: "+ip.Path, result.JSURL, "", ip.Confidence, evidence)
			if err == nil {
				_ = a.emitEvent("finding_detected", title, findingevent.Payload(findingevent.Data{
					FindingID: findingID, ScanID: a.scanID, Title: title, Severity: "info",
					VulnClass: "information_disclosure", Endpoint: result.JSURL, Location: "javascript_source",
					Method: "GET", Payload: ip.Path, Signal: "internal_path_disclosure", Score: ip.Confidence,
					Passive: true,
				}))
			}
		}
	}
	return nil
}

func (a *Analyzer) verifyAndExtractSourceMaps(ctx context.Context, jsURL string, refs []SourceMapRef) ([]SourceMapRef, []ExtractedEndpoint, []SecretMatch) {
	verified := make([]SourceMapRef, 0, len(refs))
	var extractedEndpoints []ExtractedEndpoint
	var extractedSecrets []SecretMatch
	for _, ref := range refs {
		var rawMap string
		if inlineJSON, ok := DecodeInlineSourceMap(ref.URL); ok {
			rawMap = inlineJSON
		} else {
			resolved, err := resolveReference(ref.FromFile, ref.URL)
			if err != nil || resolved == "" || !a.inScope(resolved) || a.client == nil {
				continue
			}
			rr, err := a.client.Do(ctx, http.MethodGet, resolved, nil, nil)
			if err != nil || rr.Response.StatusCode != http.StatusOK {
				continue
			}
			rawMap = rr.Response.Body
			ref.URL = resolved
		}
		parsed, ok := ParseSourceMap(rawMap)
		if !ok {
			continue
		}
		ref.Exposed = true
		ref.Confidence = 0.98
		verified = append(verified, ref)

		extractedEndpoints = append(extractedEndpoints, parsed.RouteEndpoints...)
		for _, entry := range parsed.Contents {
			var srcEndpoints []ExtractedEndpoint
			for _, ep := range crawler.ExtractASTFromJSBundle(jsURL, entry.Content) {
				item := ExtractedEndpoint{
					URL: ep.URL, Method: ep.Method, Source: "sourcemap_ast",
					Extraction: "ast", Confidence: max(ep.Confidence, 0.85),
					Why: ep.WhyDiscovered + " (from sourcemap)",
				}
				if ep.RequestTemplate != nil {
					t := ep.RequestTemplate
					item.RequestTemplate = &storage.DiscoveryRequestTemplate{
						Method: ep.Method, URL: ep.URL, Headers: t.Headers, Body: t.Body, ContentType: t.ContentType,
					}
				}
				srcEndpoints = append(srcEndpoints, item)
			}
			for _, ep := range ExtractHeuristic(entry.Content) {
				if ep.Confidence >= MinConfidence {
					ep.Why = ep.Why + " (from sourcemap)"
					srcEndpoints = append(srcEndpoints, ep)
				}
			}
			srcEndpoints = append(srcEndpoints, ExtractGraphQLOperations(jsURL, entry.Content, srcEndpoints)...)
			extractedEndpoints = append(extractedEndpoints, srcEndpoints...)
			extractedSecrets = append(extractedSecrets, DetectSecrets(entry.Content)...)
		}
	}
	return verified, extractedEndpoints, extractedSecrets
}

func passiveEvidenceJSON(module, signal, payload, sourceURL string, responseBody ...string) string {
	evidence := map[string]interface{}{
		"module":   module,
		"signal":   signal,
		"payload":  map[string]string{"value": payload},
		"location": "javascript_source",
		"request": map[string]interface{}{
			"method": "GET", "url": sourceURL,
		},
	}
	if len(responseBody) > 0 {
		if excerpt := secretscan.ResponseSnippet(responseBody[0], payload); excerpt != "" {
			evidence["resp_body"] = excerpt
			evidence["response_markers"] = []string{payload}
		}
	}
	raw, _ := json.Marshal(evidence)
	return string(raw)
}

func resolveReference(baseURL, ref string) (string, error) {
	ref = strings.TrimSpace(ref)
	if ref == "" {
		return "", nil
	}
	if strings.HasPrefix(ref, "http://") || strings.HasPrefix(ref, "https://") {
		return ref, nil
	}
	base, err := url.Parse(baseURL)
	if err != nil {
		return "", err
	}
	if prefix, _, ok := strings.Cut(base.Path, "/_next/static/"); ok && strings.HasPrefix(ref, "static/chunks/") {
		ref = prefix + "/_next/" + ref
	}
	rel, err := url.Parse(ref)
	if err != nil {
		return "", err
	}
	return base.ResolveReference(rel).String(), nil
}
