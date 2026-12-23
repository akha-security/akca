package params

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode"

	"github.com/akha-security/akca/engine/internal/apinative"
	"github.com/akha-security/akca/engine/internal/httpclient"
	"github.com/akha-security/akca/engine/internal/reflection"
	"github.com/akha-security/akca/engine/internal/scope"
	"github.com/akha-security/akca/engine/internal/shadowapi"
	"github.com/akha-security/akca/engine/internal/storage"
	"github.com/akha-security/akca/engine/internal/targeting"
	"github.com/akha-security/akca/engine/internal/urlutil"
)

type HTTPDoer interface {
	Do(ctx context.Context, method, rawURL string, body []byte, headers map[string]string) (httpclient.RequestResponse, error)
}

var differentialHeaders = []string{
	"User-Agent",
	"Referer",
	"X-Forwarded-For",
	"X-Forwarded-Host",
	"X-Real-IP",
	"X-Client-IP",
	"Client-IP",
	"X-Originating-IP",
	"True-Client-IP",
	"CF-Connecting-IP",
	"Fastly-Client-IP",
	"X-Original-URL",
	"X-Rewrite-URL",
	"X-Custom-IP-Authorization",
}

var probeValuesByType = []struct {
	val, hint string
}{
	{"1", "numeric"},
	{"true", "boolean"},
	{"akca_probe", "string"},
	{"akca@test.com", "email"},
	{"2026-01-01", "date"},
}

type Discoverer struct {
	scanID            string
	client            HTTPDoer
	scope             *scope.Engine
	db                *storage.DB
	emit              EventSink
	maxProbes         int
	wordlistCap       int
	maxHits           int
	maxTransferProbes int
	parallelism       int
	probeSlots        chan struct{}
	forceURLs         []string
	cachedLearned     []string
	harvest           *HarvestPool
	deferred          atomic.Bool
	eventBatch        []map[string]interface{}
	mu                sync.Mutex
}

func NewDiscoverer(scanID string, client HTTPDoer, scopeEngine *scope.Engine, db *storage.DB, emit EventSink) *Discoverer {
	if emit == nil {
		emit = func(string, string, map[string]interface{}) error { return nil }
	}
	return &Discoverer{
		scanID: scanID, client: client, scope: scopeEngine, db: db, emit: emit,
		maxProbes: 0, wordlistCap: 0, maxHits: 0, parallelism: 8,
		probeSlots: make(chan struct{}, 8),
		harvest:    NewHarvestPool(),
	}
}

func (d *Discoverer) DiscoverEndpoint(ctx context.Context, endpointID int64, endpointURL, method string, templates ...storage.DiscoveryRequestTemplate) ([]DiscoveredParameter, error) {
	if !urlutil.IsPlausibleEndpointURL(endpointURL) || !d.scope.IsInScope(endpointURL) {
		return nil, nil
	}
	method = strings.ToUpper(method)
	if method == "" {
		method = http.MethodGet
	}
	template := storage.DiscoveryRequestTemplate{}
	if len(templates) > 0 {
		template = templates[0]
	}
	forced := targeting.ForcedURL(endpointURL, d.forceURLs)
	if !discoverableResource(endpointURL, method, template, forced) {
		return nil, nil
	}
	requestURL, requestBody, requestHeaders := nativeRequest(endpointURL, method, template)
	window := 150 * time.Second
	if d.parallelism <= 2 {
		window = 240 * time.Second
	}
	if client, ok := d.client.(interface{ HostCooldownRemaining(string) time.Duration }); ok {
		window += max(0, client.HostCooldownRemaining(requestURL))
	}
	ctx, cancel := context.WithTimeout(ctx, window)
	defer cancel()
	if (method == http.MethodPost || method == http.MethodPut || method == http.MethodPatch) &&
		strings.TrimSpace(template.Body) == "" &&
		(nativeBodyLocation(headerValue(requestHeaders, "Content-Type"), "") == LocationJSON ||
			(headerValue(requestHeaders, "Content-Type") == "" && isAPIShapedPath(requestURL))) {
		// An API POST without a captured body needs a method-matched JSON baseline.
		// Otherwise the empty request is compared with form probes or no body
		// probe is sent at all when the observed content type was unhelpful.
		template.Body = "{}"
		template.ContentType = "application/json"
		requestBody = []byte(template.Body)
		requestHeaders = bodyProbeHeaders(requestHeaders, LocationJSON)
	}

	baselineRR, err := d.do(ctx, method, requestURL, requestBody, requestHeaders)
	if err != nil {
		return nil, err
	}
	if baselineRR.Response.StatusCode == http.StatusNotFound || baselineRR.Response.StatusCode == http.StatusGone {
		if d.db != nil {
			if err := d.db.SaveEndpointResponseStatus(endpointID, baselineRR.Response.StatusCode); err != nil {
				return nil, fmt.Errorf("record rejected endpoint status: %w", err)
			}
		}
		return nil, nil
	}
	if baselineRR.Response.WAFBlocked || baselineRR.Response.StatusCode == http.StatusTooManyRequests || baselineRR.Response.StatusCode >= 500 {
		return nil, fmt.Errorf("parameter baseline blocked or unavailable: HTTP %d", baselineRR.Response.StatusCode)
	}
	contentType := headerValue(baselineRR.Response.Headers, "Content-Type")
	if d.harvest != nil && baselineRR.Response.StatusCode >= 200 && baselineRR.Response.StatusCode < 300 {
		d.harvest.HarvestResponse(contentType, baselineRR.Response.Body)
	}
	var repairedParams []DiscoveredParameter
	if baselineRR.Response.StatusCode == http.StatusBadRequest || baselineRR.Response.StatusCode == http.StatusUnprocessableEntity {
		var repaired bool
		requestURL, requestBody, requestHeaders, template, baselineRR, contentType, repairedParams, repaired =
			d.attemptSchemaRepair(ctx, endpointID, endpointURL, method, requestURL, requestBody, requestHeaders, template, baselineRR, contentType)
		if repaired && d.harvest != nil && baselineRR.Response.StatusCode >= 200 && baselineRR.Response.StatusCode < 300 {
			d.harvest.HarvestResponse(contentType, baselineRR.Response.Body)
		}
	}
	if reason := targeting.InactiveReason(targeting.Resource{URL: requestURL, Method: method, Status: baselineRR.Response.StatusCode,
		ContentType: contentType, Body: baselineRR.Response.Body, DynamicInput: template.Body != "", ForceActive: targeting.ForcedURL(requestURL, d.forceURLs)}); reason != "" {
		_ = d.emit("plugin_skipped", reason, map[string]interface{}{"module": "hidden_parameters", "endpoint": requestURL})
		return nil, nil
	}
	passive := ExtractPassive(requestURL, method, contentType, baselineRR.Response.Body, baselineRR.Request.Headers)

	var templateParams []DiscoveredParameter
	if template.Body != "" {
		templateCT := template.ContentType
		if templateCT == "" {
			templateCT = headerValue(requestHeaders, "Content-Type")
		}
		templateParams = ExtractFromTemplateBody(endpointURL, method, templateCT, template.Body)
	}

	if (method == http.MethodPost || method == http.MethodPut || method == http.MethodPatch) &&
		(contentType == "" || strings.Contains(strings.ToLower(contentType), "html")) {
		if getRR, gerr := d.do(ctx, http.MethodGet, requestURL, nil, requestHeaders); gerr == nil {
			getCT := headerValue(getRR.Response.Headers, "Content-Type")
			for _, p := range ExtractPassive(endpointURL, method, getCT, getRR.Response.Body, getRR.Request.Headers) {
				if p.Location == LocationForm || p.Location == LocationHidden {
					p.EndpointMethod = method
					p.Priority += 5
					passive = append(passive, p)
				}
			}
		}
	}

	confirmedPassive := make([]DiscoveredParameter, 0, len(passive))
	passiveHints := make([]DiscoveredParameter, 0, len(passive))
	for _, p := range passive {
		if !confirmedPassiveParameter(p) {
			if activeCandidateHint(p) {
				passiveHints = append(passiveHints, p)
			}
			continue
		}
		confirmedPassive = append(confirmedPassive, p)
		if err := d.persist(endpointID, p); err != nil {
			return nil, err
		}
	}
	// Captured form/API request bodies are authoritative input surfaces and must
	// be saved even when known parameters are sufficient to skip active guessing.
	for _, p := range templateParams {
		if err := d.persist(endpointID, p); err != nil {
			return nil, err
		}
	}
	knownParameters := append(append([]DiscoveredParameter(nil), confirmedPassive...), templateParams...)
	knownParameters = append(knownParameters, repairedParams...)
	if PassiveEnoughForSkip(knownParameters, method) && !shouldAttemptJSONPivot(requestURL, baselineRR) {
		return knownParameters, nil
	}

	// Method-matched baselines map to prevent comparing GET probes against POST/HEAD/OPTIONS baselines.
	baselines := map[string]ResponseFingerprint{}
	baselineBodies := map[string]string{}
	baselineMasks := map[string]dynamicMaskSet{}
	getBaselineRR := baselineRR
	if method == http.MethodHead || method == http.MethodOptions {
		if gRR, gErr := d.do(ctx, http.MethodGet, requestURL, nil, requestHeaders); gErr == nil {
			getBaselineRR = gRR
			d.getBaseline(http.MethodGet, gRR, baselines, baselineBodies)
		}
	}
	d.getBaseline(method, baselineRR, baselines, baselineBodies)

	// Calibrate baseline stability and dynamic tokens/headers across two clean baseline reads.
	isDynamic := false
	noiseThreshold := 128
	var baseMasks dynamicMaskSet
	compareBaseRR := baselineRR
	compareMethod := method
	var compareBody []byte = requestBody
	if method == http.MethodHead || method == http.MethodOptions {
		compareBaseRR = getBaselineRR
		compareMethod = http.MethodGet
		compareBody = nil
	}
	if baselineRR2, bErr := d.do(ctx, compareMethod, requestURL, compareBody, requestHeaders); bErr == nil {
		baseMasks = learnDynamicMasks(compareBaseRR.Response.Body, baselineRR2.Response.Body, compareBaseRR.Response.Headers, baselineRR2.Response.Headers)
		if compareBaseRR.Response.Body != baselineRR2.Response.Body {
			isDynamic = true
			noiseDelta := abs(len(compareBaseRR.Response.Body) - len(baselineRR2.Response.Body))
			if noiseDelta > 64 {
				noiseThreshold = noiseDelta * 2
			}
		}
	}
	baselineMasks["GET"] = baseMasks
	baselineMasks[method+"_native"] = baseMasks
	if _, ok := baselines["GET"]; ok || method == http.MethodGet || method == http.MethodHead || method == http.MethodOptions || method == http.MethodDelete {
		baselines["GET"] = FingerprintWithVolatile(getBaselineRR.Response.StatusCode, getBaselineRR.Response.Body, getBaselineRR.Response.Duration.Milliseconds(), getBaselineRR.Response.Headers, baseMasks.extraHeaders)
	}
	if m := strings.ToUpper(method); m == http.MethodPost || m == http.MethodPut || m == http.MethodPatch {
		baselines[m+"_native"] = FingerprintWithVolatile(baselineRR.Response.StatusCode, baselineRR.Response.Body, baselineRR.Response.Duration.Milliseconds(), baselineRR.Response.Headers, baseMasks.extraHeaders)
	}

	// Random-control calibration probe to measure server's generic unknown-parameter rejection behavior
	var randCtrlFP ResponseFingerprint
	var randCtrlBody string
	var randCtrlHeaders map[string]string
	randParam := "__akca_rand_ctrl_8f1"

	// Arjun-style method pivoting: If endpoint is GET, probe if it accepts POST requests
	postSupported := false
	postIsDynamic := false
	postNoiseThreshold := 128
	var postMasks dynamicMaskSet
	var postBaselineFP ResponseFingerprint
	var postBaselineBody string
	var randCtrlFP_POST ResponseFingerprint
	var randCtrlBody_POST string
	jsonHeaders := map[string]string{
		"Content-Type": "application/json",
		"Accept":       "application/json, text/plain, */*",
	}
	for k, v := range requestHeaders {
		if strings.EqualFold(k, "Content-Type") || strings.EqualFold(k, "Accept") {
			continue
		}
		jsonHeaders[k] = v
	}

	if method == http.MethodGet || method == http.MethodHead || method == http.MethodOptions || method == http.MethodDelete {
		if probeURL, body := buildCustomQueryProbe(requestURL, randParam, "akca_probe"); d.scope.IsInScope(probeURL) {
			if rr, perr := d.do(ctx, http.MethodGet, probeURL, body, requestHeaders); perr == nil {
				randCtrlHeaders = rr.Response.Headers
				randCtrlFP = FingerprintWithVolatile(rr.Response.StatusCode, rr.Response.Body, rr.Response.Duration.Milliseconds(), rr.Response.Headers, baseMasks.extraHeaders)
				randCtrlBody = rr.Response.Body
			}
		}
		// Test a GET -> POST JSON pivot only for API-shaped endpoints.
		if method != http.MethodDelete && d.scope.IsInScope(requestURL) && shouldAttemptJSONPivot(requestURL, getBaselineRR) {
			if pRR, perr := d.do(ctx, http.MethodPost, requestURL, []byte("{}"), jsonHeaders); perr == nil {
				if (pRR.Response.StatusCode >= 200 && pRR.Response.StatusCode < 300) ||
					pRR.Response.StatusCode == http.StatusBadRequest || pRR.Response.StatusCode == http.StatusUnprocessableEntity {
					postSupported = true
					postBaselineBody = pRR.Response.Body
					if pRR2, pErr2 := d.do(ctx, http.MethodPost, requestURL, []byte("{}"), jsonHeaders); pErr2 == nil {
						postMasks = learnDynamicMasks(pRR.Response.Body, pRR2.Response.Body, pRR.Response.Headers, pRR2.Response.Headers)
						if pRR.Response.Body != pRR2.Response.Body {
							postIsDynamic = true
							if delta := abs(len(pRR.Response.Body) - len(pRR2.Response.Body)); delta > 64 {
								postNoiseThreshold = delta * 2
							}
						}
					}
					postBaselineFP = FingerprintWithVolatile(pRR.Response.StatusCode, pRR.Response.Body, pRR.Response.Duration.Milliseconds(), pRR.Response.Headers, postMasks.extraHeaders)

					randJSON := []byte(fmt.Sprintf(`{"%s":"akca_probe"}`, randParam))
					if rcRR, rcErr := d.do(ctx, http.MethodPost, requestURL, randJSON, jsonHeaders); rcErr == nil {
						randCtrlFP_POST = FingerprintWithVolatile(rcRR.Response.StatusCode, rcRR.Response.Body, rcRR.Response.Duration.Milliseconds(), rcRR.Response.Headers, postMasks.extraHeaders)
						randCtrlBody_POST = rcRR.Response.Body
					}
				}
			}
		}
	} else if body, location, ok := mutateNativeBody(template, randParam, "akca_probe"); ok && d.scope.IsInScope(requestURL) {
		if rr, perr := d.do(ctx, method, requestURL, body, bodyProbeHeaders(requestHeaders, location)); perr == nil {
			randCtrlHeaders = rr.Response.Headers
			randCtrlFP = FingerprintWithVolatile(rr.Response.StatusCode, rr.Response.Body, rr.Response.Duration.Milliseconds(), rr.Response.Headers, baseMasks.extraHeaders)
			randCtrlBody = rr.Response.Body
		}
	}

	var differential []DiscoveredParameter
	confirmedHits := map[string]map[string]struct{}{}
	driftAborted := false

	recordHit := func(name, surfaceKey string) {
		if driftAborted {
			return
		}
		if _, exists := confirmedHits[name]; !exists && d.maxHits > 0 && len(confirmedHits) >= d.maxHits {
			return
		}
		if _, ok := confirmedHits[name]; !ok {
			confirmedHits[name] = map[string]struct{}{}
		}
		confirmedHits[name][surfaceKey] = struct{}{}
	}

	probes := 0
	knownNames := make(map[string]struct{}, len(knownParameters))
	for _, parameter := range knownParameters {
		knownNames[parameter.Name] = struct{}{}
	}
	if d.db != nil {
		if rows, qerr := d.db.Conn().Query(`SELECT name FROM parameters WHERE endpoint_id = ?`, endpointID); qerr == nil {
			for rows.Next() {
				var name string
				if rows.Scan(&name) == nil {
					knownNames[name] = struct{}{}
				}
			}
			rows.Close()
		}
	}
	learnedLimit := d.wordlistCap / 4
	if learnedLimit <= 0 || learnedLimit > 40 {
		learnedLimit = 40
	}
	var learned []string
	if len(d.cachedLearned) > 0 {
		learned = d.cachedLearned
		if len(learned) > learnedLimit {
			learned = learned[:learnedLimit]
		}
	} else if d.db != nil {
		if rows, jerr := d.db.Conn().Query(`
			SELECT p.name
			FROM parameters p JOIN endpoints e ON e.id = p.endpoint_id
			WHERE e.scan_id = ? AND p.priority >= 60 AND LOWER(COALESCE(p.location, '')) <> 'header'
			GROUP BY p.name
			ORDER BY MAX(p.priority) DESC, p.name
			LIMIT ?`, d.scanID, learnedLimit); jerr == nil {
			for rows.Next() {
				var name string
				if rows.Scan(&name) == nil {
					learned = append(learned, name)
				}
			}
			rows.Close()
		}
	}
	wordlist := DifferentialCandidates(endpointURL, passiveHints, learned, knownNames,
		d.wordlistCap)
	// Baseline/calibration requests are separate from the active probe budget.
	// Reserve active attempts atomically, including failed sends and replays.
	ctx = context.WithValue(ctx, parameterBudgetKey{}, &parameterProbeBudget{limit: int64(d.maxProbes)})
	queryCandidates := wordlist
	postCandidates := wordlist
	nativeCandidates := wordlist
	var querySuspects, postSuspects, nativeSuspects []string
	var queryTail, postTail, nativeTail []string
	canPrefilter := d.maxProbes == 0 || d.maxProbes >= 4
	if canPrefilter && (method == http.MethodGet || method == http.MethodHead || method == http.MethodOptions || method == http.MethodDelete) {
		baseFP, ok := baselines["GET"]
		if !ok {
			baseFP = FingerprintWithVolatile(getBaselineRR.Response.StatusCode, getBaselineRR.Response.Body, getBaselineRR.Response.Duration.Milliseconds(), getBaselineRR.Response.Headers, baseMasks.extraHeaders)
		}
		baseBody := baselineBodies["GET"]
		if baseBody == "" {
			baseBody = getBaselineRR.Response.Body
		}
		prefilterBudget := d.maxProbes
		if prefilterBudget > 0 {
			prefilterBudget /= 2
			if prefilterBudget < 1 {
				prefilterBudget = 1
			}
		}
		queryPrefilterBudget := prefilterBudget
		if postSupported && prefilterBudget > 0 {
			queryPrefilterBudget = prefilterBudget / 2
			if queryPrefilterBudget < 1 {
				queryPrefilterBudget = 1
			}
		}
		var used int
		querySuspects, queryTail, used = d.bisectQueryCandidates(ctx, requestURL, requestHeaders, wordlist,
			baseFP, baseBody, randCtrlFP, randCtrlBody, randCtrlHeaders, baseMasks, queryPrefilterBudget)
		probes += used
		queryCandidates = append(append([]string(nil), querySuspects...), queryTail...)
		if postSupported {
			postPrefilterBudget := prefilterBudget
			if prefilterBudget > 0 {
				postPrefilterBudget = prefilterBudget - used
				if postPrefilterBudget < 0 {
					postPrefilterBudget = 0
				}
			}
			if prefilterBudget == 0 || postPrefilterBudget > 0 {
				postSuspects, postTail, used = d.bisectJSONCandidates(ctx, requestURL, jsonHeaders, wordlist,
					postBaselineFP, postBaselineBody, randCtrlFP_POST, randCtrlBody_POST, postMasks, postPrefilterBudget)
				probes += used
				postCandidates = append(append([]string(nil), postSuspects...), postTail...)
			} else {
				postCandidates = wordlist
			}
		} else {
			postCandidates = nil
		}
	}
	if canPrefilter && (method == http.MethodPost || method == http.MethodPut || method == http.MethodPatch) {
		prefilterBudget := d.maxProbes / 2
		if d.maxProbes > 0 && prefilterBudget < 1 {
			prefilterBudget = 1
		}
		var used int
		nativeSuspects, nativeTail, used = d.bisectNativeCandidates(ctx, method, requestURL, requestHeaders, template, wordlist,
			baselines[method+"_native"], baselineBodies[method+"_native"], randCtrlFP, randCtrlBody, baseMasks, prefilterBudget)
		probes += used
		nativeCandidates = append(append([]string(nil), nativeSuspects...), nativeTail...)
	}
	querySet := stringSet(queryCandidates)
	postSet := stringSet(postCandidates)
	nativeSet := stringSet(nativeCandidates)

	// Phase 1: Fast single-probe pass across narrowed candidates.
	jsonPotentialHits := map[string]struct{}{}
	var hitMu sync.Mutex
	driftChecked := false

	workerCount := d.parallelism
	if workerCount <= 0 {
		workerCount = 8
	}
	if workerCount > 10 {
		workerCount = 10
	}

	type candidateTask struct {
		candidate string
	}
	suspectSet := make(map[string]struct{}, len(querySuspects)+len(postSuspects)+len(nativeSuspects))
	for _, s := range querySuspects {
		suspectSet[s] = struct{}{}
	}
	for _, s := range postSuspects {
		suspectSet[s] = struct{}{}
	}
	for _, s := range nativeSuspects {
		suspectSet[s] = struct{}{}
	}
	suspectTasks := make([]candidateTask, 0, len(suspectSet))
	enqueued := make(map[string]struct{}, len(wordlist))
	for _, c := range wordlist {
		if _, isSuspect := suspectSet[c]; !isSuspect {
			continue
		}
		suspectTasks = append(suspectTasks, candidateTask{candidate: c})
		enqueued[c] = struct{}{}
	}
	tailTasks := make([]candidateTask, 0, len(wordlist))
	for _, c := range wordlist {
		if _, done := enqueued[c]; done {
			continue
		}
		_, inQuery := querySet[c]
		_, inPost := postSet[c]
		_, inNative := nativeSet[c]
		if !inQuery && !inPost && !inNative {
			continue
		}
		tailTasks = append(tailTasks, candidateTask{candidate: c})
	}

	// Run binary-search-narrowed suspects to completion (including confirmation
	// replays) before allowing workers to spend remaining budget on tail probes.
	runPhase1Wave := func(batch []candidateTask) {
		if len(batch) == 0 {
			return
		}
		tasks := make(chan candidateTask, len(batch))
		for _, t := range batch {
			tasks <- t
		}
		close(tasks)

		waveWorkers := workerCount
		if waveWorkers > len(batch) {
			waveWorkers = len(batch)
		}
		var wg sync.WaitGroup
		for w := 0; w < waveWorkers; w++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				for t := range tasks {
					stop := func(t candidateTask) (stop bool) {
						defer func() {
							if rec := recover(); rec != nil {
								_ = d.emit("param_discovery_worker_recovered",
									fmt.Sprintf("recovered panic probing %s (%s): %v", requestURL, t.candidate, rec),
									map[string]interface{}{"scan_id": d.scanID, "url": requestURL, "candidate": t.candidate})
							}
						}()
						select {
						case <-ctx.Done():
							return true
						default:
						}

						hitMu.Lock()
						if driftAborted || (d.maxProbes > 0 && probes >= d.maxProbes) || (d.maxHits > 0 && len(confirmedHits) >= d.maxHits) {
							hitMu.Unlock()
							return true
						}
						hitMu.Unlock()

						cand := t.candidate
						if method == http.MethodGet || method == http.MethodHead || method == http.MethodOptions || method == http.MethodDelete {
							// GET query probe matched against GET baseline
							if _, shouldProbe := querySet[cand]; shouldProbe {
								probeURL, body := buildCustomQueryProbe(requestURL, cand, "akca_probe")
								if !d.scope.IsInScope(probeURL) {
									return false
								}
								rr, perr := d.do(ctx, http.MethodGet, probeURL, body, requestHeaders)
								if perr != nil {
									hitMu.Lock()
									probes++
									hitMu.Unlock()
									if shouldAbortDiscoveryError(perr) {
										return true
									}
								} else {
									baseFP, baseOK := baselines["GET"]
									if !baseOK {
										baseFP = FingerprintWithVolatile(getBaselineRR.Response.StatusCode, getBaselineRR.Response.Body, getBaselineRR.Response.Duration.Milliseconds(), getBaselineRR.Response.Headers, baseMasks.extraHeaders)
									}
									baseBody := baselineBodies["GET"]
									if baseBody == "" {
										baseBody = getBaselineRR.Response.Body
									}
									isHit := false
									if !isTransientOrWAFBlock(rr, baseFP.StatusCode) {
										fp := FingerprintWithVolatile(rr.Response.StatusCode, rr.Response.Body, rr.Response.Duration.Milliseconds(), rr.Response.Headers, baseMasks.extraHeaders)
										isHit = isParameterHitWithControl(baseFP, fp, randCtrlFP, baseBody, rr.Response.Body, randCtrlBody,
											cand, randParam, "akca_probe", isDynamic, noiseThreshold)
									}
									confirmationProbe := false
									if isHit {
										isHit = false
										if confirmURL, confirmBody := buildCustomQueryProbe(requestURL, cand, "akca_probe"); d.scope.IsInScope(confirmURL) {
											if confirmRR, confirmErr := d.do(ctx, http.MethodGet, confirmURL, confirmBody, withNoCacheHeaders(requestHeaders)); confirmErr == nil {
												confirmationProbe = true
												if !isTransientOrWAFBlock(confirmRR, baseFP.StatusCode) {
													confirmFP := FingerprintWithVolatile(confirmRR.Response.StatusCode, confirmRR.Response.Body, confirmRR.Response.Duration.Milliseconds(), confirmRR.Response.Headers, baseMasks.extraHeaders)
													isHit = isParameterHitWithControl(baseFP, confirmFP, randCtrlFP, baseBody, confirmRR.Response.Body, randCtrlBody,
														cand, randParam, "akca_probe", isDynamic, noiseThreshold)
												}
											}
										}
									}
									shouldCheckDrift := false
									hitMu.Lock()
									probes++
									if confirmationProbe {
										probes++
									}
									if isHit {
										recordHit(cand, "query")
										if len(confirmedHits) == 3 && !driftChecked {
											driftChecked = true
											shouldCheckDrift = true
										}
									}
									hitMu.Unlock()
									if shouldCheckDrift {
										if ctrlURL, ctrlBody := buildCustomQueryProbe(requestURL, randParam+"_drift", "akca_probe"); d.scope.IsInScope(ctrlURL) {
											if dRR, dErr := d.do(ctx, http.MethodGet, ctrlURL, ctrlBody, requestHeaders); dErr == nil {
												dFP := FingerprintWithVolatile(dRR.Response.StatusCode, dRR.Response.Body, dRR.Response.Duration.Milliseconds(), dRR.Response.Headers, baseMasks.extraHeaders)
												if randCtrlFP.StatusCode != 0 && dFP.StatusCode != randCtrlFP.StatusCode {
													hitMu.Lock()
													driftAborted = true
													confirmedHits = map[string]map[string]struct{}{}
													hitMu.Unlock()
													return true
												}
											}
										}
									}
								}
							}
							// Arjun-style POST JSON discovery on GET endpoints that accept POST
							if _, shouldProbe := postSet[cand]; postSupported && shouldProbe && d.scope.IsInScope(requestURL) {
								probeJSON := []byte(fmt.Sprintf(`{"%s":"akca_probe"}`, cand))
								pRR, perr := d.do(ctx, http.MethodPost, requestURL, probeJSON, jsonHeaders)
								if perr != nil {
									hitMu.Lock()
									probes++
									hitMu.Unlock()
									if shouldAbortDiscoveryError(perr) {
										return true
									}
								} else {
									isPostHit := false
									if !isTransientOrWAFBlock(pRR, postBaselineFP.StatusCode) {
										fp := FingerprintWithVolatile(pRR.Response.StatusCode, pRR.Response.Body, pRR.Response.Duration.Milliseconds(), pRR.Response.Headers, postMasks.extraHeaders)
										isPostHit = isParameterHitWithControl(postBaselineFP, fp, randCtrlFP_POST, postBaselineBody, pRR.Response.Body, randCtrlBody_POST,
											cand, randParam, "akca_probe", postIsDynamic, postNoiseThreshold)
									}
									confirmationProbe := false
									if isPostHit {
										isPostHit = false
										confirmJSON := []byte(fmt.Sprintf(`{"%s":"akca_probe"}`, cand))
										if confirmRR, confirmErr := d.do(ctx, http.MethodPost, requestURL, confirmJSON, withNoCacheHeaders(jsonHeaders)); confirmErr == nil {
											confirmationProbe = true
											if !isTransientOrWAFBlock(confirmRR, postBaselineFP.StatusCode) {
												confirmFP := FingerprintWithVolatile(confirmRR.Response.StatusCode, confirmRR.Response.Body, confirmRR.Response.Duration.Milliseconds(), confirmRR.Response.Headers, postMasks.extraHeaders)
												isPostHit = isParameterHitWithControl(postBaselineFP, confirmFP, randCtrlFP_POST, postBaselineBody, confirmRR.Response.Body, randCtrlBody_POST,
													cand, randParam, "akca_probe", postIsDynamic, postNoiseThreshold)
											}
										}
									}

									hitMu.Lock()
									probes++
									if confirmationProbe {
										probes++
									}
									if isPostHit {
										recordHit(cand, "post_json")
										jsonPotentialHits[cand] = struct{}{}
									}
									hitMu.Unlock()
								}
							}
						}

						// Mutate the captured native body while preserving the original method,
						// headers and sibling fields.
						if method == http.MethodPost || method == http.MethodPut || method == http.MethodPatch {
							if _, shouldProbe := nativeSet[cand]; !shouldProbe {
								return false
							}
							if body, location, ok := mutateNativeBody(template, cand, "akca_probe"); ok && d.scope.IsInScope(requestURL) {
								headers := bodyProbeHeaders(requestHeaders, location)
								rr, perr := d.do(ctx, method, requestURL, body, headers)
								if perr != nil {
									hitMu.Lock()
									probes++
									hitMu.Unlock()
									if shouldAbortDiscoveryError(perr) {
										return true
									}
									return false
								}
								baseFP, baseOK := baselines[method+"_native"]
								if !baseOK {
									baseFP = FingerprintWithVolatile(baselineRR.Response.StatusCode, baselineRR.Response.Body, baselineRR.Response.Duration.Milliseconds(), baselineRR.Response.Headers, baseMasks.extraHeaders)
								}
								baseBody := baselineBodies[method+"_native"]
								if baseBody == "" {
									baseBody = baselineRR.Response.Body
								}
								isHit := false
								if !isTransientOrWAFBlock(rr, baseFP.StatusCode) {
									fp := FingerprintWithVolatile(rr.Response.StatusCode, rr.Response.Body, rr.Response.Duration.Milliseconds(), rr.Response.Headers, baseMasks.extraHeaders)
									isHit = isParameterHitWithControl(baseFP, fp, randCtrlFP, baseBody, rr.Response.Body, randCtrlBody,
										cand, randParam, "akca_probe", isDynamic, noiseThreshold)
								}
								confirmationProbe := false
								if isHit {
									isHit = false
									if confirmBody, confirmLocation, confirmOK := mutateNativeBody(template, cand, "akca_probe"); confirmOK && confirmLocation == location {
										if confirmRR, confirmErr := d.do(ctx, method, requestURL, confirmBody, withNoCacheHeaders(bodyProbeHeaders(requestHeaders, confirmLocation))); confirmErr == nil {
											confirmationProbe = true
											if !isTransientOrWAFBlock(confirmRR, baseFP.StatusCode) {
												confirmFP := FingerprintWithVolatile(confirmRR.Response.StatusCode, confirmRR.Response.Body, confirmRR.Response.Duration.Milliseconds(), confirmRR.Response.Headers, baseMasks.extraHeaders)
												isHit = isParameterHitWithControl(baseFP, confirmFP, randCtrlFP, baseBody, confirmRR.Response.Body, randCtrlBody,
													cand, randParam, "akca_probe", isDynamic, noiseThreshold)
											}
										}
									}
								}

								hitMu.Lock()
								probes++
								if confirmationProbe {
									probes++
								}
								if isHit {
									recordHit(cand, string(location))
									if location == LocationJSON {
										jsonPotentialHits[cand] = struct{}{}
									}
								}
								hitMu.Unlock()
							}
						}
						return false
					}(t)
					if stop {
						return
					}
				}
			}()
		}
		wg.Wait()
	}
	runPhase1Wave(suspectTasks)
	runPhase1Wave(tailTasks)

	// Phase 2: Native typed boolean/numeric probing on typed candidates & JSON hits.
	if !driftAborted && (d.maxProbes <= 0 || probes < d.maxProbes) && (d.maxHits <= 0 || len(confirmedHits) < d.maxHits) {
		typedCount := 0
		for _, cand := range wordlist {
			if d.maxProbes > 0 && probes >= d.maxProbes {
				break
			}
			strVal, jsonVal, isTyped := typedProbeValue(cand)
			if !isTyped {
				continue
			}
			if _, alreadyHit := confirmedHits[cand]; alreadyHit {
				continue
			}
			if typedCount >= 16 {
				break
			}
			typedCount++
			if (method == http.MethodPost || method == http.MethodPut || method == http.MethodPatch) &&
				nativeBodyLocation(template.ContentType, template.Body) == LocationJSON {
				if body, ok := mutateJSONTypedBody(template.Body, cand, jsonVal); ok && d.scope.IsInScope(requestURL) {
					if rr, perr := d.do(ctx, method, requestURL, body, bodyProbeHeaders(requestHeaders, LocationJSON)); perr == nil {
						probes++
						baseFP := baselines[method+"_native"]
						baseBody := baselineBodies[method+"_native"]
						if !isTransientOrWAFBlock(rr, baseFP.StatusCode) {
							fp := FingerprintWithVolatile(rr.Response.StatusCode, rr.Response.Body, rr.Response.Duration.Milliseconds(), rr.Response.Headers, baseMasks.extraHeaders)
							if isParameterHitWithControl(baseFP, fp, randCtrlFP, baseBody, rr.Response.Body, randCtrlBody,
								cand, randParam, strVal, isDynamic, noiseThreshold) {
								// Replay confirmation with cache-busting headers.
								if cBody, ok2 := mutateJSONTypedBody(template.Body, cand, jsonVal); ok2 {
									if cRR, cErr := d.do(ctx, method, requestURL, cBody, withNoCacheHeaders(bodyProbeHeaders(requestHeaders, LocationJSON))); cErr == nil && !isTransientOrWAFBlock(cRR, baseFP.StatusCode) {
										probes++
										cFP := FingerprintWithVolatile(cRR.Response.StatusCode, cRR.Response.Body, cRR.Response.Duration.Milliseconds(), cRR.Response.Headers, baseMasks.extraHeaders)
										if isParameterHitWithControl(baseFP, cFP, randCtrlFP, baseBody, cRR.Response.Body, randCtrlBody,
											cand, randParam, strVal, isDynamic, noiseThreshold) {
											recordHit(cand, "json")
										}
									}
								}
							}
						}
					}
				}
			} else if postSupported && d.scope.IsInScope(requestURL) {
				if body, ok := mutateJSONTypedBody("{}", cand, jsonVal); ok {
					if rr, perr := d.do(ctx, http.MethodPost, requestURL, body, jsonHeaders); perr == nil {
						probes++
						if !isTransientOrWAFBlock(rr, postBaselineFP.StatusCode) {
							fp := FingerprintWithVolatile(rr.Response.StatusCode, rr.Response.Body, rr.Response.Duration.Milliseconds(), rr.Response.Headers, postMasks.extraHeaders)
							if isParameterHitWithControl(postBaselineFP, fp, randCtrlFP_POST, postBaselineBody, rr.Response.Body, randCtrlBody_POST,
								cand, randParam, strVal, postIsDynamic, postNoiseThreshold) {
								if cBody, ok2 := mutateJSONTypedBody("{}", cand, jsonVal); ok2 {
									if cRR, cErr := d.do(ctx, http.MethodPost, requestURL, cBody, withNoCacheHeaders(jsonHeaders)); cErr == nil && !isTransientOrWAFBlock(cRR, postBaselineFP.StatusCode) {
										probes++
										cFP := FingerprintWithVolatile(cRR.Response.StatusCode, cRR.Response.Body, cRR.Response.Duration.Milliseconds(), cRR.Response.Headers, postMasks.extraHeaders)
										if isParameterHitWithControl(postBaselineFP, cFP, randCtrlFP_POST, postBaselineBody, cRR.Response.Body, randCtrlBody_POST,
											cand, randParam, strVal, postIsDynamic, postNoiseThreshold) {
											recordHit(cand, "post_json")
										}
									}
								}
							}
						}
					}
				}
			}
		}
	}

	// Phase 3: Compact active header surface discovery when probe budget remains.
	if !driftAborted && (d.maxProbes <= 0 || probes+len(activeProbeHeaders)*2 <= d.maxProbes) && (d.maxHits <= 0 || len(confirmedHits) < d.maxHits) {
		baseFP := baselines["GET"]
		baseBody := baselineBodies["GET"]
		if method == http.MethodPost || method == http.MethodPut || method == http.MethodPatch {
			baseFP = baselines[method+"_native"]
			baseBody = baselineBodies[method+"_native"]
		}
		if baseBody == "" {
			baseBody = baselineRR.Response.Body
		}
		if baseFP.StatusCode == 0 {
			baseFP = FingerprintWithVolatile(baselineRR.Response.StatusCode, baselineRR.Response.Body, baselineRR.Response.Duration.Milliseconds(), baselineRR.Response.Headers, baseMasks.extraHeaders)
		}
		for _, hdr := range activeProbeHeaders {
			if ctx.Err() != nil || (d.maxProbes > 0 && probes >= d.maxProbes) || (d.maxHits > 0 && len(confirmedHits) >= d.maxHits) {
				break
			}
			probeHeaders := cloneHeaders(requestHeaders)
			probeHeaders[hdr] = "127.0.0.1"
			if hdr == "X-Original-URL" || hdr == "X-Rewrite-URL" {
				probeHeaders[hdr] = "/akca-probe-hdr"
			} else if hdr == "X-Forwarded-Host" {
				probeHeaders[hdr] = "akca-hdr.invalid"
			}
			rr, perr := d.do(ctx, method, requestURL, requestBody, probeHeaders)
			probes++
			if perr != nil {
				if shouldAbortDiscoveryError(perr) {
					break
				}
				continue
			}
			if isTransientOrWAFBlock(rr, baseFP.StatusCode) {
				continue
			}
			fp := FingerprintWithVolatile(rr.Response.StatusCode, rr.Response.Body, rr.Response.Duration.Milliseconds(), rr.Response.Headers, baseMasks.extraHeaders)
			if !isParameterHitWithControl(baseFP, fp, randCtrlFP, baseBody, rr.Response.Body, randCtrlBody,
				hdr, randParam, probeHeaders[hdr], isDynamic, noiseThreshold) {
				continue
			}
			confirmHeaders := cloneHeaders(requestHeaders)
			confirmHeaders[hdr] = "127.0.0.2"
			if hdr == "X-Original-URL" || hdr == "X-Rewrite-URL" {
				confirmHeaders[hdr] = "/akca-confirm-hdr"
			} else if hdr == "X-Forwarded-Host" {
				confirmHeaders[hdr] = "akca-confirm.invalid"
			}
			cRR, cErr := d.do(ctx, method, requestURL, requestBody, confirmHeaders)
			probes++
			if cErr == nil && !isTransientOrWAFBlock(cRR, baseFP.StatusCode) {
				cFP := FingerprintWithVolatile(cRR.Response.StatusCode, cRR.Response.Body, cRR.Response.Duration.Milliseconds(), cRR.Response.Headers, baseMasks.extraHeaders)
				if isParameterHitWithControl(baseFP, cFP, randCtrlFP, baseBody, cRR.Response.Body, randCtrlBody,
					hdr, randParam, confirmHeaders[hdr], isDynamic, noiseThreshold) {
					recordHit(hdr, string(LocationHeader))
				}
			}
		}
	}

	sortedHitNames := make([]string, 0, len(confirmedHits))
	for name := range confirmedHits {
		sortedHitNames = append(sortedHitNames, name)
	}
	sort.Strings(sortedHitNames)

	for _, name := range sortedHitNames {
		surfaces := confirmedHits[name]
		accepted := make([]string, 0, len(surfaces))
		for s := range surfaces {
			accepted = append(accepted, s)
		}
		sort.Strings(accepted)

		for _, surface := range accepted {
			loc := LocationQuery
			probeMethod := primaryProbeMethod(method)
			priority := 70
			switch surface {
			case "post_json":
				loc = LocationJSON
				priority = 90
				probeMethod = http.MethodPost
			case "form":
				loc = LocationForm
				priority = 88
				if method == http.MethodPost || method == http.MethodPut || method == http.MethodPatch {
					probeMethod = method
				} else {
					probeMethod = http.MethodPost
				}
			case "json":
				loc = LocationJSON
				priority = 84
				probeMethod = method
			case string(LocationXML):
				loc, probeMethod = LocationXML, method
			case string(LocationMultipart):
				loc, probeMethod = LocationMultipart, method
			case string(LocationGraphQLQuery):
				loc, probeMethod = LocationGraphQLQuery, method
			case string(LocationHeader):
				loc, probeMethod, priority = LocationHeader, method, 80
			}
			p := DiscoveredParameter{
				Name: name, Location: loc, Priority: priority, MethodDependent: len(surfaces) > 1,
				AcceptedMethods: accepted, Confidence: 0.75, Source: "differential",
				EndpointURL: endpointURL, EndpointMethod: probeMethod,
			}
			differential = append(differential, p)
			targetEndpointID := endpointID
			if probeMethod == http.MethodPost && method != http.MethodPost && d.db != nil {
				postID, err := d.db.EnsureEndpointWithTemplate(d.scanID, endpointURL, http.MethodPost, requestHeaders, "application/json")
				if err != nil {
					return nil, fmt.Errorf("%w: POST endpoint: %w", errParameterPersistence, err)
				}
				targetEndpointID = postID
			}
			if err := d.persist(targetEndpointID, p); err != nil {
				return nil, err
			}
		}
	}

	all := append(confirmedPassive, differential...)
	all = append(all, templateParams...)
	return all, ctx.Err()
}

// do applies one discovery-wide concurrency limit. DiscoverEndpoint already
// runs concurrently across endpoints and also fans out candidate probes; without
// a shared gate those two pools multiplied (8 endpoint workers x 8-10 candidate
// workers), flooding the HTTP client's per-host queue with stale work.
func (d *Discoverer) do(ctx context.Context, method, rawURL string, body []byte, headers map[string]string) (httpclient.RequestResponse, error) {
	if d.probeSlots != nil {
		select {
		case d.probeSlots <- struct{}{}:
			defer func() { <-d.probeSlots }()
		case <-ctx.Done():
			return httpclient.RequestResponse{}, ctx.Err()
		}
	}
	if err := ctx.Err(); err != nil {
		return httpclient.RequestResponse{}, err
	}
	if budget, ok := ctx.Value(parameterBudgetKey{}).(*parameterProbeBudget); ok && !budget.reserve() {
		return httpclient.RequestResponse{}, errParameterProbeBudget
	}
	// The live client bounds wire time separately from traffic queues and
	// host cooldowns. The endpoint context bounds the whole discovery pass.
	rr, err := d.client.Do(ctx, method, rawURL, body, headers)
	if errors.Is(err, httpclient.ErrHostDeferred) {
		d.deferred.Store(true)
	}
	return rr, err
}

var errParameterProbeBudget = errors.New("parameter probe budget exhausted")
var errParameterPersistence = errors.New("parameter persistence failed")

type parameterBudgetKey struct{}
type parameterProbeBudget struct {
	limit int64
	used  atomic.Int64
}

func (b *parameterProbeBudget) reserve() bool {
	if b.limit <= 0 {
		return true
	}
	for used := b.used.Load(); used < b.limit; used = b.used.Load() {
		if b.used.CompareAndSwap(used, used+1) {
			return true
		}
	}
	return false
}

// shouldAttemptJSONPivot avoids doubling the candidate pass on ordinary HTML
// routes. JSON responses and API-shaped paths still retain GET -> POST discovery.
func shouldAttemptJSONPivot(rawURL string, baseline httpclient.RequestResponse) bool {
	contentType := strings.ToLower(headerValue(baseline.Response.Headers, "Content-Type"))
	if strings.Contains(contentType, "json") || strings.Contains(contentType, "graphql") {
		return true
	}
	return isAPIShapedPath(rawURL)
}

func isAPIShapedPath(rawURL string) bool {
	u, err := url.Parse(rawURL)
	if err != nil {
		return false
	}
	lowerPath := strings.ToLower(u.Path)
	if strings.HasSuffix(lowerPath, ".json") {
		return true
	}
	for _, seg := range strings.Split(strings.Trim(lowerPath, "/"), "/") {
		switch seg {
		case "api", "v1", "v2", "v3", "v4", "graphql", "gql", "rest", "rpc", "trpc":
			return true
		}
	}
	return false
}

var activeProbeHeaders = []string{
	"X-Forwarded-Host",
	"X-Original-URL",
	"X-Rewrite-URL",
	"X-HTTP-Method-Override",
	"X-Forwarded-For",
	"X-Custom-IP-Authorization",
}

func shouldAbortDiscoveryError(err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, httpclient.ErrHostDeferred) || errors.Is(err, errParameterProbeBudget) || errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
		return true
	}
	return strings.Contains(strings.ToLower(err.Error()), "request budget exhausted")
}

func isTransientOrWAFBlock(rr httpclient.RequestResponse, baseStatus int) bool {
	status := rr.Response.StatusCode
	if rr.Response.WAFBlocked || status == 0 || status == http.StatusTooManyRequests ||
		status == http.StatusBadGateway || status == http.StatusServiceUnavailable || status == http.StatusGatewayTimeout {
		return true
	}
	if status == http.StatusForbidden && baseStatus != http.StatusForbidden && looksLikeWAFBlockBody(rr.Response.Body) {
		return true
	}
	return false
}

func looksLikeWAFBlockBody(body string) bool {
	lower := strings.ToLower(body)
	for _, marker := range []string{
		"web application firewall", "access denied", "request blocked",
		"requested url was rejected", "captcha", "cf-browser-verification",
		"cloudflare", "attention required", "incapsula_resource", "mod_security",
	} {
		if strings.Contains(lower, marker) {
			return true
		}
	}
	return false
}

func typedProbeValue(name string) (strVal string, jsonVal interface{}, ok bool) {
	lower := strings.ToLower(strings.TrimSpace(name))
	switch lower {
	case "debug", "admin", "verbose", "pretty", "raw", "bypass", "dev", "dev_mode",
		"test", "test_mode", "debug_mode", "active", "enabled", "public", "hidden",
		"internal", "sudo", "impersonate", "skip_auth":
		return "true", true, true
	case "page", "limit", "offset", "id", "count", "size", "per_page",
		"amount", "price", "total", "qty", "quantity", "year", "user_id",
		"account_id", "item_id", "product_id", "order_id":
		return "1", 1, true
	}
	if strings.HasPrefix(lower, "is_") {
		return "true", true, true
	}
	if strings.HasSuffix(lower, "_id") {
		return "1", 1, true
	}
	return "", nil, false
}

func mutateJSONTypedBody(bodyTemplate, param string, typedVal interface{}) ([]byte, bool) {
	doc := map[string]interface{}{}
	trimmed := strings.TrimSpace(bodyTemplate)
	if trimmed != "" {
		if err := json.Unmarshal([]byte(trimmed), &doc); err != nil {
			return nil, false
		}
	}
	doc[param] = typedVal
	b, err := json.Marshal(doc)
	if err != nil {
		return nil, false
	}
	return b, true
}

func (d *Discoverer) attemptSchemaRepair(
	ctx context.Context,
	endpointID int64,
	endpointURL, method, requestURL string,
	requestBody []byte,
	requestHeaders map[string]string,
	template storage.DiscoveryRequestTemplate,
	baselineRR httpclient.RequestResponse,
	contentType string,
) (string, []byte, map[string]string, storage.DiscoveryRequestTemplate, httpclient.RequestResponse, string, []DiscoveredParameter, bool) {
	var lookup apinative.ValueLookup
	if d.harvest != nil {
		lookup = d.harvest.LookupValue
	}
	var discovered []DiscoveredParameter
	seenReqKeys := map[string]bool{}
	repairedAny := false

	for round := 0; round < 2; round++ {
		reqs := apinative.ExtractValidationRequirements(baselineRR.Response.StatusCode, contentType, baselineRR.Response.Body)
		if len(reqs) == 0 {
			break
		}
		hasNew := false
		for _, r := range reqs {
			k := strings.ToLower(r.Location) + "|" + strings.ToLower(r.Name)
			if !seenReqKeys[k] {
				hasNew = true
				seenReqKeys[k] = true
			}
		}
		if round > 0 && !hasNew {
			break
		}
		reqCT := template.ContentType
		if reqCT == "" {
			reqCT = headerValue(requestHeaders, "Content-Type")
		}
		newURL, newBody, newCT, applied, changed := apinative.RepairRequest(requestURL, method, string(requestBody), reqCT, reqs, lookup)
		if !changed || len(applied) == 0 {
			break
		}
		newHeaders := cloneHeaderMap(requestHeaders)
		if newHeaders == nil {
			newHeaders = map[string]string{}
		}
		if newCT != "" {
			newHeaders["Content-Type"] = newCT
		}
		var newBodyBytes []byte
		if newBody != "" {
			newBodyBytes = []byte(newBody)
		}
		rr, err := d.do(ctx, method, newURL, newBodyBytes, newHeaders)
		if err != nil || rr.Response.WAFBlocked || rr.Response.StatusCode == 0 || rr.Response.StatusCode == http.StatusTooManyRequests {
			break
		}
		// Persist all fields revealed by the server's validation contract.
		for _, req := range applied {
			loc := LocationJSON
			switch req.Location {
			case "query":
				loc = LocationQuery
			case "form":
				loc = LocationForm
			case "header":
				loc = LocationHeader
			case "":
				if strings.EqualFold(method, http.MethodGet) && newBody == "" {
					loc = LocationQuery
				} else if strings.Contains(strings.ToLower(newCT), "x-www-form-urlencoded") {
					loc = LocationForm
				}
			}
			dp := DiscoveredParameter{
				EndpointURL:    endpointURL,
				EndpointMethod: method,
				Name:           req.Name,
				Location:       loc,
				Source:         "schema_repair",
				Confidence:     0.92,
				Priority:       98,
			}
			discovered = append(discovered, dp)
			if d.db != nil && endpointID > 0 {
				_ = d.persist(endpointID, dp)
			}
		}

		nextCT := headerValue(rr.Response.Headers, "Content-Type")
		advanced := rr.Response.StatusCode >= 200 && rr.Response.StatusCode < 400
		if !advanced && (rr.Response.StatusCode == http.StatusBadRequest || rr.Response.StatusCode == http.StatusUnprocessableEntity) {
			nextReqs := apinative.ExtractValidationRequirements(rr.Response.StatusCode, nextCT, rr.Response.Body)
			for _, nr := range nextReqs {
				k := strings.ToLower(nr.Location) + "|" + strings.ToLower(nr.Name)
				if !seenReqKeys[k] {
					advanced = true
					break
				}
			}
		}
		if !advanced {
			break
		}

		requestURL = newURL
		requestBody = newBodyBytes
		requestHeaders = newHeaders
		baselineRR = rr
		contentType = nextCT
		template.URL = newURL
		template.Method = method
		template.Body = newBody
		template.ContentType = newCT
		template.Headers = newHeaders
		template.ResponseStatus = rr.Response.StatusCode
		template.ResponseHeaders = rr.Response.Headers
		template.ResponseBody = rr.Response.Body
		repairedAny = true

		_ = d.emit("schema_repaired", "request schema repaired from validation error", map[string]interface{}{
			"scan_id":        d.scanID,
			"endpoint":       endpointURL,
			"method":         method,
			"round":          round + 1,
			"fields_applied": len(applied),
			"status_code":    rr.Response.StatusCode,
		})
		if d.db != nil && endpointID > 0 {
			_ = d.db.SaveEndpointRequestTemplate(endpointID, template)
		}
		if rr.Response.StatusCode >= 200 && rr.Response.StatusCode < 400 {
			break
		}
	}
	return requestURL, requestBody, requestHeaders, template, baselineRR, contentType, discovered, repairedAny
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

const parameterBisectChunkSize = 32

func (d *Discoverer) bisectQueryCandidates(ctx context.Context, requestURL string, headers map[string]string,
	candidates []string, baseFP ResponseFingerprint, baseBody string, controlFP ResponseFingerprint, controlBody string,
	controlHeaders map[string]string, masks dynamicMaskSet, maxRequests int,
) ([]string, []string, int) {
	if len(candidates) <= 4 {
		return nil, candidates, 0
	}
	maskedBase := FingerprintWithVolatile(baseFP.StatusCode, maskDynamicBody(baseBody, masks), 0, nil, nil)
	maskedBase.HeaderHash = baseFP.HeaderHash
	maskedCtrl := FingerprintWithVolatile(controlFP.StatusCode, maskDynamicBody(controlBody, masks), 0, controlHeaders, masks.extraHeaders)
	if controlFP.StatusCode == 0 || !fingerprintsEquivalent(maskedBase, maskedCtrl) {
		return nil, candidates, 0
	}

	requests := 0
	var bisect func(group []string) []string
	bisect = func(group []string) []string {
		if len(group) == 0 || ctx.Err() != nil {
			return group
		}
		if maxRequests > 0 && requests >= maxRequests {
			return group
		}
		if len(group) <= 2 {
			return group
		}
		probeURL := buildMultiQueryProbe(requestURL, group, "akca_probe")
		if probeURL == "" || !d.scope.IsInScope(probeURL) {
			return group
		}
		if len(probeURL) > urlutil.MaxURLLength {
			mid := len(group) / 2
			return append(bisect(group[:mid]), bisect(group[mid:])...)
		}
		requests++
		rr, err := d.do(ctx, http.MethodGet, probeURL, nil, headers)
		if err != nil {
			return group
		}
		if isTransientOrWAFBlock(rr, baseFP.StatusCode) {
			return group
		}
		fp := FingerprintWithVolatile(rr.Response.StatusCode, maskDynamicBody(rr.Response.Body, masks), 0, rr.Response.Headers, masks.extraHeaders)
		if fingerprintsEquivalent(maskedBase, fp) {
			return nil
		}
		if len(group) == 1 {
			return group
		}
		mid := len(group) / 2
		left := bisect(group[:mid])
		right := bisect(group[mid:])
		return append(left, right...)
	}

	suspects := make([]string, 0, len(candidates))
	for start := 0; start < len(candidates); start += parameterBisectChunkSize {
		end := min(start+parameterBisectChunkSize, len(candidates))
		if maxRequests > 0 && requests >= maxRequests {
			return suspects, append([]string(nil), candidates[start:]...), requests
		}
		suspects = append(suspects, bisect(candidates[start:end])...)
	}
	return suspects, nil, requests
}

func (d *Discoverer) bisectJSONCandidates(ctx context.Context, requestURL string, headers map[string]string,
	candidates []string, baseFP ResponseFingerprint, baseBody string, controlFP ResponseFingerprint, controlBody string,
	masks dynamicMaskSet, maxRequests int,
) ([]string, []string, int) {
	if len(candidates) <= 4 {
		return nil, candidates, 0
	}
	maskedBase := FingerprintWithVolatile(baseFP.StatusCode, maskDynamicBody(baseBody, masks), 0, nil, nil)
	maskedBase.HeaderHash = baseFP.HeaderHash
	maskedCtrl := FingerprintWithVolatile(controlFP.StatusCode, maskDynamicBody(controlBody, masks), 0, nil, nil)
	maskedCtrl.HeaderHash = controlFP.HeaderHash
	if controlFP.StatusCode == 0 || !fingerprintsEquivalent(maskedBase, maskedCtrl) {
		return nil, candidates, 0
	}

	requests := 0
	var bisect func(group []string) []string
	bisect = func(group []string) []string {
		if len(group) == 0 || ctx.Err() != nil {
			return group
		}
		if maxRequests > 0 && requests >= maxRequests {
			return group
		}
		if len(group) <= 2 {
			return group
		}
		body, err := json.Marshal(parameterProbeObject(group, "akca_probe"))
		if err != nil {
			return group
		}
		requests++
		rr, err := d.do(ctx, http.MethodPost, requestURL, body, headers)
		if err != nil || isTransientOrWAFBlock(rr, baseFP.StatusCode) {
			return group
		}
		fp := FingerprintWithVolatile(rr.Response.StatusCode, maskDynamicBody(rr.Response.Body, masks), 0, rr.Response.Headers, masks.extraHeaders)
		if fingerprintsEquivalent(maskedBase, fp) {
			return nil
		}
		if len(group) == 1 {
			return group
		}
		mid := len(group) / 2
		return append(bisect(group[:mid]), bisect(group[mid:])...)
	}

	suspects := make([]string, 0, len(candidates))
	for start := 0; start < len(candidates); start += parameterBisectChunkSize {
		end := min(start+parameterBisectChunkSize, len(candidates))
		if maxRequests > 0 && requests >= maxRequests {
			return suspects, append([]string(nil), candidates[start:]...), requests
		}
		suspects = append(suspects, bisect(candidates[start:end])...)
	}
	return suspects, nil, requests
}

func (d *Discoverer) bisectNativeCandidates(ctx context.Context, method, requestURL string, headers map[string]string,
	template storage.DiscoveryRequestTemplate, candidates []string, baseFP ResponseFingerprint, baseBody string,
	controlFP ResponseFingerprint, controlBody string, masks dynamicMaskSet, maxRequests int,
) ([]string, []string, int) {
	ct := template.ContentType
	if ct == "" {
		ct = headerValue(template.Headers, "Content-Type")
	}
	location := nativeBodyLocation(ct, template.Body)
	if (location != LocationJSON && location != LocationForm) || len(candidates) <= 4 {
		return nil, candidates, 0
	}
	maskedBase := FingerprintWithVolatile(baseFP.StatusCode, maskDynamicBody(baseBody, masks), 0, nil, nil)
	maskedBase.HeaderHash = baseFP.HeaderHash
	maskedCtrl := FingerprintWithVolatile(controlFP.StatusCode, maskDynamicBody(controlBody, masks), 0, nil, nil)
	maskedCtrl.HeaderHash = controlFP.HeaderHash
	if controlFP.StatusCode == 0 || !fingerprintsEquivalent(maskedBase, maskedCtrl) {
		return nil, candidates, 0
	}

	// Separate parent/child dot-path collisions for JSON templates so setting
	// both "user" and "user.profile.email" doesn't abort a batch.
	var batchable, unbatchable []string
	if location == LocationJSON {
		for _, cand := range candidates {
			if strings.Contains(cand, ".") || strings.Contains(cand, "[") {
				unbatchable = append(unbatchable, cand)
			} else {
				batchable = append(batchable, cand)
			}
		}
	} else {
		batchable = candidates
	}

	requests := 0
	buildNativeBatch := func(group []string) ([]byte, bool) {
		if location == LocationJSON {
			doc := map[string]interface{}{}
			if trimmed := strings.TrimSpace(template.Body); trimmed != "" {
				if err := json.Unmarshal([]byte(trimmed), &doc); err != nil {
					return nil, false
				}
			}
			for _, name := range group {
				doc[name] = "akca_probe"
			}
			b, err := json.Marshal(doc)
			return b, err == nil
		}
		form := url.Values{}
		if parsed, err := url.ParseQuery(template.Body); err == nil {
			form = parsed
		}
		for _, name := range group {
			form.Set(name, "akca_probe")
		}
		return []byte(form.Encode()), true
	}

	var bisect func(group []string) []string
	bisect = func(group []string) []string {
		if len(group) == 0 || ctx.Err() != nil {
			return group
		}
		if maxRequests > 0 && requests >= maxRequests {
			return group
		}
		if len(group) <= 2 {
			return group
		}
		body, ok := buildNativeBatch(group)
		if !ok {
			return group
		}
		requests++
		rr, err := d.do(ctx, method, requestURL, body, bodyProbeHeaders(headers, location))
		if err != nil || isTransientOrWAFBlock(rr, baseFP.StatusCode) {
			return group
		}
		fp := FingerprintWithVolatile(rr.Response.StatusCode, maskDynamicBody(rr.Response.Body, masks), 0, rr.Response.Headers, masks.extraHeaders)
		if fingerprintsEquivalent(maskedBase, fp) {
			return nil
		}
		if len(group) == 1 {
			return group
		}
		mid := len(group) / 2
		return append(bisect(group[:mid]), bisect(group[mid:])...)
	}

	suspects := make([]string, 0, len(batchable))
	for start := 0; start < len(batchable); start += parameterBisectChunkSize {
		end := min(start+parameterBisectChunkSize, len(batchable))
		if maxRequests > 0 && requests >= maxRequests {
			tail := append([]string(nil), batchable[start:]...)
			tail = append(tail, unbatchable...)
			return suspects, tail, requests
		}
		suspects = append(suspects, bisect(batchable[start:end])...)
	}
	return suspects, append([]string(nil), unbatchable...), requests
}

const parameterPrefilterBatchSize = 12

// prefilterQueryCandidates rules out groups only when the random unknown-field
// control is byte-for-byte equivalent to the baseline. If a server rejects or
// reflects unknown fields, batching stays off so a strict schema cannot hide a
// valid parameter behind an invalid sibling. Kept names still pass through the
// existing one-at-a-time and replay confirmation checks.
func (d *Discoverer) prefilterQueryCandidates(ctx context.Context, requestURL string, headers map[string]string,
	candidates []string, baseFP ResponseFingerprint, baseBody string, controlFP ResponseFingerprint, controlBody, controlName string,
	isDynamic bool, maxRequests int,
) ([]string, int) {
	if isDynamic || !fingerprintsEquivalent(baseFP, controlFP) || len(candidates) < parameterPrefilterBatchSize {
		return candidates, 0
	}
	kept := make([]string, 0, len(candidates))
	requests := 0
	for start := 0; start < len(candidates); start += parameterPrefilterBatchSize {
		if maxRequests > 0 && requests >= maxRequests {
			kept = append(kept, candidates[start:]...)
			break
		}
		end := min(start+parameterPrefilterBatchSize, len(candidates))
		group := candidates[start:end]
		probeURL := buildMultiQueryProbe(requestURL, group, "akca_probe")
		if probeURL == "" || !d.scope.IsInScope(probeURL) {
			kept = append(kept, group...)
			continue
		}
		rr, err := d.do(ctx, http.MethodGet, probeURL, nil, headers)
		if err != nil {
			kept = append(kept, group...)
			continue
		}
		requests++
		fp := Fingerprint(rr.Response.StatusCode, rr.Response.Body, rr.Response.Duration.Milliseconds(), rr.Response.Headers)
		if !fingerprintsEquivalent(baseFP, fp) {
			kept = append(kept, group...)
		}
	}
	return kept, requests
}

func (d *Discoverer) prefilterJSONCandidates(ctx context.Context, requestURL string, headers map[string]string,
	candidates []string, baseFP ResponseFingerprint, baseBody string, controlFP ResponseFingerprint, controlBody, controlName string,
	isDynamic bool, maxRequests int,
) ([]string, int) {
	if isDynamic || !fingerprintsEquivalent(baseFP, controlFP) || len(candidates) < parameterPrefilterBatchSize {
		return candidates, 0
	}
	kept := make([]string, 0, len(candidates))
	requests := 0
	for start := 0; start < len(candidates); start += parameterPrefilterBatchSize {
		if maxRequests > 0 && requests >= maxRequests {
			kept = append(kept, candidates[start:]...)
			break
		}
		end := min(start+parameterPrefilterBatchSize, len(candidates))
		group := candidates[start:end]
		body, err := json.Marshal(parameterProbeObject(group, "akca_probe"))
		if err != nil {
			kept = append(kept, group...)
			continue
		}
		rr, err := d.do(ctx, http.MethodPost, requestURL, body, headers)
		if err != nil {
			kept = append(kept, group...)
			continue
		}
		requests++
		fp := Fingerprint(rr.Response.StatusCode, rr.Response.Body, rr.Response.Duration.Milliseconds(), rr.Response.Headers)
		if !fingerprintsEquivalent(baseFP, fp) {
			kept = append(kept, group...)
		}
	}
	return kept, requests
}

// Only unchanged groups can be ruled out. Changed, rejected or failed groups
// retain every name for the existing single-parameter and replay verification.
func (d *Discoverer) prefilterNativeCandidates(ctx context.Context, method, requestURL string, headers map[string]string,
	template storage.DiscoveryRequestTemplate, candidates []string, baseFP, controlFP ResponseFingerprint,
	isDynamic bool, maxRequests int,
) ([]string, int) {
	ct := template.ContentType
	if ct == "" {
		ct = headerValue(template.Headers, "Content-Type")
	}
	location := nativeBodyLocation(ct, template.Body)
	if (location != LocationJSON && location != LocationForm) || isDynamic ||
		!fingerprintsEquivalent(baseFP, controlFP) || len(candidates) < parameterPrefilterBatchSize {
		return candidates, 0
	}
	kept := make([]string, 0, len(candidates))
	requests := 0
	for start := 0; start < len(candidates); start += parameterPrefilterBatchSize {
		if ctx.Err() != nil || (maxRequests > 0 && requests >= maxRequests) {
			kept = append(kept, candidates[start:]...)
			break
		}
		group := candidates[start:min(start+parameterPrefilterBatchSize, len(candidates))]
		batchTemplate := template
		ok := true
		for _, name := range group {
			body, loc, mutated := mutateNativeBody(batchTemplate, name, "akca_probe")
			if !mutated || loc != location {
				ok = false
				break
			}
			batchTemplate.Body = string(body)
		}
		if !ok {
			kept = append(kept, group...)
			continue
		}
		requests++
		rr, err := d.do(ctx, method, requestURL, []byte(batchTemplate.Body), bodyProbeHeaders(headers, location))
		if err != nil {
			kept = append(kept, group...)
			continue
		}
		fp := Fingerprint(rr.Response.StatusCode, rr.Response.Body, rr.Response.Duration.Milliseconds(), rr.Response.Headers)
		if !fingerprintsEquivalent(baseFP, fp) {
			kept = append(kept, group...)
		}
	}
	return kept, requests
}

func fingerprintsEquivalent(a, b ResponseFingerprint) bool {
	return a.StatusCode != 0 && b.StatusCode != 0 && a.StatusCode == b.StatusCode &&
		a.BodyHash == b.BodyHash && a.HeaderHash == b.HeaderHash
}

func stringSet(values []string) map[string]struct{} {
	out := make(map[string]struct{}, len(values))
	for _, value := range values {
		out[value] = struct{}{}
	}
	return out
}

func buildMultiQueryProbe(endpointURL string, params []string, value string) string {
	if !urlutil.IsPlausibleEndpointURL(endpointURL) {
		return ""
	}
	u, err := url.Parse(endpointURL)
	if err != nil {
		return ""
	}
	q := u.Query()
	for _, name := range params {
		q.Set(name, value)
	}
	u.RawQuery = q.Encode()
	return u.String()
}

func parameterProbeObject(params []string, value string) map[string]string {
	out := make(map[string]string, len(params))
	for _, name := range params {
		out[name] = value
	}
	return out
}

func (d *Discoverer) getBaseline(method string, defaultRR httpclient.RequestResponse, baselines map[string]ResponseFingerprint, baselineBodies map[string]string) {
	if strings.ToUpper(method) == http.MethodGet {
		fp := Fingerprint(defaultRR.Response.StatusCode, defaultRR.Response.Body, defaultRR.Response.Duration.Milliseconds(), defaultRR.Response.Headers)
		baselines["GET"] = fp
		baselineBodies["GET"] = defaultRR.Response.Body
	}
	m := strings.ToUpper(method)
	if m == http.MethodPost || m == http.MethodPut || m == http.MethodPatch {
		fp := Fingerprint(defaultRR.Response.StatusCode, defaultRR.Response.Body, defaultRR.Response.Duration.Milliseconds(), defaultRR.Response.Headers)
		baselines[m+"_native"] = fp
		baselineBodies[m+"_native"] = defaultRR.Response.Body
	}
}

func (d *Discoverer) Run(ctx context.Context, limit int) error {
	allEndpoints, err := d.db.ListDiscoveryEndpoints(d.scanID, 0)
	if err != nil {
		return err
	}
	if d.harvest != nil {
		d.harvest.SeedFromEndpoints(allEndpoints)
	}
	// URL query names and captured request-template inputs are already observed
	// inputs, not hidden guesses. Persist them in one batched SQLite transaction.
	var batch []storage.BatchParameter
	for _, endpoint := range allEndpoints {
		if urlutil.HasPathTemplate(endpoint.URL) ||
			(targeting.IsCloudflareInfrastructure(endpoint.URL) && !targeting.ForcedURL(endpoint.URL, d.forceURLs)) {
			continue
		}
		templateCT := endpoint.RequestTemplate.ContentType
		if templateCT == "" {
			templateCT = headerValue(endpoint.RequestTemplate.Headers, "Content-Type")
		}
		for _, p := range ExtractFromTemplateBody(endpoint.URL, endpoint.Method, templateCT, endpoint.RequestTemplate.Body) {
			batch = append(batch, storage.BatchParameter{
				EndpointID: endpoint.ID, Name: p.Name, Location: string(p.Location), Priority: p.Priority,
			})
		}
		requestURL, _, _ := nativeRequest(endpoint.URL, endpoint.Method, endpoint.RequestTemplate)
		for name := range parseQueryParams(requestURL) {
			batch = append(batch, storage.BatchParameter{
				EndpointID: endpoint.ID, Name: name, Location: string(LocationQuery), Priority: 96,
			})
		}
	}
	if len(batch) > 0 {
		if err := d.db.SaveParametersBatch(batch); err != nil {
			return fmt.Errorf("%w: batch pre-pass: %w", errParameterPersistence, err)
		}
	}
	if d.db != nil {
		var cached []string
		if rows, jerr := d.db.Conn().Query(`
			SELECT p.name
			FROM parameters p JOIN endpoints e ON e.id = p.endpoint_id
			WHERE e.scan_id = ? AND p.priority >= 60 AND LOWER(COALESCE(p.location, '')) <> 'header'
			GROUP BY p.name
			ORDER BY MAX(p.priority) DESC, p.name
			LIMIT 40`, d.scanID); jerr == nil {
			for rows.Next() {
				var name string
				if rows.Scan(&name) == nil {
					cached = append(cached, name)
				}
			}
			rows.Close()
		}
		if d.harvest != nil {
			seen := make(map[string]struct{}, len(cached))
			for _, name := range cached {
				seen[strings.ToLower(name)] = struct{}{}
			}
			for _, name := range d.harvest.LearnedFieldNames(40) {
				if len(cached) >= 60 {
					break
				}
				if _, ok := seen[strings.ToLower(name)]; ok {
					continue
				}
				seen[strings.ToLower(name)] = struct{}{}
				cached = append(cached, name)
			}
		}
		// Fold target-adaptive domain parameters mined from observed URLs/bodies.
		if len(allEndpoints) > 0 && len(cached) < 80 {
			seen := make(map[string]struct{}, len(cached))
			for _, name := range cached {
				seen[strings.ToLower(name)] = struct{}{}
			}
			epCap := len(allEndpoints)
			if epCap > 100 {
				epCap = 100
			}
			urls := make([]string, 0, epCap)
			bodies := make([]string, 0, epCap)
			for _, ep := range allEndpoints[:epCap] {
				urls = append(urls, ep.URL)
				if b := ep.RequestTemplate.ResponseBody; b != "" {
					bodies = append(bodies, b)
				}
			}
			wl := shadowapi.MineTargetVocabulary(bodies, urls, 25)
			for _, name := range wl.CandidateParams {
				if len(cached) >= 80 {
					break
				}
				lower := strings.ToLower(name)
				if _, ok := seen[lower]; ok {
					continue
				}
				seen[lower] = struct{}{}
				cached = append(cached, name)
			}
		}
		d.cachedLearned = cached
	}
	endpoints, selection := selectDiscoveryEndpoints(allEndpoints, limit, d.forceURLs)
	_ = d.emit("parameter_discovery_started", "parameter discovery started", map[string]interface{}{
		"scan_id": d.scanID, "inventory_endpoints": selection.Inventory,
		"endpoints": len(endpoints), "skipped_low_value": selection.SkippedLowValue,
		"skipped_duplicate": selection.SkippedDuplicate, "skipped_by_limit": selection.SkippedByLimit,
	})

	// Cross-endpoint names are folded into DifferentialCandidates inside
	// DiscoverEndpoint. The former eager transfer pass repeated a fresh
	// baseline+control+probe sequence for every endpoint/name pair and then the
	// normal discovery pass tested the same names again.

	workers := d.parallelism
	if workers <= 0 {
		workers = 4
	}
	endpointCh := make(chan storage.DiscoveryEndpoint, workers*2)
	var wg sync.WaitGroup
	completed := 0
	failures := 0
	panicFailures := 0
	var persistenceFailure error
	errorGroups := make(map[string]*parameterDiscoveryErrorGroup)
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for ep := range endpointCh {
				if ctx.Err() != nil {
					return
				}
				func() {
					var discoverErr error
					defer func() {
						if recovered := recover(); recovered != nil {
							discoverErr = fmt.Errorf("parameter discovery panic: %v", recovered)
						}
						d.mu.Lock()
						completed++
						if discoverErr != nil {
							failures++
							if errors.Is(discoverErr, errParameterPersistence) {
								persistenceFailure = discoverErr
							}
							class := parameterDiscoveryErrorClass(discoverErr)
							if class == "panic" {
								panicFailures++
							}
							group := errorGroups[class]
							if group == nil {
								group = &parameterDiscoveryErrorGroup{Class: class, Example: discoverErr.Error()}
								errorGroups[class] = group
							}
							group.Count++
							if len(group.Endpoints) < 3 {
								group.Endpoints = append(group.Endpoints, ep.URL)
							}
						}
						current := completed
						d.mu.Unlock()
						payload := map[string]interface{}{
							"scan_id": d.scanID, "completed": current, "total": len(endpoints),
						}
						if discoverErr != nil {
							payload["error"] = discoverErr.Error()
						}
						_ = d.emit("parameter_discovery_progress", "parameter discovery progress", payload)
					}()
					_, discoverErr = d.DiscoverEndpoint(ctx, ep.ID, ep.URL, ep.Method, ep.RequestTemplate)
				}()
			}
		}()
	}
feedLoop:
	for _, ep := range endpoints {
		select {
		case endpointCh <- ep:
		case <-ctx.Done():
			break feedLoop
		}
	}
	close(endpointCh)
	wg.Wait()
	if err := d.flushEvents(); err != nil {
		return err
	}
	classes := make([]string, 0, len(errorGroups))
	for class := range errorGroups {
		classes = append(classes, class)
	}
	sort.Strings(classes)
	for _, class := range classes {
		group := errorGroups[class]
		_ = d.emit("parameter_discovery_error_summary", "parameter discovery endpoint errors grouped", map[string]interface{}{
			"scan_id": d.scanID, "class": group.Class, "count": group.Count,
			"example": group.Example, "sample_endpoints": group.Endpoints,
		})
	}
	if failures > 0 {
		_ = d.emit("coverage_gap", "parameter discovery could not probe some selected endpoints", map[string]interface{}{
			"scan_id": d.scanID, "module": "parameter_discovery", "failed_endpoints": failures,
			"successful_endpoints": completed - failures, "selected_endpoints": len(endpoints),
			"error_classes": classes,
		})
	}
	_ = d.emit("parameter_discovery_finished", "parameter discovery finished", map[string]interface{}{
		"scan_id": d.scanID, "endpoints": len(endpoints), "inventory_endpoints": selection.Inventory,
		"skipped_low_value": selection.SkippedLowValue, "skipped_duplicate": selection.SkippedDuplicate,
		"skipped_by_limit": selection.SkippedByLimit, "failed_endpoints": failures,
		"successful_endpoints": completed - failures, "completed_endpoints": completed,
	})
	if ctx.Err() != nil {
		return ctx.Err()
	}
	if persistenceFailure != nil {
		return persistenceFailure
	}
	if d.deferred.Load() {
		_ = d.emit("coverage_gap", "hidden parameter discovery deferred after WAF/rate-limit response", map[string]interface{}{"scan_id": d.scanID, "module": "parameter_discovery"})
		return httpclient.ErrHostDeferred
	}
	// Ordinary endpoint-level transport failures are a coverage gap, not a
	// phase failure. A phase error is reserved for an implementation panic or
	// the case where no selected endpoint could be inspected at all.
	if panicFailures > 0 || (len(endpoints) > 0 && failures == len(endpoints)) {
		return fmt.Errorf("parameter discovery completed with %d endpoint errors", failures)
	}
	return nil
}

type parameterDiscoveryErrorGroup struct {
	Class     string
	Count     int
	Example   string
	Endpoints []string
}

func parameterDiscoveryErrorClass(err error) string {
	if err == nil {
		return "unknown"
	}
	if errors.Is(err, errParameterPersistence) {
		return "persistence_error"
	}
	if strings.Contains(strings.ToLower(err.Error()), "parameter discovery panic") {
		return "panic"
	}
	if errors.Is(err, context.Canceled) {
		return "cancelled"
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return "timeout"
	}
	var netErr net.Error
	if errors.As(err, &netErr) && netErr.Timeout() {
		return "timeout"
	}
	lower := strings.ToLower(err.Error())
	switch {
	case strings.HasPrefix(lower, "parameter baseline blocked or unavailable:"):
		return "baseline_unavailable"
	case strings.Contains(lower, "request budget"), strings.Contains(lower, "budget exhausted"):
		return "budget_exhausted"
	case strings.Contains(lower, "too many redirects"), strings.Contains(lower, "redirect loop"):
		return "redirect_loop"
	case strings.Contains(lower, "scope blocked"), strings.Contains(lower, "out of scope"):
		return "scope_blocked"
	case strings.Contains(lower, "x509"), strings.Contains(lower, "certificate"), strings.Contains(lower, "tls"):
		return "tls_error"
	case strings.Contains(lower, "no such host"), strings.Contains(lower, "dns"):
		return "dns_error"
	case strings.Contains(lower, "connection refused"):
		return "connection_refused"
	case strings.Contains(lower, "connection reset"), strings.Contains(lower, "forcibly closed"), strings.Contains(lower, "unexpected eof"), lower == "eof":
		return "connection_closed"
	case strings.Contains(lower, "proxy"):
		return "proxy_error"
	default:
		return "transport_error"
	}
}

func (d *Discoverer) crossEndpointTransfer(ctx context.Context, endpoints []storage.DiscoveryEndpoint) error {
	rows, err := d.db.Conn().Query(`
		SELECT DISTINCT p.name 
		FROM parameters p
		JOIN endpoints e ON e.id = p.endpoint_id 
		WHERE e.scan_id = ? AND p.priority >= 80`, d.scanID)
	if err != nil {
		return err
	}
	defer rows.Close()

	var params []string
	for rows.Next() {
		var name string
		if err := rows.Scan(&name); err == nil {
			params = append(params, name)
		}
	}

	if len(params) == 0 {
		return rows.Err()
	}

	type transferTask struct {
		endpoint storage.DiscoveryEndpoint
		name     string
	}
	tasks := make([]transferTask, 0)
	maxTransferProbes := d.maxTransferProbes

collectTasks:
	for _, ep := range endpoints {
		if ctx.Err() != nil {
			break
		}
		knownRows, err := d.db.Conn().Query(`SELECT name FROM parameters WHERE endpoint_id = ?`, ep.ID)
		if err != nil {
			continue
		}
		known := map[string]bool{}
		for knownRows.Next() {
			var name string
			if err := knownRows.Scan(&name); err == nil {
				known[name] = true
			}
		}
		knownRows.Close()

		for _, pName := range params {
			if maxTransferProbes > 0 && len(tasks) >= maxTransferProbes {
				break collectTasks
			}
			if !known[pName] {
				tasks = append(tasks, transferTask{endpoint: ep, name: pName})
			}
		}
	}
	if len(tasks) == 0 || ctx.Err() != nil {
		return ctx.Err()
	}

	_ = d.emit("parameter_transfer_started", "cross-endpoint parameter transfer started", map[string]interface{}{
		"scan_id": d.scanID, "total": len(tasks),
	})

	workers := d.parallelism
	if workers <= 0 {
		workers = 4
	}
	if workers > len(tasks) {
		workers = len(tasks)
	}
	taskCh := make(chan transferTask, workers*2)
	var wg sync.WaitGroup
	var progressMu sync.Mutex
	completed := 0
	var transferErr error
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for task := range taskCh {
				if ctx.Err() != nil {
					return
				}
				probeErr := func() (err error) {
					defer func() {
						if rec := recover(); rec != nil {
							err = fmt.Errorf("parameter transfer panic on %s (%s): %v", task.endpoint.URL, task.name, rec)
						}
					}()
					return d.probeSingleParam(ctx, task.endpoint, task.name)
				}()
				progressMu.Lock()
				if probeErr != nil {
					transferErr = errors.Join(transferErr, probeErr)
				}
				completed++
				current := completed
				if current%25 == 0 || current == len(tasks) {
					_ = d.emit("parameter_transfer_progress", "cross-endpoint parameter transfer progress", map[string]interface{}{
						"scan_id": d.scanID, "completed": current, "total": len(tasks),
					})
				}
				progressMu.Unlock()
			}
		}()
	}

feedTasks:
	for _, task := range tasks {
		select {
		case taskCh <- task:
		case <-ctx.Done():
			break feedTasks
		}
	}
	close(taskCh)
	wg.Wait()
	_ = d.emit("parameter_transfer_finished", "cross-endpoint parameter transfer finished", map[string]interface{}{
		"scan_id": d.scanID, "completed": completed, "total": len(tasks),
	})
	return errors.Join(transferErr, ctx.Err())
}

func (d *Discoverer) probeSingleParam(ctx context.Context, ep storage.DiscoveryEndpoint, param string) error {
	m := strings.ToUpper(ep.Method)
	if m == "" {
		m = http.MethodGet
	}
	requestURL, requestBody, requestHeaders := nativeRequest(ep.URL, m, ep.RequestTemplate)
	baselineRR, err := d.do(ctx, m, requestURL, requestBody, requestHeaders)
	if err != nil {
		return err
	}
	baseline := Fingerprint(
		baselineRR.Response.StatusCode,
		baselineRR.Response.Body,
		baselineRR.Response.Duration.Milliseconds(),
		baselineRR.Response.Headers,
	)
	randParam := "__akca_rand_ctrl_8f1"

	if m == http.MethodGet || m == http.MethodHead || m == http.MethodOptions {
		var controlFP ResponseFingerprint
		var controlBody string
		if controlURL, controlRequestBody := buildCustomQueryProbe(requestURL, randParam, "akca_probe"); d.scope.IsInScope(controlURL) {
			if rr, controlErr := d.do(ctx, http.MethodGet, controlURL, controlRequestBody, requestHeaders); controlErr == nil {
				controlFP = Fingerprint(rr.Response.StatusCode, rr.Response.Body, rr.Response.Duration.Milliseconds(), rr.Response.Headers)
				controlBody = rr.Response.Body
			}
		}
		if probeURL, body := buildQueryProbe(requestURL, param); d.scope.IsInScope(probeURL) {
			if rr, perr := d.do(ctx, http.MethodGet, probeURL, body, requestHeaders); perr == nil {
				fp := Fingerprint(rr.Response.StatusCode, rr.Response.Body, rr.Response.Duration.Milliseconds(), rr.Response.Headers)
				isHit := isParameterHitWithControl(baseline, fp, controlFP, baselineRR.Response.Body, rr.Response.Body, controlBody,
					param, randParam, "akca_probe", false, 128)
				if isHit {
					if replayRR, replayErr := d.do(ctx, http.MethodGet, probeURL, body, requestHeaders); replayErr == nil {
						replayFP := Fingerprint(replayRR.Response.StatusCode, replayRR.Response.Body, replayRR.Response.Duration.Milliseconds(), replayRR.Response.Headers)
						isHit = isParameterHitWithControl(baseline, replayFP, controlFP, baselineRR.Response.Body, replayRR.Response.Body, controlBody,
							param, randParam, "akca_probe", false, 128)
					} else {
						isHit = false
					}
				}
				if isHit {
					return d.persist(ep.ID, DiscoveredParameter{Name: param, Location: LocationQuery, Priority: 75, EndpointURL: ep.URL, EndpointMethod: m})
				}
			}
		}
	}
	if m == http.MethodPost || m == http.MethodPut || m == http.MethodPatch {
		var controlFP ResponseFingerprint
		var controlBody string
		if body, location, ok := mutateNativeBody(ep.RequestTemplate, randParam, "akca_probe"); ok {
			headers := bodyProbeHeaders(requestHeaders, location)
			if rr, controlErr := d.do(ctx, m, requestURL, body, headers); controlErr == nil {
				controlFP = Fingerprint(rr.Response.StatusCode, rr.Response.Body, rr.Response.Duration.Milliseconds(), rr.Response.Headers)
				controlBody = rr.Response.Body
			}
		}
		if body, location, ok := mutateNativeBody(ep.RequestTemplate, param, "akca_probe"); ok {
			headers := bodyProbeHeaders(requestHeaders, location)
			if rr, probeErr := d.do(ctx, m, requestURL, body, headers); probeErr == nil {
				fp := Fingerprint(rr.Response.StatusCode, rr.Response.Body, rr.Response.Duration.Milliseconds(), rr.Response.Headers)
				isHit := isParameterHitWithControl(baseline, fp, controlFP, baselineRR.Response.Body, rr.Response.Body, controlBody,
					param, randParam, "akca_probe", false, 128)
				if isHit {
					if replayRR, replayErr := d.do(ctx, m, requestURL, body, headers); replayErr == nil {
						replayFP := Fingerprint(replayRR.Response.StatusCode, replayRR.Response.Body, replayRR.Response.Duration.Milliseconds(), replayRR.Response.Headers)
						isHit = isParameterHitWithControl(baseline, replayFP, controlFP, baselineRR.Response.Body, replayRR.Response.Body, controlBody,
							param, randParam, "akca_probe", false, 128)
					} else {
						isHit = false
					}
				}
				if isHit {
					return d.persist(ep.ID, DiscoveredParameter{Name: param, Location: location, Priority: 85, EndpointURL: ep.URL, EndpointMethod: m})
				}
			}
		}
	}
	return nil
}

func (d *Discoverer) persist(endpointID int64, p DiscoveredParameter) error {
	if err := d.db.SaveParameter(endpointID, p.Name, string(p.Location), p.Priority); err != nil {
		return fmt.Errorf("%w: endpoint %d parameter %s: %w", errParameterPersistence, endpointID, p.Name, err)
	}
	d.mu.Lock()
	d.eventBatch = append(d.eventBatch, map[string]interface{}{
		"name": p.Name, "location": p.Location, "priority": p.Priority,
		"method_dependent": p.MethodDependent, "endpoint": p.EndpointURL,
	})
	shouldFlush := len(d.eventBatch) >= 25
	d.mu.Unlock()
	if shouldFlush {
		if err := d.flushEvents(); err != nil {
			return fmt.Errorf("%w: %w", errParameterPersistence, err)
		}
	}
	return nil
}

func (d *Discoverer) flushEvents() error {
	d.mu.Lock()
	batch := d.eventBatch
	d.eventBatch = nil
	d.mu.Unlock()
	if len(batch) == 0 {
		return nil
	}
	return d.emit("parameter_discovered", "parameter batch", map[string]interface{}{
		"scan_id": d.scanID, "count": len(batch), "parameters": batch,
	})
}

func buildQueryProbe(endpointURL, param string) (string, []byte) {
	return buildCustomQueryProbe(endpointURL, param, "akca_probe")
}

func buildCustomQueryProbe(endpointURL, param, value string) (string, []byte) {
	if !urlutil.IsPlausibleEndpointURL(endpointURL) {
		return "", nil
	}
	u, err := url.Parse(endpointURL)
	if err != nil {
		return endpointURL, nil
	}
	q := u.Query()
	q.Set(param, value)
	u.RawQuery = q.Encode()
	return u.String(), nil
}

func buildFormProbe(endpointURL, param string) (string, []byte) {
	return buildCustomFormProbe(endpointURL, param, "akca_probe")
}

func buildCustomFormProbe(endpointURL, param, value string) (string, []byte) {
	form := url.Values{}
	form.Set(param, value)
	return endpointURL, []byte(form.Encode())
}

const defaultMultipartBoundary = "----AkcaFormBoundaryDiscovery"

func nativeRequest(endpointURL, method string, template storage.DiscoveryRequestTemplate) (string, []byte, map[string]string) {
	reqURL := endpointURL
	if template.URL != "" && urlutil.IsPlausibleEndpointURL(template.URL) {
		reqURL = template.URL
	}
	headers := cloneHeaders(template.Headers)
	if template.ContentType != "" && headerValue(headers, "Content-Type") == "" {
		headers["Content-Type"] = template.ContentType
	}
	return reqURL, []byte(template.Body), headers
}

func nativeBodyLocation(contentType, body string) Location {
	ct := strings.ToLower(strings.TrimSpace(strings.Split(contentType, ";")[0]))
	trimmed := strings.TrimSpace(body)
	switch {
	case strings.Contains(ct, "json"):
		return LocationJSON
	case strings.HasPrefix(ct, "multipart/"):
		return LocationMultipart
	case strings.Contains(ct, "xml"):
		return LocationXML
	case ct == "application/graphql":
		return LocationGraphQLQuery
	case ct == "application/x-www-form-urlencoded":
		return LocationForm
	case ct == "":
		switch {
		case json.Valid([]byte(trimmed)), strings.HasPrefix(trimmed, "{"), strings.HasPrefix(trimmed, "["):
			return LocationJSON
		case strings.HasPrefix(trimmed, "<"):
			return LocationXML
		default:
			return LocationForm
		}
	default:
		return ""
	}
}

func mutateNativeBody(template storage.DiscoveryRequestTemplate, param, value string) ([]byte, Location, bool) {
	contentType := template.ContentType
	if contentType == "" {
		contentType = headerValue(template.Headers, "Content-Type")
	}
	location := nativeBodyLocation(contentType, template.Body)
	if location == "" {
		return nil, "", false
	}
	// Reuse the replay mutator: numbers, arrays, files and sibling fields must
	// obey the same fidelity contract during discovery and later verification.
	request, err := reflection.MutateRequest(reflection.RequestTemplate{
		Method: http.MethodPost, URL: "https://request.invalid/", Body: template.Body,
		Headers: template.Headers, ContentType: contentType, AllowNewFields: true,
	}, param, string(location), value)
	if err != nil {
		return nil, "", false
	}
	return request.Body, location, true
}

func bodyProbeHeaders(base map[string]string, location Location) map[string]string {
	headers := cloneHeaders(base)
	existingCT := headerValue(headers, "Content-Type")
	if existingCT == "" {
		switch location {
		case LocationJSON:
			headers["Content-Type"] = "application/json"
		case LocationXML:
			headers["Content-Type"] = "application/xml"
		case LocationGraphQLQuery:
			headers["Content-Type"] = "application/graphql"
		case LocationMultipart:
			headers["Content-Type"] = "multipart/form-data; boundary=" + defaultMultipartBoundary
		default:
			headers["Content-Type"] = "application/x-www-form-urlencoded"
		}
	}
	return headers
}

func cloneHeaders(headers map[string]string) map[string]string {
	cloned := make(map[string]string, len(headers)+1)
	for key, value := range headers {
		cloned[key] = value
	}
	return cloned
}

func buildProbe(endpointURL, method, param string) (string, []byte) {
	switch method {
	case http.MethodPost, http.MethodPut, http.MethodPatch:
		return buildFormProbe(endpointURL, param)
	default:
		return buildQueryProbe(endpointURL, param)
	}
}

func headerValue(headers map[string]string, key string) string {
	for k, v := range headers {
		if strings.EqualFold(k, key) {
			return v
		}
	}
	return ""
}

func isParameterHit(baseFP, probeFP ResponseFingerprint, baseBody, probeBody, probeVal string, isDynamic bool, noiseThreshold int) bool {
	return isParameterHitWithControl(baseFP, probeFP, ResponseFingerprint{}, baseBody, probeBody, "", "", "", probeVal, isDynamic, noiseThreshold)
}

func isParameterHitWithControl(baseFP, probeFP, randCtrlFP ResponseFingerprint, baseBody, probeBody, randCtrlBody,
	probeName, randCtrlName, probeVal string, isDynamic bool, noiseThreshold int,
) bool {
	controlAvailable := randCtrlFP.StatusCode != 0 || randCtrlFP.BodyHash != ""
	if controlAvailable && probeFP.StatusCode == randCtrlFP.StatusCode {
		// Exact equality is generic unknown-field behaviour regardless of whether
		// the server responds with an error or a successful echo page.
		if probeFP.BodyHash == randCtrlFP.BodyHash && probeFP.HeaderHash == randCtrlFP.HeaderHash {
			return false
		}
		// Require matching stable headers as well so header-only changes are not
		// suppressed when normalized bodies match.
		if probeFP.HeaderHash == randCtrlFP.HeaderHash &&
			normalizeUnknownParameterResponse(probeBody, probeName, probeVal) ==
				normalizeUnknownParameterResponse(randCtrlBody, randCtrlName, probeVal) {
			return false
		}
	}
	// 1. Status code changed (e.g. 200 -> 400, 422, 500)
	if probeFP.StatusCode != baseFP.StatusCode {
		return true
	}
	// 2. Semantic diff (nested JSON keys/array counts or error keywords absent in control)
	if SemanticDiffersWithControl(baseBody, probeBody, randCtrlBody) {
		return true
	}
	// 3. Injected probe value is reflected in the response (was absorbed/handled)
	if probeVal != "" && strings.Contains(probeBody, probeVal) && !strings.Contains(baseBody, probeVal) &&
		(!controlAvailable || !strings.Contains(randCtrlBody, probeVal)) {
		return true
	}
	// 4. On a static page, standard fingerprinted difference
	if !isDynamic {
		return Differs(baseFP, probeFP)
	}
	// 5. On a dynamic page, length change must exceed natural noise threshold by a solid margin
	lenDiff := abs(probeFP.BodyLength - baseFP.BodyLength)
	if lenDiff > noiseThreshold && lenDiff > 256 {
		return true
	}
	return false
}

func withNoCacheHeaders(headers map[string]string) map[string]string {
	cloned := cloneHeaders(headers)
	if cloned == nil {
		cloned = make(map[string]string, 2)
	}
	cloned["Cache-Control"] = "no-cache"
	cloned["Pragma"] = "no-cache"
	return cloned
}

func normalizeUnknownParameterResponse(body, parameter, value string) string {
	normalized := strings.ToLower(strings.TrimSpace(body))
	paramLower := strings.ToLower(strings.TrimSpace(parameter))
	if paramLower != "" {
		// Token boundaries prevent 1-2 char params ("s", "id") from mangling
		// substrings inside words like "https" or "valid", while masking both
		// quoted and unquoted reflections like `{"error":"unknown field id"}`.
		re := regexp.MustCompile(`(^|[^a-z0-9_])` + regexp.QuoteMeta(paramLower) + `($|[^a-z0-9_])`)
		normalized = re.ReplaceAllString(normalized, "${1}__akca_param__${2}")
		normalized = re.ReplaceAllString(normalized, "${1}__akca_param__${2}")
	}
	for _, token := range []string{
		strings.ToLower(value),
		"akca_probe", "akca_confirm", "akca_confirm_7f2a",
	} {
		if token != "" {
			normalized = strings.ReplaceAll(normalized, token, "__akca_value__")
		}
	}
	return strings.Join(strings.Fields(normalized), " ")
}

func SemanticDiffers(baseBody, probeBody string) bool {
	return SemanticDiffersWithControl(baseBody, probeBody, "")
}

func SemanticDiffersWithControl(baseBody, probeBody, randCtrlBody string) bool {
	if baseBody == probeBody {
		return false
	}
	var baseDoc, probeDoc interface{}
	if json.Unmarshal([]byte(baseBody), &baseDoc) == nil && json.Unmarshal([]byte(probeBody), &probeDoc) == nil {
		if jsonStructureDiffers(baseDoc, probeDoc) {
			return true
		}
	}
	baseLower := strings.ToLower(baseBody)
	probeLower := strings.ToLower(probeBody)
	ctrlLower := strings.ToLower(randCtrlBody)
	for _, kw := range []string{"invalid", "missing", "required", "error", "bad request"} {
		inBase := strings.Contains(baseLower, kw)
		inProbe := strings.Contains(probeLower, kw)
		if inBase != inProbe {
			if ctrlLower != "" && strings.Contains(ctrlLower, kw) == inProbe {
				continue
			}
			return true
		}
	}
	return false
}

func jsonStructureDiffers(baseDoc, probeDoc interface{}) bool {
	switch bv := baseDoc.(type) {
	case map[string]interface{}:
		pv, ok := probeDoc.(map[string]interface{})
		if !ok {
			return true
		}
		if len(bv) != len(pv) {
			return true
		}
		for k, bChild := range bv {
			pChild, exists := pv[k]
			if !exists {
				return true
			}
			if jsonStructureDiffers(bChild, pChild) {
				return true
			}
		}
	case []interface{}:
		pv, ok := probeDoc.([]interface{})
		if !ok || len(bv) != len(pv) {
			return true
		}
		if len(bv) > 0 && len(pv) > 0 {
			if jsonStructureDiffers(bv[0], pv[0]) {
				return true
			}
		}
	}
	return false
}

func paramVariants(name string) []string {
	variants := []string{name}
	if strings.Contains(name, "_") {
		parts := strings.Split(name, "_")
		camel := parts[0]
		for _, p := range parts[1:] {
			if len(p) > 0 {
				camel += strings.Title(p)
			}
		}
		if camel != name {
			variants = append(variants, camel)
		}
	}
	var snake []rune
	for i, r := range name {
		if i > 0 && r >= 'A' && r <= 'Z' {
			snake = append(snake, '_')
		}
		snake = append(snake, unicode.ToLower(r))
	}
	snakeStr := string(snake)
	if snakeStr != name {
		variants = append(variants, snakeStr)
	}
	return variants
}

func (d *Discoverer) String() string {
	return fmt.Sprintf("discoverer[%s wordlist=%d cap=%d]", d.scanID, WordlistSize(), d.wordlistCap)
}

func (d *Discoverer) SetMaxProbes(n int) {
	d.maxProbes = n
}

func (d *Discoverer) SetWordlistCap(n int) {
	d.wordlistCap = n
}

func (d *Discoverer) SetMaxHits(n int) {
	d.maxHits = n
}

func (d *Discoverer) SetMaxTransferProbes(n int) {
	d.maxTransferProbes = n
}

func (d *Discoverer) SetParallelism(n int) {
	if n > 0 {
		d.parallelism = n
		d.probeSlots = make(chan struct{}, n)
	}
}

func Now() time.Time { return time.Now().UTC() }
