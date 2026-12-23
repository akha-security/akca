package modules

import (
	"context"
	"encoding/json"
	"fmt"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"

	"github.com/akha-security/akca/engine/internal/httpclient"
	"github.com/akha-security/akca/engine/internal/payloadgen"
)

func (r *Runner) RunGroupB(ctx context.Context, targets []ScanTarget) ([]ModuleFinding, error) {
	_ = r.emit("vuln_modules_b_started", "SSRF, LFI & XXE scanning started", map[string]interface{}{
		"scan_id": r.scanID, "targets": len(targets),
	})

	workers := r.cfg.PerHostConcurrency
	if workers <= 0 {
		workers = 8
	}
	if workers > len(targets) {
		workers = len(targets)
	}

	var mu sync.Mutex
	var findings []ModuleFinding
	var testedCount atomic.Int64
	var skippedBudgetCount atomic.Int64

	targetCh := make(chan ScanTarget, moduleQueueCapacity(workers, len(targets)))

	var wg sync.WaitGroup
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			defer func() {
				if rec := recover(); rec != nil {
					_ = r.emit("log", fmt.Sprintf("RunGroupB worker recovered from panic: %v", rec), map[string]interface{}{"scan_id": r.scanID})
				}
			}()
			for target := range targetCh {
				if ctx.Err() != nil {
					return
				}
				if !r.canModuleProbe("ssrf") {
					skippedBudgetCount.Add(1)
					continue
				}
				if !r.scope.IsInScope(target.EndpointURL) {
					continue
				}
				testedCount.Add(1)
				func() {
					defer func() {
						if rec := recover(); rec != nil {
							_ = r.emit("log", fmt.Sprintf("RunGroupB target %s recovered from panic: %v", target.EndpointURL, rec), map[string]interface{}{"scan_id": r.scanID})
						}
					}()
					var localFindings []ModuleFinding
					if r.cfg.AllowsModule("ssrf") {
						localFindings = append(localFindings, r.runSSRF(ctx, target)...)
					}
					if r.cfg.AllowsModule("xxe") {
						localFindings = append(localFindings, r.runXXE(ctx, target)...)
					}
					if r.cfg.AllowsModule("lfi") {
						localFindings = append(localFindings, r.runLFI(ctx, target)...)
					}
					if r.cfg.AllowsModule("file_upload") {
						localFindings = append(localFindings, r.runFileUpload(ctx, target)...)
					}
					if r.cfg.AllowsModule("idor") {
						localFindings = append(localFindings, r.runIDOR(ctx, target)...)
					}
					if r.cfg.AllowsModule("bfla") {
						localFindings = append(localFindings, r.runBFLA(ctx, target)...)
					}
					if r.cfg.AllowsModule("open_redirect") {
						localFindings = append(localFindings, r.runOpenRedirect(ctx, target)...)
					}
					if r.cfg.AllowsModule("host_header") {
						localFindings = append(localFindings, r.runHostHeader(ctx, target)...)
					}
					if r.cfg.AllowsModule("second_order") {
						localFindings = append(localFindings, r.runSecondOrder(ctx, target)...)
					}

					if len(localFindings) > 0 {
						mu.Lock()
						findings = append(findings, localFindings...)
						mu.Unlock()
					}
				}()
			}
		}()
	}
	feedModuleTargets(ctx, targetCh, targets)
	wg.Wait()

	r.releaseUnusedCategoryBudget("serverside")
	totalTargets := len(targets)
	tested := int(testedCount.Load())
	skipped := int(skippedBudgetCount.Load())
	coveragePct := 100.0
	if totalTargets > 0 {
		coveragePct = float64(tested) / float64(totalTargets) * 100.0
	}
	_ = r.emit("vuln_modules_b_finished", "SSRF, LFI & XXE scanning finished", map[string]interface{}{
		"scan_id": r.scanID, "findings": len(findings),
		"targets_tested": tested, "targets_total": totalTargets,
		"coverage_percentage": fmt.Sprintf("%.1f%%", coveragePct),
	})
	if skipped > 0 {
		r.emitOnce("group_budget_starved:group_b", "coverage_gap",
			fmt.Sprintf("Server-side scan group was budget-starved: tested %d of %d targets (%.1f%% coverage)", tested, totalTargets, coveragePct),
			map[string]interface{}{
				"scan_id": r.scanID, "group": "group_b",
				"targets_tested": tested, "targets_total": totalTargets,
				"coverage_pct": coveragePct,
			},
		)
	}
	return findings, nil
}

func (r *Runner) RunGroupBFromDB(ctx context.Context, limit int) ([]ModuleFinding, error) {
	targets, err := r.LoadTargetsWithEndpointsFromDB(limit)
	if err != nil {
		return nil, err
	}
	return r.RunGroupB(ctx, targets)
}

func (r *Runner) runSSRF(ctx context.Context, target ScanTarget) []ModuleFinding {
	if ok, reason := r.shouldRunModule("ssrf", target); !ok {
		r.emitSkip("ssrf", target, reason)
		return nil
	}
	// Callback attempts lead the sequence, but delivery alone is never a finding.
	if r.cfg.EnableOAST && r.oast != nil {
		probes := r.buildSSRFOASTProbes(ctx, target)
		if sent := r.sendSSRFOASTProbes(ctx, target, probes); sent > 0 {
			_ = r.emit("ssrf_oast_probe_coverage", "SSRF callback attempt recorded", map[string]interface{}{"scan_id": r.scanID, "endpoint": target.EndpointURL, "parameter": target.Parameter, "probes_sent": sent})
		}
	}
	// Weak/non-URL inputs retain callback-only coverage unless full module coverage is enabled.
	if ready, reason := ssrfReady(target); !ready && !r.cfg.FullModuleCoverage() {
		r.emitSkip("ssrf", target, reason)
		return nil
	}
	baseline, ok, reason := r.stableNativeBaselineForModule(ctx, "ssrf", target)
	if !ok {
		single, err := r.probeForModule(ctx, "ssrf", target, nativeTargetValue(target))
		if err != nil || single.Response.StatusCode < 200 || isInfrastructureError(single.Response.StatusCode) || single.Response.StatusCode == 501 || single.Response.WAFBlocked || single.Response.BodyTruncated {
			r.emitSkip("ssrf", target, reason)
			return nil
		}
		baseline = single
	}
	if baseline.Response.WAFBlocked {
		r.emitSkip("ssrf", target, "baseline blocked by WAF")
		return nil
	}
	if baseline.Response.BodyTruncated {
		r.emitSkip("ssrf", target, "baseline response body truncated")
		return nil
	}
	if baseline.Response.StatusCode < 200 || isInfrastructureError(baseline.Response.StatusCode) || baseline.Response.StatusCode == 501 {
		r.emitSkip("ssrf", target, fmt.Sprintf("baseline returned HTTP %d", baseline.Response.StatusCode))
		return nil
	}
	var (
		out         []ModuleFinding
		controlDone bool
		controlOK   bool
		controlRR   httpclient.RequestResponse
	)
	for _, p := range r.modulePayloads(target, "ssrf", "") {
		if ctx.Err() != nil {
			return out
		}
		if p.IsControl || p.IsNegativeControl || p.ExpectedSignal == "blind_oast" {
			continue
		}
		rr, err := r.probeForModule(ctx, "ssrf", target, p.Value)
		if err != nil || rr.Response.WAFBlocked || rr.Response.BodyTruncated || !ssrfSignalConfirmed(p, baseline.Response, rr.Response, p.ExpectedSignal) {
			continue
		}
		if canonicalSSRFSignal(p, p.ExpectedSignal) == "internal_ip" &&
			!ssrfInternalServiceMarker(strings.ToLower(rr.Response.Body), strings.ToLower(baseline.Response.Body)) {
			if !controlDone {
				controlDone = true
				crr, cerr := r.probeForModule(ctx, "ssrf", target, "http://akca-ssrf-control.invalid/")
				if cerr == nil && !crr.Response.WAFBlocked && !crr.Response.BodyTruncated && crr.Response.StatusCode >= 200 && crr.Response.StatusCode < 300 {
					controlRR = crr
					controlOK = true
				}
			}
			if controlOK && bodyDiffRatio(normalizeVolatileFields(controlRR.Response.Body), normalizeVolatileFields(rr.Response.Body)) < 0.15 {
				continue
			}
		}
		f := r.verifyAndBuild(ctx, "ssrf", target, p, baseline, rr, p.ExpectedSignal, false, false, "", "")
		if f != nil && r.recordFinding(ctx, &out, f, "ssrf", p.ExpectedSignal) {
			return out
		}
	}
	return out
}
func (r *Runner) buildSSRFOASTProbes(ctx context.Context, target ScanTarget) []payloadgen.Payload {
	const templateURL = "https://akca-oast-template.invalid/"
	templates := r.generatedModulePayloads(target, "ssrf", templateURL)
	probes := make([]payloadgen.Payload, 0, len(templates))
	probeIndex := 0
	for _, template := range templates {
		if template.ExpectedSignal != "blind_oast" {
			continue
		}
		probeIndex++
		callbackURL := strings.TrimSpace(r.oastURL(ctx,
			fmt.Sprintf("ssrf-%s-%d", target.Parameter, probeIndex), target, "ssrf"))
		if callbackURL == "" {
			continue
		}
		for _, candidate := range r.generatedModulePayloads(target, "ssrf", callbackURL) {
			if sameOASTPayloadVariant(template, candidate) {
				probes = append(probes, candidate)
				break
			}
		}
	}
	return probes
}

func sameOASTPayloadVariant(left, right payloadgen.Payload) bool {
	return left.ExpectedSignal == "blind_oast" && right.ExpectedSignal == "blind_oast" &&
		left.Variant == right.Variant && left.Encoding == right.Encoding &&
		left.WAFAdapted == right.WAFAdapted && left.WAFVendor == right.WAFVendor &&
		left.Technique == right.Technique && left.TransportEncoding == right.TransportEncoding
}

func (r *Runner) sendSSRFOASTProbes(ctx context.Context, target ScanTarget, probes []payloadgen.Payload) int {
	sent := 0
	for _, p := range probes {
		if r.sendOASTProbe(ctx, target, strings.TrimSpace(p.Value)) {
			sent++
		}
	}
	return sent
}

func ssrfSignal(body, baseline, signal string) bool {
	p := payloadgen.Payload{ExpectedSignal: signal}
	return ssrfSignalConfirmed(p,
		httpclient.ResponseRecord{Body: baseline},
		httpclient.ResponseRecord{Body: body},
		signal,
	)
}

func normalizedSSRFSignal(p payloadgen.Payload) string {
	return canonicalSSRFSignal(p, p.ExpectedSignal)
}

// ssrfHighConfidenceMetadata returns true when the response body contains
// cloud provider metadata fingerprints that cannot occur by accident. These
// patterns are specific enough that a single matching probe is sufficient
// to report at HighConfidence level.
func ssrfHighConfidenceMetadata(p payloadgen.Payload, baseline, probe httpclient.ResponseRecord, signal string) bool {
	if !ssrfSignalConfirmed(p, baseline, probe, signal) {
		return false
	}
	body := strings.ToLower(probe.Body)
	base := strings.ToLower(baseline.Body)
	switch canonicalSSRFSignal(p, signal) {
	case "aws_metadata":
		return awsMetadataDetected(body, base)
	case "gcp_metadata":
		if strings.EqualFold(headerCI(probe.Headers, "Metadata-Flavor"), "Google") {
			return newMarkerCount(body, base, []string{"project/project-id", "instance/id", "service-accounts/", "hostname"}) >= 1
		}
		return newMarkerCount(body, base, []string{"project/project-id", "instance/id", "service-accounts/", "email", "scopes"}) >= 2
	case "azure_metadata":
		return newMarkerCount(body, base, []string{"vmid", "subscriptionid", "resourcegroupname", "microsoft.compute", "azureenvironment"}) >= 2
	case "alibaba_metadata":
		return newMarkerCount(body, base, []string{"owner-account-id", "region-id", "zone-id", "image-id", "instance/instance-type"}) >= 2
	case "do_metadata":
		return newMarkerCount(body, base, []string{"droplet_id", "vendor_data", "public_keys", "region", "hostname"}) >= 2
	case "oracle_metadata":
		return newMarkerCount(body, base, []string{"compartmentid", "canonicalregionname", "ocid1.", "oraclecloud.com", "shape"}) >= 2
	case "tencent_metadata":
		return newMarkerCount(body, base, []string{"app-id", "placement/region", "instance/instance-name", "instance/instance-id"}) >= 2
	case "packet_metadata":
		return newMarkerCount(body, base, []string{"bonding_mode", "facility", "operating_system", "iqn"}) >= 2
	default:
		return false
	}
}

func (r *Runner) stableNativeBaseline(ctx context.Context, target ScanTarget) (httpclient.RequestResponse, bool, string) {
	return r.stableNativeBaselineForModule(ctx, "", target)
}

// stableNativeBaselineForModule sends the same request 3 times and verifies that
// the responses are nearly identical (same status code, body diff ratio < 0.35).
// When the baseline is unstable the third return value describes why, so the
// caller can emit a diagnostic skip event instead of silently dropping the target.
func (r *Runner) stableNativeBaselineForModule(ctx context.Context, module string, target ScanTarget) (httpclient.RequestResponse, bool, string) {
	value := nativeTargetValue(target)
	var samples []httpclient.RequestResponse
	for i := 0; i < 3; i++ {
		rr, err := r.probeForModule(ctx, module, target, value)
		if err != nil {
			continue
		}
		samples = append(samples, rr)
	}
	if len(samples) < 2 {
		fallback, err := r.cachedEmptyProbe(ctx, target)
		if err == nil {
			samples = append(samples, fallback)
		}
	}
	if len(samples) < 2 {
		return httpclient.RequestResponse{}, false, "baseline probe produced fewer than two usable responses"
	}
	statusCounts := map[int]int{}
	modalStatus, modalCount := 0, 0
	for _, sample := range samples {
		statusCounts[sample.Response.StatusCode]++
		if statusCounts[sample.Response.StatusCode] > modalCount {
			modalStatus, modalCount = sample.Response.StatusCode, statusCounts[sample.Response.StatusCode]
		}
	}
	if modalCount < 2 {
		return httpclient.RequestResponse{}, false, "unstable baseline: no status code was reproduced"
	}
	var modal []httpclient.RequestResponse
	for _, sample := range samples {
		if sample.Response.StatusCode == modalStatus {
			modal = append(modal, sample)
		}
	}
	bestRatio := 2.0
	best := modal[0]
	for i := 0; i < len(modal); i++ {
		for j := i + 1; j < len(modal); j++ {
			ratio := bodyDiffRatio(normalizeVolatileFields(modal[i].Response.Body), normalizeVolatileFields(modal[j].Response.Body))
			if ratio < bestRatio {
				bestRatio = ratio
				best = modal[i]
			}
		}
	}
	if bestRatio > 0.85 {
		return httpclient.RequestResponse{}, false, fmt.Sprintf("unstable baseline: best reproduced body diff ratio %.4f exceeds threshold 0.85", bestRatio)
	}
	if len(modal) >= 2 {
		bodies := make([]string, 0, len(modal))
		for _, sample := range modal {
			bodies = append(bodies, sample.Response.Body)
		}
		r.learnEndpointVolatility(target, bodies)
	}
	return best, true, ""
}

func nativeTargetValue(target ScanTarget) string {
	u, err := url.Parse(target.EndpointURL)
	if err == nil && target.Parameter != "" {
		if value, exists := u.Query()[target.Parameter]; exists && len(value) > 0 {
			return value[0]
		}
	}
	body := target.BodyTemplate
	if body == "" {
		body = target.RequestTemplate.Body
	}
	if body != "" && target.Parameter != "" {
		location := strings.ToLower(strings.TrimSpace(target.Location))
		if location == "form" {
			if values, err := url.ParseQuery(body); err == nil {
				return values.Get(target.Parameter)
			}
		}
		if location == "json" || strings.Contains(strings.ToLower(target.Profile.ContentType), "json") || strings.HasPrefix(strings.TrimSpace(body), "{") || strings.HasPrefix(strings.TrimSpace(body), "[") {
			var doc any
			if json.Unmarshal([]byte(body), &doc) == nil {
				normParam := strings.ReplaceAll(target.Parameter, "[", ".")
				normParam = strings.ReplaceAll(normParam, "]", "")
				normParam = strings.Trim(normParam, ".")
				parts := strings.Split(normParam, ".")
				if val, found := getJSONValueByPath(doc, parts); found {
					return fmt.Sprint(val)
				}
			}
		}
	}
	location := strings.ToLower(strings.TrimSpace(target.Location))
	if location == "" {
		location = strings.ToLower(strings.TrimSpace(target.Profile.ParameterLocation))
	}
	if location == "header" && target.Parameter != "" {
		for k, v := range target.RequestTemplate.Headers {
			if strings.EqualFold(strings.TrimSpace(k), strings.TrimSpace(target.Parameter)) && strings.TrimSpace(v) != "" {
				return v
			}
		}
		switch strings.ToLower(strings.TrimSpace(target.Parameter)) {
		case "user-agent":
			return "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36"
		case "referer":
			if strings.TrimSpace(target.EndpointURL) != "" {
				return target.EndpointURL
			}
			return "https://example.com/"
		case "x-forwarded-for", "x-real-ip", "client-ip", "true-client-ip", "cf-connecting-ip", "x-client-ip":
			return "203.0.113.10"
		}
	}
	if location == "path" && target.Parameter != "" {
		if u, err := url.Parse(target.EndpointURL); err == nil {
			segments := strings.Split(strings.Trim(u.EscapedPath(), "/"), "/")
			if strings.HasPrefix(target.Parameter, "path_segment_") {
				index, parseErr := strconv.Atoi(strings.TrimPrefix(target.Parameter, "path_segment_"))
				if parseErr == nil && index >= 0 && index < len(segments) {
					if value, unescapeErr := url.PathUnescape(segments[index]); unescapeErr == nil {
						return value
					}
				}
				return ""
			}
			for _, segment := range segments {
				value, unescapeErr := url.PathUnescape(segment)
				if unescapeErr != nil {
					continue
				}
				if value == "{"+target.Parameter+"}" || value == ":"+target.Parameter || value == "["+target.Parameter+"]" {
					return value
				}
			}
		}
	}
	return ""
}

func getJSONValueByPath(current any, path []string) (any, bool) {
	if len(path) == 0 || current == nil {
		return nil, false
	}
	switch node := current.(type) {
	case map[string]any:
		val, exists := node[path[0]]
		if !exists {
			return nil, false
		}
		if len(path) == 1 {
			return val, true
		}
		return getJSONValueByPath(val, path[1:])
	case []any:
		idx, err := strconv.Atoi(path[0])
		if err == nil && idx >= 0 && idx < len(node) {
			if len(path) == 1 {
				return node[idx], true
			}
			return getJSONValueByPath(node[idx], path[1:])
		}
		for _, item := range node {
			if val, ok := getJSONValueByPath(item, path); ok {
				return val, true
			}
		}
	}
	return nil, false
}

func isNumericTargetValue(target ScanTarget) bool {
	val := strings.TrimSpace(nativeTargetValue(target))
	if val == "" {
		return false
	}
	if _, err := strconv.ParseInt(val, 10, 64); err == nil {
		return true
	}
	if _, err := strconv.ParseFloat(val, 64); err == nil {
		return true
	}
	return false
}
