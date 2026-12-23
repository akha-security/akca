package modules

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/akha-security/akca/engine/internal/httpclient"
	"github.com/akha-security/akca/engine/internal/payloadgen"
	"github.com/akha-security/akca/engine/internal/verification"
)

func (r *Runner) probeWithBody(ctx context.Context, target ScanTarget, body string, contentType string, headers map[string]string) (httpclient.RequestResponse, error) {
	return r.probeWithBodyForModule(ctx, "", target, body, contentType, headers)
}

func (r *Runner) probeWithBodyForModule(ctx context.Context, module string, target ScanTarget, body string, contentType string, headers map[string]string) (httpclient.RequestResponse, error) {
	return r.probeWithRawBodyForModule(ctx, module, target, []byte(body), contentType, headers)
}

func (r *Runner) probeWithRawBodyForModule(ctx context.Context, module string, target ScanTarget, body []byte, contentType string, headers map[string]string) (httpclient.RequestResponse, error) {
	method := strings.ToUpper(target.Method)
	if method == "" {
		method = "POST"
	}
	if headers == nil {
		headers = map[string]string{}
	}
	if contentType != "" {
		headers["Content-Type"] = contentType
	}
	headers = mergeHeaders(headers, r.wafHeadersForModule(module, target.EndpointURL))
	headers = sanitizeProbeHeaders(method, body, headers)
	headers = r.registerRuntimeProbe(target, string(body), headers)
	if r.client == nil {
		return httpclient.RequestResponse{}, errors.New("http client is nil")
	}
	if err := r.waitForHostHealth(ctx, target.EndpointURL); err != nil {
		return httpclient.RequestResponse{}, err
	}
	rr, err := r.client.Do(ctx, method, target.EndpointURL, body, headers)
	r.recordHostProbeHealth(target.EndpointURL, rr, err)
	return rr, err
}

func (r *Runner) cachedEmptyProbe(ctx context.Context, target ScanTarget) (httpclient.RequestResponse, error) {
	key := emptyProbeCacheKey(target)
	r.baselineMu.Lock()
	if rr, ok := r.baselineCache["probe|"+key]; ok {
		r.baselineMu.Unlock()
		noteCachedEvidence(ctx, rr)
		return rr, nil
	}
	r.baselineMu.Unlock()

	rr, err := r.probe(ctx, target, "")
	if err != nil {
		return httpclient.RequestResponse{}, err
	}
	r.cacheBaseline("probe|"+key, rr)
	return rr, nil
}

// cachedEmptyProbeWithHardLimit counts a baseline only when it actually has to
// reach the network. The former call sites reserved a request slot before the
// cache lookup, so cache hits silently consumed scarce module capacity.
func (r *Runner) cachedEmptyProbeWithHardLimit(ctx context.Context, module string, limit int, target ScanTarget) (httpclient.RequestResponse, error) {
	key := emptyProbeCacheKey(target)
	r.baselineMu.Lock()
	if rr, ok := r.baselineCache["probe|"+key]; ok {
		r.baselineMu.Unlock()
		noteCachedEvidence(ctx, rr)
		return rr, nil
	}
	r.baselineMu.Unlock()

	if !r.reserveHardModuleProbe(module, limit, target.EndpointURL) {
		return httpclient.RequestResponse{}, errModuleHardProbeLimit
	}
	rr, err := r.probe(ctx, target, "")
	if err != nil {
		return httpclient.RequestResponse{}, err
	}
	r.cacheBaseline("probe|"+key, rr)
	return rr, nil
}

func emptyProbeCacheKey(target ScanTarget) string {
	return fmt.Sprintf("%s|%s|%s|%s|%s|%s", target.EndpointURL, strings.ToUpper(target.Method), target.Parameter, target.Location, target.Profile.ParameterLocation, target.Profile.ContentType)
}

func observedResponse(ctx context.Context, target ScanTarget, requireComplete bool) (httpclient.RequestResponse, bool) {
	if target.ObservedResponse == nil || target.ObservedResponse.Response.StatusCode <= 0 || (requireComplete && !target.ObservedComplete) {
		return httpclient.RequestResponse{}, false
	}
	rr := *target.ObservedResponse
	noteCachedEvidence(ctx, rr)
	return rr, true
}

func (r *Runner) cachedEmptyHeaderProbe(ctx context.Context, target ScanTarget) (httpclient.RequestResponse, error) {
	key := fmt.Sprintf("%s|%s|%s|%s|%s|%s", target.EndpointURL, strings.ToUpper(target.Method), target.Parameter, target.Location, target.Profile.ParameterLocation, target.Profile.ContentType)
	r.baselineMu.Lock()
	if rr, ok := r.baselineCache["headers|"+key]; ok {
		r.baselineMu.Unlock()
		noteCachedEvidence(ctx, rr)
		return rr, nil
	}
	r.baselineMu.Unlock()

	rr, err := r.probeWithHeaders(ctx, target, "", nil)
	if err != nil {
		return httpclient.RequestResponse{}, err
	}
	r.cacheBaseline("headers|"+key, rr)
	return rr, nil
}

const (
	maxBaselineCacheEntries = 512
	maxBaselineCacheBytes   = 512 * 1024
	maxSecretScanEntries    = 1024
)

func (r *Runner) cacheBaseline(key string, rr httpclient.RequestResponse) {
	status := rr.Response.StatusCode
	if rr.Response.WAFBlocked || status == 429 || status >= 500 || len(rr.Response.Body) > maxBaselineCacheBytes {
		// Transient rejection or oversized body should not be pinned in cache.
		return
	}
	r.baselineMu.Lock()
	if r.baselineCache == nil {
		r.baselineCache = make(map[string]httpclient.RequestResponse)
	}
	if _, exists := r.baselineCache[key]; !exists {
		if len(r.baselineCache) >= maxBaselineCacheEntries && len(r.baselineOrder) > 0 {
			oldest := r.baselineOrder[0]
			r.baselineOrder = r.baselineOrder[1:]
			delete(r.baselineCache, oldest)
		}
		r.baselineOrder = append(r.baselineOrder, key)
	}
	r.baselineCache[key] = rr
	r.baselineMu.Unlock()
}

func (r *Runner) probeWithHeaders(ctx context.Context, target ScanTarget, payload string, headers map[string]string) (httpclient.RequestResponse, error) {
	return r.probeWithHeadersForModule(ctx, "", target, payload, headers)
}

// probeHeadersOnlyForModule preserves the discovered HTTP method and request
// URL exactly. It is intended for endpoint/header tests where upgrading GET to
// POST or injecting an empty parameter would change the tested behavior.
func (r *Runner) probeHeadersOnlyForModule(ctx context.Context, module string, target ScanTarget, headers map[string]string) (httpclient.RequestResponse, error) {
	return r.probeTemplateForModule(ctx, module, target, nil, headers)
}

func (r *Runner) probeWithHeadersForModule(ctx context.Context, module string, target ScanTarget, payload string, headers map[string]string) (httpclient.RequestResponse, error) {
	if payload == "" {
		return r.probeTemplateForModule(ctx, module, target, nil, headers)
	}
	return r.probeTemplateForModule(ctx, module, target, &payload, headers)
}

func (r *Runner) recordFinding(_ context.Context, out *[]ModuleFinding, f *ModuleFinding, module, signal string) bool {
	if f == nil || !findingProofEligibleForScan(*f, r.scanID) {
		return false
	}
	if err := r.persistFinding(*f, module, signal); err != nil {
		if errors.Is(err, errDuplicateFinding) {
			return false
		}
		r.executionErrors.Add(1)
		if r.emit != nil {
			_ = r.emit("scan_error", "finding could not be persisted: "+err.Error(), map[string]interface{}{
				"scan_id": r.scanID, "module": module, "endpoint": f.Endpoint,
				"parameter": f.Parameter, "vuln_class": f.VulnClass,
			})
		}
		return false
	}
	if f.Evidence.Payload.WAFAdapted && f.Evidence.Payload.Encoding != "" {
		r.recordLiveWAFTechnique(f.Endpoint, f.Evidence.Payload.Encoding, true)
	}
	*out = append(*out, *f)
	return true
}

func findingProofEligible(f ModuleFinding) bool {
	policy, governed := verification.ProofPolicy(f.VulnClass)
	result := f.Evidence.Verification
	if !governed || !result.ProofSatisfied || result.Suppressed ||
		result.ProofPolicy != policy.Version || !slices.Contains(policy.AllowedProofTypes, result.ProofType) ||
		len(result.Observations) == 0 || !verification.ValidateObservations(result.Observations) {
		return false
	}
	scanID := result.Observations[0].ScanID
	for _, item := range result.Observations {
		if item.ScanID != scanID || item.Module != policy.Module || item.Endpoint != f.Endpoint ||
			item.Parameter != f.Parameter || (f.Location != "" && !strings.EqualFold(item.Location, f.Location)) {
			return false
		}
	}
	return true
}

func findingProofEligibleForScan(f ModuleFinding, scanID string) bool {
	return scanID != "" && findingProofEligible(f) && f.Evidence.Verification.Observations[0].ScanID == scanID
}

func defaultPayload(vulnClass, variant, value, signal string) payloadgen.Payload {
	return payloadgen.Payload{
		Value: value, VulnClass: vulnClass, Variant: variant, Family: vulnClass,
		ExpectedSignal: signal,
	}
}
