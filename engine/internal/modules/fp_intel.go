package modules

import (
	"context"
	"net/http"
	"net/url"
	"strings"

	"github.com/akha-security/akca/engine/internal/config"
	"github.com/akha-security/akca/engine/internal/httpclient"
	"github.com/akha-security/akca/engine/internal/learning"
	"github.com/akha-security/akca/engine/internal/storage"
	"github.com/akha-security/akca/engine/internal/verification"
)

const (
	maxVolatileMaskEntries  = 1024
	maxHoneypotCacheEntries = 1024
	maxSoft404Origins       = 128
	maxFPStatEntries        = 2048
)

type honeypotObservation struct {
	canaries []string
	bodies   []string
}

type originSoft404Entry struct {
	ready     chan struct{}
	confirmed bool
	template  verification.Soft404Template
}

type fpCounter struct {
	falsePositives int
	confirmed      int
}

func (r *Runner) isLiveNetworkClient() bool {
	if r == nil || r.client == nil {
		return false
	}
	live, ok := r.client.(interface{ IsLiveNetworkClient() bool })
	return ok && live.IsLiveNetworkClient()
}

func (r *Runner) volatileMaskKey(target ScanTarget) string {
	method := strings.ToUpper(strings.TrimSpace(target.Method))
	if method == "" {
		method = http.MethodGet
	}
	rawURL := strings.TrimSpace(target.EndpointURL)
	if u, err := url.Parse(rawURL); err == nil {
		u.Fragment = ""
		rawURL = u.String()
	}
	return method + "|" + rawURL
}

func (r *Runner) learnEndpointVolatility(target ScanTarget, bodies []string) {
	if r == nil || len(bodies) < 2 {
		return
	}
	mask := verification.LearnVolatileMask(bodies)
	if mask.Empty() {
		return
	}
	key := r.volatileMaskKey(target)
	r.volatileMaskMu.Lock()
	defer r.volatileMaskMu.Unlock()
	if r.volatileMasks == nil {
		r.volatileMasks = make(map[string]verification.VolatileMask)
	}
	if _, exists := r.volatileMasks[key]; !exists && len(r.volatileMasks) >= maxVolatileMaskEntries {
		r.volatileMasks = make(map[string]verification.VolatileMask)
	}
	r.volatileMasks[key] = mask
}

func (r *Runner) endpointVolatileMask(target ScanTarget) *verification.VolatileMask {
	if r == nil {
		return nil
	}
	key := r.volatileMaskKey(target)
	r.volatileMaskMu.RLock()
	mask, ok := r.volatileMasks[key]
	r.volatileMaskMu.RUnlock()
	if !ok || mask.Empty() {
		return nil
	}
	cp := verification.VolatileMask{
		JSONPaths:     append([]string(nil), mask.JSONPaths...),
		VolatileLines: append([]string(nil), mask.VolatileLines...),
	}
	return &cp
}

func supportsHoneypotCheck(module string) bool {
	switch strings.ToLower(strings.TrimSpace(module)) {
	case "sqli", "ssti", "nosql", "command_injection", "lfi", "xxe",
		"ldap", "xpath", "ldap_xpath_injection", "server_side_js_injection", "ssrf":
		return true
	default:
		return false
	}
}

func (r *Runner) maybePopulateHoneypot(
	ctx context.Context,
	module string,
	target ScanTarget,
	payload string,
	probe httpclient.ResponseRecord,
	candidate *verification.Candidate,
) {
	if r == nil || r.client == nil || candidate == nil {
		return
	}
	if r.cfg.PassiveMode || r.cfg.PayloadBudget == config.PayloadBudgetLow {
		return
	}
	if !supportsHoneypotCheck(module) {
		return
	}
	if candidate.OAST != nil || len(candidate.TimingSamples) > 0 ||
		candidate.BooleanPairProof != nil || candidate.ArithmeticProof != nil {
		return
	}
	if len(payload) < 4 || strings.TrimSpace(target.Parameter) == "" || !strings.Contains(probe.Body, payload) {
		return
	}

	key := strings.Join([]string{
		strings.ToLower(strings.TrimSpace(module)),
		strings.ToUpper(strings.TrimSpace(target.Method)),
		strings.TrimSpace(target.EndpointURL),
		strings.ToLower(strings.TrimSpace(target.Parameter)),
		strings.ToLower(strings.TrimSpace(target.Location)),
	}, "|")

	r.honeypotMu.Lock()
	if cached, ok := r.honeypotCache[key]; ok {
		r.honeypotMu.Unlock()
		if len(cached.canaries) >= 2 && len(cached.bodies) >= 2 {
			candidate.HoneypotCanaries = append([]string(nil), cached.canaries...)
			candidate.HoneypotBodies = append([]string(nil), cached.bodies...)
		}
		return
	}
	r.honeypotMu.Unlock()

	if ctx.Err() != nil {
		return
	}
	c1 := "akca-hp-a-" + randomProbeToken()
	c2 := "akca-hp-b-" + randomProbeToken()
	rr1, err1 := r.probeForModule(ctx, module, target, c1)
	if err1 != nil {
		return
	}
	rr2, err2 := r.probeForModule(ctx, module, target, c2)
	if err2 != nil {
		return
	}
	obs := honeypotObservation{
		canaries: []string{c1, c2},
		bodies:   []string{rr1.Response.Body, rr2.Response.Body},
	}

	r.honeypotMu.Lock()
	if r.honeypotCache == nil {
		r.honeypotCache = make(map[string]honeypotObservation)
	}
	if len(r.honeypotCache) >= maxHoneypotCacheEntries {
		r.honeypotCache = make(map[string]honeypotObservation)
	}
	r.honeypotCache[key] = obs
	r.honeypotMu.Unlock()

	candidate.HoneypotCanaries = append([]string(nil), obs.canaries...)
	candidate.HoneypotBodies = append([]string(nil), obs.bodies...)
}

func isSoft404SensitiveModule(module string) bool {
	switch strings.ToLower(strings.TrimSpace(module)) {
	case "debug_admin", "backup_archives", "sensitive_file_discovery", "devops_exposure",
		"cicd_exposure", "actuator", "framework_debug", "swagger_exposure", "api_exposure",
		"source_code_disclosure", "git_recovery", "nginx_alias", "wordpress_fuzz",
		"iis_discovery", "spring_cloud_jolokia", "saas_exposure", "cloud_native_exposure", "lfi":
		return true
	default:
		return false
	}
}

func (r *Runner) maybeAttachOriginSoft404(
	ctx context.Context,
	module string,
	target ScanTarget,
	probe httpclient.ResponseRecord,
	candidate *verification.Candidate,
) {
	if r == nil || r.client == nil || candidate == nil {
		return
	}
	if r.cfg.PassiveMode || r.cfg.PayloadBudget == config.PayloadBudgetLow {
		return
	}
	if probe.StatusCode != http.StatusOK || !isSoft404SensitiveModule(module) {
		return
	}
	if !r.isLiveNetworkClient() {
		return
	}
	if tpl, ok := r.originSoft404Template(ctx, target.EndpointURL); ok {
		tplCopy := tpl
		candidate.OriginSoft404 = &tplCopy
	}
}

func (r *Runner) originSoft404Template(ctx context.Context, endpointURL string) (verification.Soft404Template, bool) {
	u, err := url.Parse(endpointURL)
	if err != nil || u.Scheme == "" || u.Host == "" {
		return verification.Soft404Template{}, false
	}
	origin := strings.ToLower(u.Scheme) + "://" + strings.ToLower(u.Host)

	r.soft404Mu.Lock()
	if r.soft404Cache == nil {
		r.soft404Cache = make(map[string]*originSoft404Entry)
	}
	if entry, exists := r.soft404Cache[origin]; exists {
		r.soft404Mu.Unlock()
		select {
		case <-entry.ready:
			return entry.template, entry.confirmed
		case <-ctx.Done():
			return verification.Soft404Template{}, false
		}
	}
	if len(r.soft404Cache) >= maxSoft404Origins {
		r.soft404Cache = make(map[string]*originSoft404Entry)
	}
	entry := &originSoft404Entry{ready: make(chan struct{})}
	r.soft404Cache[origin] = entry
	r.soft404Mu.Unlock()

	completed := false
	retryable := false
	defer func() {
		if retryable || !completed {
			r.soft404Mu.Lock()
			if cur, exists := r.soft404Cache[origin]; exists && cur == entry {
				delete(r.soft404Cache, origin)
			}
			r.soft404Mu.Unlock()
		}
		close(entry.ready)
	}()
	path1 := "/akca-soft404-check-" + randomProbeToken()
	path2 := "/akca-soft404-check-" + randomProbeToken()
	url1, url2 := origin+path1, origin+path2
	if r.scope != nil && (!r.scope.IsInScope(url1) || !r.scope.IsInScope(url2)) {
		completed = true
		return verification.Soft404Template{}, false
	}
	rr1, err1 := r.client.Do(ctx, http.MethodGet, url1, nil, nil)
	if err1 != nil || ctx.Err() != nil || rr1.Response.WAFBlocked {
		retryable = true
		return verification.Soft404Template{}, false
	}
	if rr1.Response.StatusCode != http.StatusOK {
		completed = true
		return verification.Soft404Template{}, false
	}
	rr2, err2 := r.client.Do(ctx, http.MethodGet, url2, nil, nil)
	if err2 != nil || ctx.Err() != nil || rr2.Response.WAFBlocked {
		retryable = true
		return verification.Soft404Template{}, false
	}
	if rr2.Response.StatusCode != http.StatusOK {
		completed = true
		return verification.Soft404Template{}, false
	}
	tpl1 := verification.BuildSoft404Template(snapshot(rr1.Response), path1)
	if !verification.MatchesSoft404Template(&tpl1, snapshot(rr2.Response), path2) {
		completed = true
		return verification.Soft404Template{}, false
	}
	entry.template = tpl1
	entry.confirmed = true
	completed = true
	return tpl1, true
}

func (r *Runner) fpStatKey(endpointURL, module string) string {
	return hostFromModuleURL(endpointURL) + "|" + strings.ToLower(strings.TrimSpace(module))
}

func (r *Runner) recordLiveFPOutcome(endpointURL, module string, outcome learning.Outcome) {
	if r == nil || (outcome != learning.OutcomeFalsePositive && outcome != learning.OutcomeWorked) {
		return
	}
	key := r.fpStatKey(endpointURL, module)
	r.fpStatsMu.Lock()
	defer r.fpStatsMu.Unlock()
	if r.fpStats == nil {
		r.fpStats = make(map[string]fpCounter)
	}
	if _, exists := r.fpStats[key]; !exists && len(r.fpStats) >= maxFPStatEntries {
		r.fpStats = make(map[string]fpCounter)
	}
	c := r.fpStats[key]
	if outcome == learning.OutcomeFalsePositive {
		c.falsePositives++
	} else {
		c.confirmed++
	}
	r.fpStats[key] = c
}

func (r *Runner) liveFPRate(endpointURL, module string) float64 {
	if r == nil {
		return 0
	}
	key := r.fpStatKey(endpointURL, module)
	r.fpStatsMu.Lock()
	c := r.fpStats[key]
	r.fpStatsMu.Unlock()
	total := c.falsePositives + c.confirmed
	if total == 0 {
		return 0
	}
	return float64(c.falsePositives) / float64(total)
}

func (r *Runner) isKnownFalsePositiveMemory(f ModuleFinding) (string, bool) {
	if r == nil || r.db == nil {
		return "", false
	}
	r.fpMemoryOnce.Do(func() {
		var hosts []string
		seen := make(map[string]struct{})
		for _, t := range r.cfg.Targets {
			if h := canonicalHealthHost(t); h != "" {
				if _, ok := seen[h]; !ok {
					seen[h] = struct{}{}
					hosts = append(hosts, h)
				}
			}
		}
		loaded, err := r.db.LoadKnownFalsePositiveFingerprints(hosts, r.scanID)
		if err == nil && len(loaded) > 0 {
			r.knownFPFingerprints = loaded
		}
	})
	if len(r.knownFPFingerprints) == 0 {
		return "", false
	}
	fp := storage.CanonicalFindingFingerprint(f.VulnClass, f.Endpoint, f.Parameter)
	note, exists := r.knownFPFingerprints[fp]
	return note, exists
}
