package modules

import (
	"encoding/json"
	"strings"

	"github.com/akha-security/akca/engine/internal/httpclient"
	"github.com/akha-security/akca/engine/internal/models"

	"github.com/akha-security/akca/engine/internal/payloadgen"
	"github.com/akha-security/akca/engine/internal/wafintel"
)

func (r *Runner) wafHeadersForModule(module, endpointURL string) map[string]string {
	if !moduleAllowsHeaderPayloads(module) {
		return nil
	}
	if r.db == nil || r.cfg.PassiveMode || !r.cfg.EnableWAFBypassHeaders {
		return nil
	}
	host := wafintel.HostFromTarget(endpointURL)
	if host == "" {
		return nil
	}
	waf, ok := r.cachedWAFProfile(host)
	if !ok || waf.Vendor == "" {
		return nil
	}
	learn := r.cachedWAFLearning(host)
	strategy := wafintel.SelectStrategy(waf.Vendor, learn)
	_, headers := wafintel.ApplyStrategy("", strategy)
	return headers
}

func (r *Runner) cachedWAFProfile(host string) (models.WAFProfile, bool) {
	if r.db == nil || host == "" {
		return models.WAFProfile{}, false
	}
	r.wafCacheMu.Lock()
	if r.wafProfileCache == nil {
		r.wafProfileCache = make(map[string]models.WAFProfile)
	}
	if cached, ok := r.wafProfileCache[host]; ok {
		r.wafCacheMu.Unlock()
		return cached, cached.Vendor != "" || cached.Host != ""
	}
	r.wafCacheMu.Unlock()

	waf, err := r.db.GetWAFProfile(r.scanID, host)
	if err != nil {
		waf = models.WAFProfile{}
	}
	r.wafCacheMu.Lock()
	r.wafProfileCache[host] = waf
	r.wafCacheMu.Unlock()
	return waf, err == nil
}

func (r *Runner) cachedWAFLearning(host string) wafintel.LearningProfile {
	learn := wafintel.NewLearningProfile(host)
	if r.db == nil || host == "" {
		return learn
	}
	r.wafCacheMu.Lock()
	if r.wafLearnCache == nil {
		r.wafLearnCache = make(map[string]wafintel.LearningProfile)
	}
	if cached, ok := r.wafLearnCache[host]; ok {
		r.wafCacheMu.Unlock()
		return cached
	}
	r.wafCacheMu.Unlock()

	if raw, err := r.db.LoadWAFLearningProfile(host); err == nil {
		if json.Unmarshal([]byte(raw), &learn) != nil {
			learn = wafintel.NewLearningProfile(host)
		}
	}
	r.wafCacheMu.Lock()
	r.wafLearnCache[host] = learn
	r.wafCacheMu.Unlock()
	return learn
}

func (r *Runner) wafHeaders(endpointURL string) map[string]string {
	return r.wafHeadersForModule("", endpointURL)
}

func moduleAllowsHeaderPayloads(module string) bool {
	module = strings.ToLower(strings.TrimSpace(module))
	if module == "" {
		return false
	}
	return severityRank[moduleMaxSeverity(module)] >= severityRank["high"]
}

func mergeHeaders(base, extra map[string]string) map[string]string {
	return httpclient.MergeHeaders(base, extra)
}

func (r *Runner) modulePayloads(target ScanTarget, vulnClass, oastURL string) []payloadgen.Payload {
	if existing := payloadsForClass(target.Payloads.Payloads, vulnClass); len(existing) > 0 {
		if isValidOASTURL(oastURL) {
			generated := r.generatedModulePayloads(target, vulnClass, oastURL)
			for _, candidate := range generated {
				if strings.Contains(strings.ToLower(candidate.ExpectedSignal), "oast") {
					existing = append(existing, candidate)
				}
			}
		}
		return dedupePayloads(existing)
	}
	return r.generatedModulePayloads(target, vulnClass, oastURL)
}

// generatedModulePayloads deliberately excludes discovered/static payloads.
// OAST callers use it to regenerate the same WAF variant with a fresh
// callback URL, preserving a one-to-one callback-to-probe binding.
func (r *Runner) generatedModulePayloads(target ScanTarget, vulnClass, oastURL string) []payloadgen.Payload {
	hints := r.wafHintsForTarget(target)
	hints.AllowEvasion = hints.AllowEvasion && moduleAllowsHeaderPayloads(vulnClass)
	profile := target.Profile
	if target.Location != "" {
		profile.ParameterLocation = target.Location
	}
	return dedupePayloads(payloadgen.GenerateGroupBForProfile(vulnClass, oastURL, hints, profile))
}

func (r *Runner) wafHintsForTarget(target ScanTarget) payloadgen.WAFHints {
	host := wafintel.HostFromTarget(target.EndpointURL)
	profile, _ := r.cachedWAFProfile(host)
	learn := r.cachedWAFLearning(host)
	return payloadgen.WAFHintsForProfile(r.cfg, profile, learn)
}

func (r *Runner) runtimeSQLiWAFVariantSets(target ScanTarget, values []string) []payloadgen.WAFVariantSet {
	hints := r.wafHintsForTarget(target)
	return r.runtimeSQLiWAFVariantSetsWithHints(target, values, hints)
}

func (r *Runner) runtimeSQLiWAFVariantSetsWithHints(target ScanTarget, values []string, hints payloadgen.WAFHints) []payloadgen.WAFVariantSet {
	hints.AllowEvasion = hints.AllowEvasion && moduleAllowsHeaderPayloads("sqli")
	location := target.Location
	if strings.TrimSpace(location) == "" {
		location = target.Profile.ParameterLocation
	}
	return payloadgen.RuntimeWAFVariantSets(values, "sqli", target.Profile.Context, location, hints, 3)
}

func dedupePayloads(payloads []payloadgen.Payload) []payloadgen.Payload {
	seen := map[string]struct{}{}
	out := make([]payloadgen.Payload, 0, len(payloads))
	for _, p := range payloads {
		key := strings.ToLower(strings.Join([]string{
			p.Family, p.VulnClass, p.Value, p.Encoding, p.WAFVendor,
		}, "|"))
		if _, ok := seen[key]; ok {
			continue
		}
		seen[key] = struct{}{}
		out = append(out, p)
	}
	return out
}
