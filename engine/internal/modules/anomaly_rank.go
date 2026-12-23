package modules

import (
	"net/url"
	"sort"
	"strings"

	"github.com/akha-security/akca/engine/internal/anomaly"
)

// AnomalyLead summarizes a statistically unusual endpoint prioritized earlier
// in module execution based on deterministic response fingerprinting.
type AnomalyLead struct {
	EndpointURL   string `json:"endpoint_url"`
	Method        string `json:"method"`
	StatusCode    int    `json:"status_code"`
	Score         int    `json:"score"`
	PriorityBoost int    `json:"priority_boost"`
	Reason        string `json:"reason"`
}

// PrioritizeTargetsByAnomaly scores unique observed endpoints using the
// deterministic anomaly engine, boosts Priority for statistical outliers above
// the median score, and stably sorts targets descending by Priority.
func (r *Runner) PrioritizeTargetsByAnomaly(targets []ScanTarget) ([]ScanTarget, []AnomalyLead) {
	if len(targets) < 3 {
		return targets, nil
	}
	type endpointObs struct {
		key     string
		url     string
		method  string
		status  int
		body    string
		headers map[string]string
		record  *anomaly.ResponseRecord
	}
	byKey := map[string]*endpointObs{}
	var obsList []*endpointObs
	for _, t := range targets {
		method := strings.ToUpper(strings.TrimSpace(t.Method))
		if method == "" {
			method = "GET"
		}
		if t.ObservedResponse == nil || t.ObservedResponse.Response.StatusCode <= 0 {
			continue
		}
		status := t.ObservedResponse.Response.StatusCode
		body := t.ObservedResponse.Response.Body
		headers := t.ObservedResponse.Response.Headers
		key := method + "|" + normalizeURLWithoutQuery(t.EndpointURL)
		if _, exists := byKey[key]; exists {
			continue
		}
		attrs := anomaly.ExtractAttributes(status, body, headers)
		obs := &endpointObs{
			key: key, url: t.EndpointURL, method: method,
			status: status, body: body, headers: headers,
			record: anomaly.NewResponseRecord(attrs, key),
		}
		byKey[key] = obs
		obsList = append(obsList, obs)
	}
	if len(obsList) < 3 {
		return targets, nil
	}

	records := make([]*anomaly.ResponseRecord, len(obsList))
	for i, o := range obsList {
		records[i] = o.record
	}
	if err := anomaly.NewDefaultEngine().Rank(records); err != nil {
		return targets, nil
	}

	scores := make([]int, len(obsList))
	maxScore := 0
	for i, o := range obsList {
		scores[i] = o.record.Score
		if o.record.Score > maxScore {
			maxScore = o.record.Score
		}
	}
	sort.Ints(scores)
	median := scores[len(scores)/2]
	if maxScore <= median {
		return targets, nil
	}
	spread := maxScore - median
	if spread <= 0 {
		return targets, nil
	}

	boostByKey := map[string]int{}
	var leads []AnomalyLead
	for _, o := range obsList {
		margin := o.record.Score - median
		if margin <= 0 {
			continue
		}
		boost := 10 + (margin*20)/spread
		if boost > 30 {
			boost = 30
		}
		boostByKey[o.key] = boost
		reason := "response_fingerprint_outlier"
		if o.status >= 500 {
			reason = "server_error_outlier"
		} else if o.status == 401 || o.status == 403 {
			reason = "access_control_outlier"
		}
		leads = append(leads, AnomalyLead{
			EndpointURL:   o.url,
			Method:        o.method,
			StatusCode:    o.status,
			Score:         o.record.Score,
			PriorityBoost: boost,
			Reason:        reason,
		})
	}
	if len(leads) == 0 {
		return targets, nil
	}

	sort.Slice(leads, func(i, j int) bool {
		if leads[i].Score != leads[j].Score {
			return leads[i].Score > leads[j].Score
		}
		return leads[i].EndpointURL < leads[j].EndpointURL
	})
	if len(leads) > 10 {
		leads = leads[:10]
	}

	out := make([]ScanTarget, len(targets))
	copy(out, targets)
	for i := range out {
		method := strings.ToUpper(strings.TrimSpace(out[i].Method))
		if method == "" {
			method = "GET"
		}
		key := method + "|" + normalizeURLWithoutQuery(out[i].EndpointURL)
		if boost, ok := boostByKey[key]; ok {
			out[i].Priority += boost
		}
	}
	sort.SliceStable(out, func(i, j int) bool {
		return out[i].Priority > out[j].Priority
	})

	if r != nil && r.emit != nil {
		_ = r.emit("anomaly_prioritization_applied", "Targets prioritized by deterministic response anomaly scoring", map[string]interface{}{
			"observed_endpoints": len(obsList),
			"boosted_endpoints":  len(boostByKey),
			"median_score":       median,
			"max_score":          maxScore,
			"top_leads":          leads,
		})
	}
	return out, leads
}

// BoostTargetsFromFindings performs closed-loop mid-scan prioritization:
// when an earlier module confirms a finding, subsequent modules test the exact
// endpoint (+25 priority) and its sibling prefix (+10 priority) first.
func (r *Runner) BoostTargetsFromFindings(targets []ScanTarget, findings []ModuleFinding) []ScanTarget {
	if len(targets) == 0 || len(findings) == 0 {
		return targets
	}
	exactEndpoints := map[string]struct{}{}
	siblingPrefixes := map[string]struct{}{}
	for _, f := range findings {
		norm := normalizeURLWithoutQuery(f.Endpoint)
		if norm == "" {
			continue
		}
		exactEndpoints[norm] = struct{}{}
		if prefix := hostTwoSegmentPrefix(f.Endpoint); prefix != "" {
			siblingPrefixes[prefix] = struct{}{}
		}
	}
	if len(exactEndpoints) == 0 {
		return targets
	}
	out := make([]ScanTarget, len(targets))
	copy(out, targets)
	changed := false
	for i := range out {
		norm := normalizeURLWithoutQuery(out[i].EndpointURL)
		if _, exact := exactEndpoints[norm]; exact {
			out[i].Priority += 25
			changed = true
			continue
		}
		if prefix := hostTwoSegmentPrefix(out[i].EndpointURL); prefix != "" {
			if _, sibling := siblingPrefixes[prefix]; sibling {
				out[i].Priority += 10
				changed = true
			}
		}
	}
	if !changed {
		return targets
	}
	sort.SliceStable(out, func(i, j int) bool {
		return out[i].Priority > out[j].Priority
	})
	return out
}

func normalizeURLWithoutQuery(rawURL string) string {
	u, err := url.Parse(strings.TrimSpace(rawURL))
	if err != nil || u.Scheme == "" || u.Host == "" {
		return strings.TrimSpace(rawURL)
	}
	u.RawQuery = ""
	u.Fragment = ""
	return u.String()
}

func hostTwoSegmentPrefix(rawURL string) string {
	u, err := url.Parse(strings.TrimSpace(rawURL))
	if err != nil || u.Host == "" {
		return ""
	}
	trimmed := strings.Trim(u.Path, "/")
	if trimmed == "" {
		return ""
	}
	parts := strings.Split(trimmed, "/")
	if len(parts) > 2 {
		parts = parts[:2]
	}
	return strings.ToLower(u.Host) + "/" + strings.ToLower(strings.Join(parts, "/"))
}
