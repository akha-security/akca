package crawler

import (
	"context"
	"net/http"
	"regexp"
	"strings"
	"time"

	"github.com/akha-security/akca/engine/internal/stategraph"
)

type soft404Profile struct {
	probed      bool
	isSoft404   bool
	status      int
	fingerprint string
	bodyLen     int
	title       string
}

var htmlTitleRe = regexp.MustCompile(`(?is)<title[^>]*>(.*?)</title>`)

func extractHTMLTitle(body string) string {
	m := htmlTitleRe.FindStringSubmatch(body)
	if len(m) < 2 {
		return ""
	}
	return strings.ToLower(strings.Join(strings.Fields(m[1]), " "))
}

func isSpeculativeSoft404Source(source DiscoverySource) bool {
	switch source {
	case SourceStaticRoot, SourceAPIDoc, SourceHTMLComment, SourceDataAttr, SourceRobots:
		return true
	default:
		return false
	}
}

// checkAndCalibrateSoft404 detects SPA catch-all / custom soft-404 responses so
// speculative probes and broken relative paths do not cause exponential link
// expansion or pollute the endpoint inventory.
func (c *Crawler) checkAndCalibrateSoft404(ctx context.Context, origin, rawURL string, source DiscoverySource, body string, budget Budget) (bodyFP string, isSoft404Match bool, dropAsNotFound bool) {
	bodyFP = stategraph.DOMFingerprint(body)
	if origin == "" || strings.TrimSpace(body) == "" {
		return bodyFP, false, false
	}

	var shouldProbe bool
	c.mu.Lock()
	if c.originSeedFP == nil {
		c.originSeedFP = make(map[string]string)
	}
	if c.originBodyFPCount == nil {
		c.originBodyFPCount = make(map[string]map[string]int)
	}
	if c.originSoft404 == nil {
		c.originSoft404 = make(map[string]*soft404Profile)
	}
	if source == SourceSeed || source == SourceSeedIngest {
		if _, exists := c.originSeedFP[origin]; !exists {
			c.originSeedFP[origin] = bodyFP
		}
	}
	fpCounts := c.originBodyFPCount[origin]
	if fpCounts == nil {
		fpCounts = make(map[string]int)
		c.originBodyFPCount[origin] = fpCounts
	}
	fpCounts[bodyFP]++
	fpCount := fpCounts[bodyFP]
	seedFP := c.originSeedFP[origin]

	profile := c.originSoft404[origin]
	if profile == nil {
		profile = &soft404Profile{}
		c.originSoft404[origin] = profile
	}
	if !profile.probed && !c.seedRequestsOnly &&
		source != SourceSeed && source != SourceSeedIngest &&
		c.client != nil && ctx.Err() == nil &&
		(budget.MaxPages == 0 || budget.MaxPages > 20) &&
		(budget.RequestBudget == 0 || budget.RequestBudget > 20) &&
		((seedFP != "" && bodyFP == seedFP) || fpCount >= 4) {
		profile.probed = true
		shouldProbe = true
	}
	snapshot := *profile
	c.mu.Unlock()

	if shouldProbe {
		probeCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
		probeURL := strings.TrimRight(origin, "/") + "/akca-soft404-probe-7f3a9c2e"
		rr, err := c.client.Do(probeCtx, http.MethodGet, probeURL, nil, nil)
		cancel()

		c.mu.Lock()
		p := c.originSoft404[origin]
		if err == nil && !rr.Response.WAFBlocked &&
			rr.Response.StatusCode >= 200 && rr.Response.StatusCode < 300 &&
			strings.TrimSpace(rr.Response.Body) != "" {
			p.isSoft404 = true
			p.status = rr.Response.StatusCode
			p.fingerprint = stategraph.DOMFingerprint(rr.Response.Body)
			p.bodyLen = len(rr.Response.Body)
			p.title = extractHTMLTitle(rr.Response.Body)
		}
		snapshot = *p
		c.mu.Unlock()
	}

	if !snapshot.isSoft404 {
		return bodyFP, false, false
	}

	matched := bodyFP == snapshot.fingerprint
	if !matched && snapshot.bodyLen >= 100 {
		diff := len(body) - snapshot.bodyLen
		if diff < 0 {
			diff = -diff
		}
		tol := snapshot.bodyLen / 20
		if tol < 64 {
			tol = 64
		}
		if diff <= tol && extractHTMLTitle(body) == snapshot.title {
			matched = true
		}
	}
	if !matched {
		return bodyFP, false, false
	}

	if source == SourceSeed || source == SourceSeedIngest {
		return bodyFP, true, false
	}
	if isSpeculativeSoft404Source(source) {
		return bodyFP, true, true
	}
	return bodyFP, true, false
}

func (c *Crawler) isSoft404Origin(origin string) bool {
	if origin == "" {
		return false
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.originSoft404 == nil {
		return false
	}
	p := c.originSoft404[origin]
	return p != nil && p.isSoft404
}
