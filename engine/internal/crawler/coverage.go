package crawler

import (
	"fmt"
	"net/url"
	"sort"
	"strings"
)

type originCoverage struct {
	inScope           bool
	policyBlocked     bool
	attempts, content int
	firstHTTPStatus   int
	networkErrors     map[string]int
}

// DiagnosticOrigin is for reporting only. It neither authorizes nor rewrites a request.
func DiagnosticOrigin(raw string) string {
	u, err := url.Parse(raw)
	if err != nil || u.Hostname() == "" || (u.Scheme != "http" && u.Scheme != "https") {
		return ""
	}
	return u.Scheme + "://" + strings.ToLower(u.Host)
}

func (c *Crawler) initOriginCoverage(seeds []string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.origins = make(map[string]*originCoverage)
	c.redirectOrigins = make(map[string]string)
	c.omissions = make(map[string]int)
	for _, seed := range seeds {
		origin := DiagnosticOrigin(seed)
		if origin == "" {
			c.omissions["invalid_seed_url"]++
			continue
		}
		state := c.origins[origin]
		if state == nil {
			state = &originCoverage{networkErrors: make(map[string]int)}
			c.origins[origin] = state
		}
		state.inScope = state.inScope || c.scope.IsInScope(seed)
	}
}

func (c *Crawler) originAttemptLocked(origin string) {
	if state := c.origins[origin]; state != nil {
		state.attempts++
	}
}

func (c *Crawler) originResponseLocked(origin string, status int, usable bool) {
	if state := c.origins[origin]; state != nil {
		if state.firstHTTPStatus == 0 {
			state.firstHTTPStatus = status
		}
		if usable {
			state.content++
		}
	}
}

func (s *originCoverage) reason() string {
	switch {
	case s.content > 0:
		return ""
	case !s.inScope:
		return "target_out_of_scope"
	case s.attempts == 0:
		return "target_not_attempted"
	case s.firstHTTPStatus == 401 || s.firstHTTPStatus == 403:
		return "target_access_denied"
	case s.firstHTTPStatus == 429:
		return "target_rate_limited"
	case s.policyBlocked:
		return "target_waf_blocked"
	case len(s.networkErrors) > 0:
		return "target_transport_error"
	case s.firstHTTPStatus >= 400:
		return "target_http_error"
	default:
		return "target_no_content"
	}
}

// Finalized only after the workers stop. Counts reflect existing fetches; this code issues no requests.
func (c *Crawler) emitCoverageAccounting() int {
	c.mu.Lock()
	origins := make(map[string]originCoverage, len(c.origins))
	order := make([]string, 0, len(c.origins))
	for origin, row := range c.origins {
		snapshot := *row
		snapshot.networkErrors = cloneCountMap(row.networkErrors)
		origins[origin] = snapshot
		order = append(order, origin)
	}
	omissions := cloneCountMap(c.omissions)
	c.mu.Unlock()
	sort.Strings(order)
	incomplete := omissions["invalid_seed_url"]
	for _, origin := range order {
		row := origins[origin]
		reason := row.reason()
		if reason == "" {
			continue
		}
		incomplete++
		_ = c.emit("coverage_gap", "No usable crawl content was observed for this target.", map[string]interface{}{
			"scan_id": c.scanID, "module": "crawling", "phase": c.progressPhase,
			"target": origin, "reason": reason, "attempts": row.attempts,
			"status_code": row.firstHTTPStatus, "network_error_kinds": row.networkErrors,
		})
	}
	omissionReasons := make([]string, 0, len(omissions))
	for reason := range omissions {
		omissionReasons = append(omissionReasons, reason)
	}
	sort.Strings(omissionReasons)
	for _, reason := range omissionReasons {
		count := omissions[reason]
		_ = c.emit("coverage_gap", fmt.Sprintf("%d candidates were not fetched (%s).", count, reason), map[string]interface{}{
			"scan_id": c.scanID, "module": "crawling", "phase": c.progressPhase, "reason": reason, "count": count,
		})
	}
	return incomplete
}
