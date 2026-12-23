package modules

import (
	"fmt"
	"strings"
	"time"

	"github.com/akha-security/akca/engine/internal/httpclient"
	"github.com/akha-security/akca/engine/internal/sessionhealer"
)

const maxSessionDriftHosts = 256

func (r *Runner) hasConfiguredSession() bool {
	if r == nil {
		return false
	}
	if len(r.cfg.SessionCookies) > 0 {
		return true
	}
	for k, v := range r.cfg.CustomHeaders {
		if strings.TrimSpace(v) == "" {
			continue
		}
		lk := strings.ToLower(strings.TrimSpace(k))
		if lk == "authorization" || lk == "cookie" || lk == "x-auth-token" || lk == "x-api-key" {
			return true
		}
	}
	return false
}

func isAuthBehaviorModule(module string) bool {
	switch strings.ToLower(strings.TrimSpace(module)) {
	case "broken_auth", "improper_auth", "auth_bypass", "route_auth_bypass", "session_lifecycle",
		"account_enum", "account_recovery", "rate_limit", "jwt", "oauth", "oauth_flow_audit",
		"idor", "bfla", "tenant_isolation", "ws_cswsh", "cache_deception":
		return true
	default:
		return false
	}
}

func (r *Runner) observeAuthenticatedResponse(module, rawURL string, rr httpclient.RequestResponse) {
	if r == nil || !r.hasConfiguredSession() || isAuthBehaviorModule(module) {
		return
	}
	host := canonicalHealthHost(rawURL)
	if host == "" || rr.Response.StatusCode == 0 {
		return
	}
	r.sessionDriftMu.RLock()
	fp, hasFP := r.sessionFingerprints[host]
	r.sessionDriftMu.RUnlock()

	if !hasFP {
		if rr.Response.StatusCode >= 200 && rr.Response.StatusCode < 300 {
			if lost, _ := sessionhealer.DetectSessionLoss(rr.Response.StatusCode, rr.Response.Headers, rr.Response.Body); !lost {
				built := sessionhealer.BuildSessionFingerprint(rr.Response.StatusCode, rr.Response.Headers, rr.Response.Body)
				r.sessionDriftMu.Lock()
				if r.sessionFingerprints == nil {
					r.sessionFingerprints = make(map[string]sessionhealer.SessionFingerprint)
				}
				if len(r.sessionFingerprints) >= maxSessionDriftHosts {
					r.sessionFingerprints = make(map[string]sessionhealer.SessionFingerprint)
				}
				r.sessionFingerprints[host] = built
				r.sessionDriftMu.Unlock()
			}
		}
		return
	}

	drifted, reason := fp.DetectSilentDrift(rr.Response.StatusCode, rr.Response.Headers, rr.Response.Body)
	if drifted {
		r.sessionDriftMu.Lock()
		if r.sessionDriftedHosts == nil {
			r.sessionDriftedHosts = make(map[string]time.Time)
		}
		r.sessionDriftedHosts[host] = time.Now().UTC()
		r.sessionDriftMu.Unlock()
		r.emitOnce("session_drift:"+host, "session_drift_detected",
			fmt.Sprintf("Authenticated session drift detected on %s (%s); suppressing drift-induced findings", host, reason),
			map[string]interface{}{"scan_id": r.scanID, "host": host, "reason": string(reason), "url": rawURL})
		return
	}

	if rr.Response.StatusCode >= 200 && rr.Response.StatusCode < 300 && len(fp.AuthMarkers) > 0 {
		lower := strings.ToLower(rr.Response.Body)
		for _, m := range fp.AuthMarkers {
			if strings.Contains(lower, m) {
				r.sessionDriftMu.Lock()
				delete(r.sessionDriftedHosts, host)
				r.sessionDriftMu.Unlock()
				break
			}
		}
	}
}

func (r *Runner) responseShowsSessionDrift(module, rawURL string, resp httpclient.ResponseRecord) bool {
	if r == nil || !r.hasConfiguredSession() || isAuthBehaviorModule(module) {
		return false
	}
	host := canonicalHealthHost(rawURL)
	if host == "" {
		return false
	}
	r.sessionDriftMu.RLock()
	fp, hasFP := r.sessionFingerprints[host]
	r.sessionDriftMu.RUnlock()
	if hasFP {
		drifted, _ := fp.DetectSilentDrift(resp.StatusCode, resp.Headers, resp.Body)
		return drifted
	}
	lost, _ := sessionhealer.DetectSessionLoss(resp.StatusCode, resp.Headers, resp.Body)
	return lost
}
