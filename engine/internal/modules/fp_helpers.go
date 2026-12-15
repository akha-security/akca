package modules

import (
	"net/http"
	"strings"

	"github.com/akha-security/akca/engine/internal/httpclient"
	"github.com/akha-security/akca/engine/internal/payloadgen"
	"github.com/akha-security/akca/engine/internal/secretscan"
)

// differentialWithStatusGuard is the standard body-diff confirmation used by
// modules that rely on response deltas. It rejects method/status error pages,
// payload-only reflections, and trivially small changes.
func differentialWithStatusGuard(body, baseline, payload string, probeStatus, baseStatus int) bool {
	if body == baseline {
		return false
	}
	if statusOnlyDifferential(probeStatus, baseStatus) {
		return false
	}
	// Any infrastructure or CDN error is never valid vulnerability evidence.
	if isInfrastructureError(probeStatus) {
		return false
	}
	if injectionPayloadReflected(payload, body, baseline) {
		return false
	}
	return differentialBodyConfirmed(body, baseline, payload)
}

func statusOnlyDifferential(probeStatus, baseStatus int) bool {
	if probeStatus == baseStatus {
		return false
	}
	// Reject injection-style FPs where a healthy baseline becomes a client/server error page.
	if baseStatus >= 200 && baseStatus < 300 {
		if clientErrorStatus(probeStatus) || probeStatus >= 500 {
			return true
		}
	}
	return false
}

func contentExposureConfirmed(body, baseline, needle string) bool {
	body = strings.TrimSpace(body)
	if len(body) < 12 {
		return false
	}
	if needle != "" && !strings.Contains(body, needle) {
		return false
	}
	if baseline != "" && body == baseline {
		return false
	}
	if baseline != "" && strings.Contains(baseline, needle) && strings.Contains(body, needle) {
		return false
	}
	return true
}

func secretExposureConfirmed(body, baseline, kind string) bool {
	if strings.TrimSpace(body) == "" {
		return false
	}
	probeMatches := secretscan.Detect(body)
	if len(probeMatches) == 0 {
		return false
	}
	if baseline != "" {
		baseMatches := secretscan.Detect(baseline)
		for _, pm := range probeMatches {
			if pm.Kind != kind {
				continue
			}
			foundInBase := false
			for _, bm := range baseMatches {
				if bm.Kind == pm.Kind && bm.Value == pm.Value {
					foundInBase = true
					break
				}
			}
			if !foundInBase {
				return true
			}
		}
		return false
	}
	for _, m := range probeMatches {
		if m.Kind == kind {
			return true
		}
	}
	return false
}

func jwtModuleConfirmed(body, baseline, signal string, probeStatus, baseStatus int) bool {
	if signal == "protected_resource_access" {
		return probeStatus >= 200 && probeStatus < 300 &&
			(baseStatus == http.StatusUnauthorized || baseStatus == http.StatusForbidden || body != baseline)
	}
	if signal == "identity_change_confirmed" {
		return probeStatus >= 200 && probeStatus < 300 &&
			baseStatus >= 200 && baseStatus < 300 &&
			jwtSignal(body, baseline, signal)
	}
	if statusOnlyDifferential(probeStatus, baseStatus) {
		return false
	}
	return jwtSignal(body, baseline, signal)
}

func oauthModuleConfirmed(body, baseline, signal string, probeStatus, baseStatus int) bool {
	if statusOnlyDifferential(probeStatus, baseStatus) {
		return false
	}
	return oauthSignal(body, baseline, signal)
}

func ldapXPathModuleConfirmed(body, baseline, payload, signal string, probeStatus, baseStatus int) bool {
	if !ldapXPathSignal(body, baseline, signal) {
		return false
	}
	if injectionPayloadReflected(payload, body, baseline) {
		return false
	}
	return differentialWithStatusGuard(body, baseline, payload, probeStatus, baseStatus) ||
		(!strings.Contains(strings.ToLower(baseline), strings.ToLower(signal)) &&
			bodyDiffRatio(baseline, body) >= 0.03)
}

func clientSSTIModuleConfirmed(body, baseline, payload, signal string, probeStatus, baseStatus int) bool {
	if statusOnlyDifferential(probeStatus, baseStatus) {
		return false
	}
	if injectionPayloadReflected(payload, body, baseline) {
		return false
	}
	return clientSSTISignal(body, baseline, signal)
}

func smugglingModuleConfirmed(headers map[string]string, body, baseline string, probeStatus, baseStatus int) bool {
	if statusOnlyDifferential(probeStatus, baseStatus) {
		return false
	}
	return smugglingSignal(headers, body, baseline)
}

func raceConditionConfirmed(successBodies []string) bool {
	return len(successBodies) >= 2
}

func sqliFindingAllowed(p payloadgen.Payload, signal string, baseline, probe httpclient.ResponseRecord, oastURL string) bool {
	// Reject access denials, rate limits, method rejections, and CDN/infra errors.
	if probe.StatusCode == http.StatusForbidden || baseline.StatusCode == http.StatusForbidden ||
		probe.StatusCode == http.StatusMethodNotAllowed || baseline.StatusCode == http.StatusMethodNotAllowed ||
		probe.StatusCode == http.StatusTooManyRequests || baseline.StatusCode == http.StatusTooManyRequests {
		return false
	}
	// CDN / reverse-proxy errors are never valid SQLi evidence.
	if isInfrastructureError(probe.StatusCode) {
		return false
	}
	if isSQLiClientError(baseline.StatusCode) || isSQLiClientError(probe.StatusCode) {
		switch signal {
		case "boolean_pair_confirmed":
			// Allow 401 (login auth bypass: 401 -> 200/302) and 404 (lookup miss -> hit),
			// while continuing to reject validation errors such as 400 Bad Request and 422.
			baseOK := !isSQLiClientError(baseline.StatusCode) || sqliAuthOrLookupStatus(baseline.StatusCode)
			probeOK := !isSQLiClientError(probe.StatusCode) || sqliAuthOrLookupStatus(probe.StatusCode)
			if !baseOK || !probeOK || (baseline.StatusCode >= 400 && probe.StatusCode >= 400) {
				return false
			}
		case "timing_differential", "delayed_timing_confirmed":
			// POST/API login endpoints routinely return 401 on normal failed attempts
			// even while SQL SLEEP/PG_SLEEP executed server-side.
			baseOK := !isSQLiClientError(baseline.StatusCode) || baseline.StatusCode == http.StatusUnauthorized
			probeOK := !isSQLiClientError(probe.StatusCode) || probe.StatusCode == http.StatusUnauthorized
			if !baseOK || !probeOK {
				return false
			}
		default:
			if signal != "error_based" || !sqlErrorStatus(baseline.StatusCode) || !sqlErrorStatus(probe.StatusCode) ||
				!sqliVendorErrorRe.MatchString(probe.Body) || sqliVendorErrorRe.MatchString(baseline.Body) {
				return false
			}
		}
	}
	if signal == "union_signal" {
		if statusOnlyDifferential(probe.StatusCode, baseline.StatusCode) {
			return false
		}
	}
	if !moduleSignalConfirmed("sqli", p, signal, baseline, probe, false, oastURL) {
		return false
	}
	return true
}

func sqlErrorStatus(status int) bool {
	return (status >= 200 && status < 400) || status == 400 || status == 401 || status == 422 || status == 500 || status == 501
}

func sqliAuthOrLookupStatus(status int) bool {
	return status == http.StatusUnauthorized || status == http.StatusNotFound
}

func isSQLiClientError(status int) bool {
	return status >= http.StatusBadRequest && status < http.StatusInternalServerError
}
