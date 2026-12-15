package modules

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"strings"

	"github.com/akha-security/akca/engine/internal/config"
	"github.com/akha-security/akca/engine/internal/findingtext"
	"github.com/akha-security/akca/engine/internal/httpclient"
	"github.com/akha-security/akca/engine/internal/php2shell"
	"github.com/akha-security/akca/engine/internal/verification"
	"time"
)

// runPHP2Shell is an exposure assessment with optional active crash-signal
// probes. It does not execute code or treat version banners as RCE proof.
func (r *Runner) runPHP2Shell(ctx context.Context, target ScanTarget) []ModuleFinding {
	if ctx.Err() != nil || (r.scope != nil && !r.scope.IsInScope(target.EndpointURL)) {
		return nil
	}
	if !r.cfg.OnlyPHP2Shell() {
		origin, ok := php2ShellExplicitRootOrigin(r.cfg.Targets, target)
		if !ok || !r.moduleWorkOnce("php2shell", origin) {
			return nil
		}
	}
	if ok, reason := r.shouldRunModule("php2shell", target); !ok {
		r.emitSkip("php2shell", target, reason)
		return nil
	}
	if r.cfg.OnlyPHP2Shell() && !r.contentModuleOnce("php2shell", target) {
		return nil
	}
	rr, observed := observedResponse(ctx, target, false)
	// The runner's client already records requests and responses.
	httpDoer := r.client
	if !observed {
		// A full scan uses a previously observed root/index response when
		// available. Otherwise make one direct GET to the selected root/index
		// URL. Never let this assessment follow a redirect to another route.
		// Active mode also needs this harmless GET: using the multipart control
		// response as the assessment can hide normal version evidence.
		var err error
		rr, err = httpDoer.Do(httpclient.WithoutRedirects(ctx), http.MethodGet, target.EndpointURL, nil, nil)
		observed = err == nil && rr.Response.StatusCode > 0
		r.emitPHP2ShellExchange("baseline", target, rr, err, map[string]interface{}{
			"request_body_bytes": 0,
			"observed":           observed,
			"request_attempted":  true,
		})
	}
	controlStatus := 0
	if r.cfg.PHP2ShellActive {
		// Mirror the reference flow's harmless control request. A server-side
		// 5xx here is a stop condition: do not continue with larger bodies.
		controlBody := []byte("--x\r\nContent-Disposition:name=a;filename=\r\n\r\n")
		control, err := httpDoer.Do(httpclient.WithoutRedirects(ctx), http.MethodPost, target.EndpointURL, controlBody, map[string]string{
			"Content-Type": "multipart/form-data; boundary=x",
			"Connection":   "close",
		})
		if err == nil && control.Response.StatusCode > 0 {
			controlStatus = control.Response.StatusCode
			if !observed {
				rr, observed = control, true
			}
		}
		r.emitPHP2ShellExchange("control", target, control, err, map[string]interface{}{
			"request_body_bytes": len(controlBody),
			"continue":           err == nil && control.Response.StatusCode > 0 && control.Response.StatusCode < 500,
			"continue_probes":    err == nil && control.Response.StatusCode > 0 && control.Response.StatusCode < 500,
			"request_attempted":  true,
		})
	}
	a := php2shell.Inspect(target.EndpointURL, rr.Response.StatusCode, rr.Response.Headers)
	if !observed {
		r.emitSkip("php2shell", target, a.Reason)
	}
	if r.cfg.PHP2ShellActive && observed && controlStatus > 0 && controlStatus < 500 {
		if probe, signaled := r.runPHP2ShellActive(ctx, target, &a); signaled {
			// Report the exchange that actually carried the memory-exhaustion
			// signature, rather than attributing it to the harmless baseline GET.
			rr = probe
		}
	} else if r.cfg.PHP2ShellActive {
		stopReason := "control response unavailable"
		if controlStatus >= 500 {
			stopReason = fmt.Sprintf("control response HTTP %d", controlStatus)
		}
		r.emitPHP2ShellExchange("active_stop", target, httpclient.RequestResponse{}, nil, map[string]interface{}{
			"request_body_bytes": 0,
			"continue_probes":    false,
			"request_attempted":  false,
			"stop_reason":        stopReason,
		})
	}
	if observed && (a.Status == "unknown" || a.Status == "blocked") {
		if state, ok := ctx.Value(targetRunKey{}).(*targetRun); ok {
			state.inconclusive.Store(true)
			state.skipped(a.Reason)
		}
	}
	data := map[string]interface{}{
		"scan_id": r.scanID, "module": "php2shell", "endpoint": target.EndpointURL,
		"status": a.Status, "reason": a.Reason, "assessment": a,
		"exploit_verified":        false,
		"active_checks_performed": r.cfg.PHP2ShellActive,
	}
	if r.db != nil {
		raw, err := json.Marshal(a)
		if err == nil {
			err = r.db.SaveEvidence(r.scanID, "php2shell_assessment", string(raw))
		}
		if err != nil {
			r.executionErrors.Add(1)
			if r.emit != nil {
				_ = r.emit("scan_error", "PHP2Shell assessment could not be persisted: "+err.Error(), data)
			}
			return nil
		}
	}
	if r.emit != nil {
		if err := r.emit("php2shell_assessment", a.Summary(), data); err != nil {
			r.executionErrors.Add(1)
		}
	}
	var out []ModuleFinding
	if a.Status == "potential" || a.Status == "manual_review" || a.Status == "active_signal" {
		confidence := verification.Potential
		severity := "critical"
		signal := "version_evidence"
		if a.Status == "active_signal" {
			signal = "memory_exhaustion_signature"
		}
		f := &ModuleFinding{
			Title: findingtext.HumanTitle("php2shell"), VulnClass: "php2shell", Severity: severity,
			Description: a.Reason, Endpoint: target.EndpointURL, Confidence: confidence,
			Evidence: Evidence{Module: "php2shell", Signal: signal, Request: rr.Request, Response: rr.Response,
				Payload: defaultPayload("php2shell", signal, "", signal), DetectedAt: time.Now().UTC()},
		}
		observation := verification.NewHTTPObservation(
			r.scanID, "php2shell", target.EndpointURL, "", target.Location,
			verification.RolePositiveProbe, 1, "", rr.Request.Method, rr.Request.URL,
			rr.Request.Body, rr.Request.Headers, snapshot(rr.Response),
		)
		f.Evidence.Verification = verification.Result{
			Confidence: confidence, Score: 0.55, ProofType: verification.ProofContentEvidence,
			ProofPolicy: verification.CurrentProofPolicyVersion, ProofSatisfied: true,
			Observations: []verification.Observation{observation}, VerifiedAt: time.Now().UTC(),
		}
		r.recordFinding(ctx, &out, f, "php2shell", signal)
	}
	return out
}

// php2ShellFullScanTargets selects one assessment per explicit scan origin. A
// crawled root/index GET can supply metadata without another baseline request;
// otherwise the module issues one direct GET to /index.php before active checks.
func (r *Runner) php2ShellFullScanTargets(discovered []ScanTarget) []ScanTarget {
	selected := make([]ScanTarget, 0, len(r.cfg.Targets))
	positions := make(map[string]int, len(r.cfg.Targets))
	scores := make(map[string]int, len(r.cfg.Targets))
	for _, raw := range r.cfg.Targets {
		normalized, err := config.NormalizeTargetURL(raw)
		if err != nil {
			continue
		}
		u, err := url.Parse(normalized)
		if err != nil {
			continue
		}
		origin := strings.ToLower(u.Scheme + "://" + u.Host)
		if _, exists := positions[origin]; exists {
			continue
		}
		positions[origin] = len(selected)
		selected = append(selected, ScanTarget{EndpointURL: origin + "/index.php", Method: http.MethodGet})
	}
	for _, candidate := range discovered {
		origin, ok := php2ShellExplicitRootOrigin(r.cfg.Targets, candidate)
		if !ok || candidate.ObservedResponse == nil || candidate.ObservedResponse.Response.StatusCode < 200 || candidate.ObservedResponse.Response.StatusCode >= 400 {
			continue
		}
		position, exists := positions[origin]
		if !exists {
			continue
		}
		score := 1
		if parsed, err := url.Parse(candidate.EndpointURL); err == nil && parsed.Path == "/index.php" {
			score = 2
		}
		assessment := php2shell.Inspect(candidate.EndpointURL, candidate.ObservedResponse.Response.StatusCode, candidate.ObservedResponse.Response.Headers)
		if len(assessment.Versions) > 0 {
			score += 4
		}
		if score <= scores[origin] {
			continue
		}
		scores[origin] = score
		selected[position] = ScanTarget{
			EndpointURL: candidate.EndpointURL, Method: http.MethodGet,
			ObservedResponse: candidate.ObservedResponse, ObservedComplete: candidate.ObservedComplete,
		}
	}
	return selected
}

func php2ShellExplicitRootOrigin(configured []string, target ScanTarget) (string, bool) {
	if !strings.EqualFold(strings.TrimSpace(target.Method), http.MethodGet) {
		return "", false
	}
	u, err := url.Parse(target.EndpointURL)
	if err != nil || u.User != nil || u.Opaque != "" || u.RawPath != "" || u.RawQuery != "" || u.Fragment != "" ||
		(u.Path != "" && u.Path != "/" && u.Path != "/index.php") {
		return "", false
	}
	origin := strings.ToLower(u.Scheme + "://" + u.Host)
	for _, raw := range configured {
		normalized, err := config.NormalizeTargetURL(raw)
		if err != nil {
			continue
		}
		base, err := url.Parse(normalized)
		if err == nil && origin == strings.ToLower(base.Scheme+"://"+base.Host) {
			return origin, true
		}
	}
	return "", false
}

// runPHP2ShellActive mirrors the supplied Nuclei flow's bounded 1/8/20 MiB
// multipart probes. It is reachable only for a validated explicit target and
// never passes the body through WAF/payload mutation. It can exhaust a PHP
// worker's memory, so it is restricted to explicitly configured scan origins.
func (r *Runner) runPHP2ShellActive(ctx context.Context, target ScanTarget, assessment *php2shell.Assessment) (httpclient.RequestResponse, bool) {
	for _, probe := range []struct{ sizeMiB, parts int }{{1, 4000}, {8, 1020}, {20, 1020}} {
		// A single generic 5xx may be a transient server fault. Retry the same
		// probe size once before treating it as target pressure; never increase
		// the body after a server error.
		retried := false
		for {
			if ctx.Err() != nil {
				r.emitPHP2ShellExchange("probe", target, httpclient.RequestResponse{}, ctx.Err(), map[string]interface{}{
					"size_mib": probe.sizeMiB, "parts": probe.parts, "continue": false,
					"stop_reason": "context cancelled", "request_attempted": false,
				})
				return httpclient.RequestResponse{}, false
			}
			body := php2ShellProbeBody(probe.sizeMiB, probe.parts)
			rr, err := observedHTTP{r.client}.Do(httpclient.WithoutRedirects(ctx), "POST", target.EndpointURL, body, map[string]string{
				"Content-Type": "multipart/form-data; boundary=",
				"Connection":   "close",
			})
			if err != nil {
				r.emitPHP2ShellExchange("probe", target, rr, err, map[string]interface{}{
					"size_mib": probe.sizeMiB, "parts": probe.parts,
					"request_body_bytes": len(body), "continue": false,
					"stop_reason": "transport error", "request_attempted": true,
				})
				return httpclient.RequestResponse{}, false
			}
			lower := strings.ToLower(rr.Response.Body)
			memoryError := strings.Contains(lower, "allowed memory size of") &&
				strings.Contains(lower, "bytes exhausted") && strings.Contains(lower, "unknown")
			assessment.RecordActiveSignal(rr.Response.StatusCode, probe.sizeMiB, memoryError)
			stopReason := php2ShellProbeStopReason(rr.Response.StatusCode, memoryError)
			retry := !memoryError && rr.Response.StatusCode >= 500 && rr.Response.StatusCode < 600 && !retried
			stop := stopReason != "" && !retry
			r.emitPHP2ShellExchange("probe", target, rr, nil, map[string]interface{}{
				"size_mib": probe.sizeMiB, "parts": probe.parts,
				"request_body_bytes": len(body), "memory_error": memoryError,
				"continue":          !stop,
				"retrying":          retry,
				"request_attempted": true,
				"stop_reason":       stopReason,
			})
			if retry {
				retried = true
				continue
			}
			if stop {
				if memoryError {
					return php2ShellCompactEvidence(probe, rr), true
				}
				if rr.Response.StatusCode >= 500 && rr.Response.StatusCode < 600 && target.coverage != nil {
					target.coverage.inconclusive.Store(true)
					target.coverage.skipped(stopReason)
				}
				return httpclient.RequestResponse{}, false
			}
			break
		}
	}
	return httpclient.RequestResponse{}, false
}

func php2ShellCompactEvidence(probe struct{ sizeMiB, parts int }, rr httpclient.RequestResponse) httpclient.RequestResponse {
	// Multipart bodies can reach 20 MiB. The response is the proof; retain the
	// request identity and size without duplicating the full probe in reports.
	rr.Request.Body = fmt.Sprintf("[PHP2Shell multipart probe omitted: %d MiB, %d bytes]", probe.sizeMiB, len(rr.Request.Body))
	return rr
}

func php2ShellProbeStopReason(status int, memoryError bool) string {
	if memoryError {
		return "memory exhaustion signature"
	}
	if status >= 500 && status < 600 {
		return fmt.Sprintf("active assessment stopped after HTTP %d server error", status)
	}
	if status == 400 || status == 403 || status == 411 || status == 413 || status == 414 ||
		status == 417 || status == 422 || status == 429 || status == 431 {
		return fmt.Sprintf("probe rejected with HTTP %d", status)
	}
	return ""
}

func (r *Runner) emitPHP2ShellExchange(phase string, target ScanTarget, rr httpclient.RequestResponse, err error, fields map[string]interface{}) {
	if r.emit == nil {
		return
	}
	data := map[string]interface{}{
		"scan_id":  r.scanID,
		"module":   "php2shell",
		"endpoint": target.EndpointURL,
		"phase":    phase,
		"method":   rr.Request.Method,
		"url":      rr.Request.URL,
		"status":   rr.Response.StatusCode,
	}
	for key, value := range fields {
		data[key] = value
	}
	if err != nil {
		data["error"] = err.Error()
	}
	message := fmt.Sprintf("%s HTTP %d", phase, rr.Response.StatusCode)
	if bodyBytes, ok := fields["request_body_bytes"].(int); ok {
		message += fmt.Sprintf(" body=%dB", bodyBytes)
	}
	if sizeMiB, ok := fields["size_mib"].(int); ok && sizeMiB > 0 {
		message += fmt.Sprintf(" size=%dMiB", sizeMiB)
	}
	if parts, ok := fields["parts"].(int); ok && parts > 0 {
		message += fmt.Sprintf(" parts=%d", parts)
	}
	if continued, ok := fields["continue"].(bool); ok {
		message += fmt.Sprintf(" continue=%t", continued)
	} else if continued, ok := fields["continue_probes"].(bool); ok {
		message += fmt.Sprintf(" continue=%t", continued)
	}
	if err != nil {
		message += " error=" + err.Error()
	} else if stopReason, ok := fields["stop_reason"].(string); ok && strings.TrimSpace(stopReason) != "" {
		message += " stop=" + stopReason
	}
	_ = r.emit("php2shell_probe", message, data)
}

func php2ShellProbeBody(sizeMiB, parts int) []byte {
	if sizeMiB < 1 {
		sizeMiB = 1
	}
	if parts < 1 {
		parts = 1
	}
	nested := strings.Repeat("[a]", 62)
	part := "--\nContent-Disposition:name=a[]" + nested + ";filename=\n\n"
	base := strings.Repeat(part, parts)
	fillerCount := (sizeMiB*1024*1024 - len(base)) / 3
	if fillerCount < 0 {
		fillerCount = 0
	}
	body := make([]byte, 0, len(base)+fillerCount*3+16)
	body = append(body, []byte("--\n")...)
	body = append(body, bytes.Repeat([]byte("x:\n"), fillerCount)...)
	if len(base) >= 3 {
		body = append(body, []byte(base[3:])...)
	}
	body = bytes.TrimSuffix(body, []byte("\n"))
	return body
}
