package modules

import (
	"context"
	"github.com/akha-security/akca/engine/internal/httpclient"
	"github.com/akha-security/akca/engine/internal/verification"
	"strings"
	"time"
)

// Browser-only evidence is collected from actual, separately identified Render
// calls. HTTP records are retained as delivery evidence, never labelled as DOM.
func (r *Runner) browserXSSProof(ctx context.Context, target ScanTarget, baseline httpclient.RequestResponse) *ModuleFinding {
	if !strings.EqualFold(baseline.Request.Method, "GET") || !xssRenderableResponse(baseline.Response) {
		return nil
	}
	render := func(rr httpclient.RequestResponse, role verification.ObservationRole, attempt int) (verification.Observation, bool, error) {
		markup, err := r.browser.Render(ctx, rr.Request.URL)
		if err != nil {
			return verification.Observation{}, false, err
		}
		o := verification.NewBrowserObservation(r.scanID, "xss", target.EndpointURL, target.Parameter, target.Location, role, attempt, rr.Request.URL, markup)
		return o, verification.CheckDOMExecution(markup), nil
	}
	baseObservation, marked, err := render(baseline, verification.RoleBaselineReplay, 1)
	if err != nil || marked {
		return nil
	}
	control, err := r.probeForModule(ctx, "xss", target, "akca-dom-control-"+randomToken(12))
	if err != nil || !xssRenderableResponse(control.Response) {
		return nil
	}
	negative, marked, err := render(control, verification.RoleNegativeControl, 1)
	if err != nil || marked {
		return nil
	}
	for index, value := range verification.DOMXSSPayloads() {
		if ctx.Err() != nil {
			return nil
		}
		p := defaultPayload("xss", "browser_canary", value, "dom_execution")
		probe, err := r.probeForModule(ctx, "xss", target, value)
		if err != nil || !xssRenderableResponse(probe.Response) || verification.CheckDOMExecution(probe.Response.Body) {
			continue
		}
		observations := []verification.Observation{r.observation("xss", target, verification.RoleNativeBaseline, 1, baseline), r.observation("xss", target, verification.RolePositiveProbe, 1, probe), baseObservation, negative}
		stable := true
		for attempt := 1; attempt <= 3; attempt++ {
			o, hit, renderErr := render(probe, verification.RoleDOMExecution, index*3+attempt)
			if renderErr != nil || !hit {
				stable = false
				break
			}
			observations = append(observations, o)
		}
		if !stable {
			continue
		}
		after, marked, err := render(baseline, verification.RoleBaselineReplay, 2)
		if err != nil || marked {
			return nil
		}
		observations = append(observations, after)
		signal := "dom_execution"
		if strings.Contains(probe.Response.Body, value) && !strings.Contains(baseline.Response.Body, value) {
			signal = "reflected_browser_execution"
		}
		candidate := verification.Candidate{ScanID: r.scanID, Module: "xss", VulnClass: "xss", Title: "Browser-confirmed XSS", EndpointURL: target.EndpointURL, Method: target.Method, Parameter: target.Parameter, Location: target.Location, Payload: value, Signal: signal,
			Baseline: snapshot(baseline.Response), Probe: snapshot(probe.Response), ProofPolicyVersion: verification.CurrentProofPolicyVersion, RequestedProofType: verification.ProofDOMExecution, DirectTypedSignal: true, DOMExecuted: true, NegativeControlSet: true, NegativeControlOK: true, Observations: observations}
		result := r.verifier.Verify(candidate)
		if result.Suppressed || !result.ProofSatisfied {
			r.recordVerificationOutcome(target, "xss", signal, result)
			continue
		}
		return &ModuleFinding{Title: "Browser-confirmed XSS", VulnClass: "xss", Severity: severityFor("xss", result.Confidence), Description: "Three independent browser renders executed a DOM canary; baseline and non-executable controls remained clean.", Endpoint: target.EndpointURL, Parameter: target.Parameter, Location: target.Location, Confidence: result.Confidence,
			Evidence: Evidence{Module: "xss", Signal: signal, Payload: p, Parameter: target.Parameter, Location: target.Location, Request: probe.Request, Response: probe.Response, Verification: result, DetectedAt: time.Now().UTC()}}
	}
	return nil
}
