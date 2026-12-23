package modules

import (
	"context"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/akha-security/akca/engine/internal/httpclient"
	"github.com/akha-security/akca/engine/internal/nosql"
	"github.com/akha-security/akca/engine/internal/timingblind"
	"github.com/akha-security/akca/engine/internal/verification"
)

func (r *Runner) runNoSQLi(ctx context.Context, target ScanTarget) []ModuleFinding {
	if ok, reason := r.shouldRunModule("nosql", target); !ok {
		r.emitSkip("nosql", target, reason)
		return nil
	}
	if !nosqlSurface(target) {
		r.emitSkip("nosql", target, "endpoint not a JSON/login surface")
		return nil
	}

	baseline, baselineOK, baselineReason := r.stableNativeBaselineForModule(ctx, "nosql", target)
	if (!baselineOK || !nosqlBaselineUsable(target, baseline.Response.StatusCode)) &&
		jsonBodySurface(target) && nosql.IsLoginLikeEndpoint(target.EndpointURL) && target.Parameter != "" {
		controlBaseline, controlErr := r.probeWithBodyForModule(
			ctx, "nosql", target, nosql.ControlBody(target.Parameter), "application/json", nil,
		)
		if controlErr == nil && nosqlBaselineUsable(target, controlBaseline.Response.StatusCode) {
			baseline, baselineOK = controlBaseline, true
		}
	}
	if !baselineOK || !nosqlBaselineUsable(target, baseline.Response.StatusCode) {
		if !baselineOK {
			r.emitSkip("nosql", target, "native baseline failed: "+baselineReason)
			return nil
		}
		r.emitSkip("nosql", target, "native endpoint response is not a reachable application baseline")
		return nil
	}

	var controlRR httpclient.RequestResponse
	if jsonBodySurface(target) {
		controlRR, _ = r.probeWithBodyForModule(ctx, "nosql", target, nosql.ControlBody(target.Parameter), "application/json", nil)
	}
	queryControlRR, _ := r.probeForModule(ctx, "nosql", target, "akca-nosql-control")

	probes := nosql.ProbesForTarget(
		target.Parameter,
		target.EndpointURL,
		target.Profile.ContentType,
		target.Method,
	)
	for _, gen := range payloadsForClass(target.Payloads.Payloads, "nosql") {
		if gen.IsNegativeControl || gen.IsControl || !gen.WAFAdapted || strings.TrimSpace(gen.Value) == "" {
			continue
		}
		mode := "query"
		if jsonBodySurface(target) {
			mode = "json"
		}
		probes = append(probes, nosql.Probe{
			Name: gen.Variant, Value: gen.Value, Signal: gen.ExpectedSignal, Mode: mode,
		})
	}

	var timingBase timingblind.Baseline
	var timingCalibrated bool
	sleepSec := 5

	var out []ModuleFinding
	for _, probe := range probes {
		if ctx.Err() != nil {
			break
		}

		isTiming := probe.Name == "where_sleep" || strings.Contains(probe.Value, "sleep(") || probe.Signal == "timing_differential"
		if isTiming && sleepSec != 5 {
			probe.Value = strings.ReplaceAll(probe.Value, "sleep(5000)", fmt.Sprintf("sleep(%d)", sleepSec*1000))
		}

		start := time.Now()
		rr, err := r.nosqlProbe(ctx, target, probe)
		if err != nil {
			continue
		}
		elapsed := responseDurationMs(rr)
		if elapsed <= 0 {
			elapsed = time.Since(start).Milliseconds()
		}

		if isTiming {
			if !timingCalibrated {
				timingBase = r.calibrateTargetTimingForModule(ctx, "nosql", target)
				timingCalibrated = true
				if s := timingblind.RecommendSleepSec(timingBase); s > 0 {
					sleepSec = s
				}
			}
			matched, _ := timingblind.VerifyProbe(elapsed, timingBase, sleepSec)
			if matched {
				p := defaultPayload("nosql", probe.Name, probeValue(probe, target.Parameter), "timing_differential")
				if timingblind.UseDelayedVerification(r.cfg) {
					r.scheduleDelayedTimingProbe(delayedTimingProbe{
						Target: target, Module: "nosql", Payload: p,
						Baseline: timingBase, SleepSec: sleepSec, FirstMs: elapsed, Scheduled: time.Now(),
					})
					continue
				}
				zeroProbe := probe
				zeroProbe.Name = probe.Name + "_zero"
				zeroProbe.Value = strings.ReplaceAll(probe.Value, fmt.Sprintf("sleep(%d)", sleepSec*1000), "sleep(0)")
				zeroProbe.Value = strings.ReplaceAll(zeroProbe.Value, "sleep(5000)", "sleep(0)")
				zeroRR, zerr := r.nosqlProbe(ctx, target, zeroProbe)
				if zerr != nil {
					continue
				}
				zeroMs := responseDurationMs(zeroRR)
				zeroSamples := []int64{zeroMs}
				for len(zeroSamples) < 3 {
					repZero, rzErr := r.nosqlProbe(ctx, target, zeroProbe)
					if rzErr != nil {
						zeroSamples = nil
						break
					}
					zeroSamples = append(zeroSamples, responseDurationMs(repZero))
				}
				if len(zeroSamples) < 3 {
					continue
				}
				ok, vReason := timingblind.VerifyProbeWithControl(elapsed, zeroMs, timingBase, sleepSec)
				if !ok {
					continue
				}
				thirdRR, thirdErr := r.nosqlProbe(ctx, target, probe)
				if thirdErr != nil {
					continue
				}
				thirdMs := responseDurationMs(thirdRR)
				if ok, _ := timingblind.VerifyProbeWithControl(thirdMs, zeroMs, timingBase, sleepSec); !ok {
					continue
				}
				f := r.buildTimedFinding(ctx, target, "nosql", p, zeroRR, thirdRR,
					"timing_differential", vReason, timingBase, elapsed, elapsed, thirdMs, zeroSamples, sleepSec)
				if f != nil {
					r.recordFinding(ctx, &out, f, "nosql", "timing_differential")
				}
				continue
			}
		}

		actx := nosql.ResponseContext{
			BaselineBody:     baseline.Response.Body,
			ProbeBody:        rr.Response.Body,
			ControlBody:      controlRR.Response.Body,
			BaselineStatus:   baseline.Response.StatusCode,
			ProbeStatus:      rr.Response.StatusCode,
			ControlStatus:    controlRR.Response.StatusCode,
			ProbeContentType: headerCI(rr.Response.Headers, "Content-Type"),
		}
		ok, signal := nosql.AnalyzeWithContext(actx, probe)
		if !ok {
			continue
		}
		if signal == "nosql_error_disclosure" && !nosql.IsMongoErrorResponse(
			rr.Response.Body, baseline.Response.Body, rr.Response.StatusCode,
			headerCI(rr.Response.Headers, "Content-Type"),
		) {
			continue
		}
		reprobe, err := r.nosqlProbe(ctx, target, probe)
		if err != nil || !nosqlReprobeConfirmed(actx, reprobe.Response, probe, signal) {
			continue
		}
		p := defaultPayload("nosql", probe.Name, probeValue(probe, target.Parameter), signal)
		negativeControl := queryControlRR
		if probe.Mode == "json_body" && controlRR.Request.Method != "" {
			negativeControl = controlRR
		}
		if negativeControl.Request.Method == "" || !usableNegativeControl(baseline.Response, negativeControl.Response) {
			continue
		}
		f := r.verifyAndBuildWithCandidate(ctx, "nosql", target, p, baseline, rr, signal,
			false, false, "", "", func(candidate *verification.Candidate) {
				if negativeControl.Request.Method == "" ||
					!usableNegativeControl(baseline.Response, negativeControl.Response) {
					return
				}
				controlPayload := defaultPayload("nosql", "negative_control", "akca-nosql-control", signal)
				candidate.NegativeControlSet = true
				candidate.NegativeControlOK = !moduleSignalConfirmed(
					"nosql", controlPayload, signal,
					baseline.Response, negativeControl.Response, false, "",
				)
				candidate.Observations = append(candidate.Observations,
					r.observation("nosql", target, verification.RoleNegativeControl, 1, negativeControl))
			})
		if f != nil && f.Confidence == verification.NeedsManualReview {
			continue
		}
		if f != nil {
			r.recordFinding(ctx, &out, f, "nosql", signal)
		}
	}
	return out
}

func nosqlReprobeConfirmed(first nosql.ResponseContext, repeated httpclient.ResponseRecord, probe nosql.Probe, signal string) bool {
	if isInfrastructureError(repeated.StatusCode) {
		return false
	}
	if signal == "nosql_error_disclosure" {
		return repeated.StatusCode == first.ProbeStatus && nosql.IsMongoErrorResponse(
			repeated.Body, first.BaselineBody, repeated.StatusCode,
			headerCI(repeated.Headers, "Content-Type"),
		)
	}
	if repeated.StatusCode != first.ProbeStatus {
		return false
	}
	repeatedCtx := first
	repeatedCtx.ProbeBody = repeated.Body
	repeatedCtx.ProbeStatus = repeated.StatusCode
	ok, repeatedSignal := nosql.AnalyzeWithContext(repeatedCtx, probe)
	if !ok || repeatedSignal != signal {
		return false
	}
	return bodyDiffRatio(normalizeVolatileFields(first.ProbeBody), normalizeVolatileFields(repeated.Body)) <= 0.12
}

func nosqlSurface(target ScanTarget) bool {
	if isStaticAssetURL(target.EndpointURL) {
		return false
	}
	location := strings.ToLower(strings.TrimSpace(target.Location))
	if location == "" {
		location = strings.ToLower(strings.TrimSpace(target.Profile.ParameterLocation))
	}
	if strings.HasPrefix(location, "path") || strings.HasPrefix(strings.ToLower(target.Parameter), "path_segment_") ||
		location == "header" || location == "cookie" {
		return false
	}
	if strings.TrimSpace(target.Parameter) != "" {
		return location == "" || location == "query" || location == "form" || location == "json" || location == "body"
	}
	ct := strings.ToLower(target.Profile.ContentType)
	if strings.Contains(ct, "json") {
		return true
	}
	if nosql.IsLoginLikeEndpoint(target.EndpointURL) {
		return true
	}
	lower := strings.ToLower(target.EndpointURL)
	if strings.Contains(lower, "/api") || strings.Contains(lower, "/graphql") ||
		strings.Contains(lower, "/search") || strings.Contains(lower, "/filter") || strings.Contains(lower, "/products") ||
		strings.Contains(lower, "/v1/") || strings.Contains(lower, "/v2/") ||
		strings.Contains(lower, "/v3/") {
		return true
	}
	return false
}

func nosqlBaselineUsable(target ScanTarget, status int) bool {
	if status >= 200 && status < 300 {
		return true
	}
	return (status == http.StatusUnauthorized || status == http.StatusForbidden) &&
		nosql.IsLoginLikeEndpoint(target.EndpointURL)
}

func jsonBodySurface(target ScanTarget) bool {
	return strings.Contains(strings.ToLower(target.Profile.ContentType), "json") ||
		strings.ToUpper(target.Method) == "POST"
}

func (r *Runner) nosqlProbe(ctx context.Context, target ScanTarget, probe nosql.Probe) (httpclient.RequestResponse, error) {
	switch probe.Mode {
	case "json_body":
		method := strings.ToUpper(target.Method)
		if method != http.MethodPost && method != http.MethodPut && method != http.MethodPatch {
			return httpclient.RequestResponse{}, fmt.Errorf("JSON body NoSQL probe requires a discovered state-changing JSON request")
		}
		ct := probe.ContentType
		if ct == "" {
			ct = "application/json"
		}
		sub := target
		sub.Method = method
		return r.probeWithBodyForModule(ctx, "nosql", sub, probe.Value, ct, nil)
	case "bracket_query":
		op, _ := nosql.BracketOperator(probe.Name)
		rawURL, err := nosql.BracketProbeURL(target.EndpointURL, target.Parameter, op)
		if err != nil {
			return httpclient.RequestResponse{}, err
		}
		return r.client.Do(ctx, http.MethodGet, rawURL, nil, r.wafHeadersForModule("nosql", target.EndpointURL))
	default:
		return r.probeForModule(ctx, "nosql", target, probe.Value)
	}
}

func probeValue(probe nosql.Probe, parameter string) string {
	if probe.Value != "" {
		return probe.Value
	}
	if probe.Mode == "bracket_query" {
		op, val := nosql.BracketOperator(probe.Name)
		return parameter + "[" + op + "]=" + val
	}
	return probe.Name
}
