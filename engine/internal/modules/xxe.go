package modules

import (
	"context"
	"net/http"
	"strings"

	"github.com/akha-security/akca/engine/internal/httpclient"
)

func (r *Runner) runXXE(ctx context.Context, target ScanTarget) []ModuleFinding {
	if ok, reason := r.shouldRunModule("xxe", target); !ok {
		r.emitSkip("xxe", target, reason)
		return nil
	}
	carriers := xxeCarriers(target)
	if !xxeParserTarget(target, carriers) {
		r.emitSkip("xxe", target, "XXE requires a captured parser request; invalid methods or non-upload multipart targets are not authorized")
		return nil
	}
	var out []ModuleFinding
	oast := ""
	if r.cfg.EnableOAST && r.oast != nil {
		oast = strings.TrimSpace(r.oastURL(ctx, "xxe-"+target.Parameter, target, "xxe"))
	}
	payloads := r.modulePayloads(target, "xxe", oast)
	if len(payloads) == 0 {
		return nil
	}
	for _, carrier := range carriers {
		baselineBody, baselineType, err := buildXXECarrierRequest(carrier, target, payloads[0], true, oast)
		if err != nil || len(baselineBody) == 0 {
			continue
		}
		baseline, err := r.probeWithRawBodyForModule(ctx, "xxe", target, baselineBody, baselineType, nil)
		if err != nil || !xxeUsableResponse(baseline.Response) {
			r.emitSkip("xxe", target, "XXE control response unavailable or rejected")
			continue
		}
		for _, original := range payloads {
			p := original
			body, contentType, err := buildXXECarrierRequest(carrier, target, p, false, oast)
			if err != nil || len(body) == 0 {
				continue
			}
			if carrier.name != "xml" {
				p.Variant += "_" + carrier.name
				p.Encoding = carrier.encoding()
			}
			rr, err := r.probeWithRawBodyForModule(ctx, "xxe", target, body, contentType, nil)
			if err != nil {
				continue
			}
			if p.ExpectedSignal == "blind_oast" {
				// Several attempts share this registration. Recording the last
				// exchange as the actual callback source would give false provenance.
				if oast != "" {
					_ = r.emit("xxe_callback_http_response", "XXE HTTP response observed; callback delivery and request attribution are unverified", map[string]interface{}{
						"endpoint": target.EndpointURL, "status_code": rr.Response.StatusCode, "response_usable": xxeUsableResponse(rr.Response),
					})
				}
				continue
			}
			if !xxeUsableResponse(rr.Response) {
				continue
			}
			if runtimeFinding, handled := r.runtimeSinkProof(ctx, "xxe", target, p, baseline, rr); handled {
				if runtimeFinding != nil {
					r.recordFinding(ctx, &out, runtimeFinding, "xxe", runtimeFinding.Evidence.Signal)
					return out
				}
				continue
			}
			if !xxeSignalConfirmed(rr.Response.Body, baseline.Response.Body, p.ExpectedSignal) {
				continue
			}
			f := r.verifyAndBuild(ctx, "xxe", target, p, baseline, rr, p.ExpectedSignal, false, false, "", "")
			if f != nil && (p.ExpectedSignal == "classic_entity" || p.ExpectedSignal == "soap_xxe") {
				f.Title = "XML Internal Entity Expansion Enabled"
				f.Severity = "medium"
				f.Description = "The XML parser expanded a controlled internal entity. This proves entity expansion, but does not by itself prove local-file disclosure or external network access; those impacts require file-specific, runtime, or correlated OAST evidence."
			}
			r.recordFinding(ctx, &out, f, "xxe", p.ExpectedSignal)
		}
	}
	return out
}

func xxeParserTarget(target ScanTarget, carriers []xxeCarrier) bool {
	method := strings.ToUpper(strings.TrimSpace(target.Method))
	if method != http.MethodGet && method != http.MethodHead && method != http.MethodPost &&
		method != http.MethodPut && method != http.MethodPatch {
		return false
	}
	if templateMethod := strings.ToUpper(strings.TrimSpace(target.RequestTemplate.Method)); templateMethod != "" && templateMethod != method {
		return false
	}
	hasMultipart := false
	for _, raw := range []string{target.RequestTemplate.ContentType, headerValue(target.RequestTemplate.Headers, "Content-Type")} {
		if strings.Contains(strings.ToLower(raw), "multipart/") {
			hasMultipart = true
			break
		}
	}
	for _, carrier := range carriers {
		if carrier.multipart {
			hasMultipart = true
			break
		}
	}
	if hasMultipart && method != http.MethodPost && method != http.MethodPut {
		return false
	}
	return len(carriers) > 0
}

func xxeUsableResponse(rr httpclient.ResponseRecord) bool {
	return rr.StatusCode >= 200 && rr.StatusCode < 300 && !rr.WAFBlocked && !rr.BodyTruncated && !rr.Redirected
}
