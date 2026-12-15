package modules

import (
	"context"
	"strings"

	"github.com/akha-security/akca/engine/internal/domtaint"
	"github.com/akha-security/akca/engine/internal/httpclient"
	"github.com/akha-security/akca/engine/internal/verification"
)

var vendorBundleHints = []string{
	".min.js", "jquery", "bootstrap", "lodash", "moment", "react-dom",
	"angular.min", "vue.min", "vendor.", "chunk-vendors", "polyfill",
}

func (r *Runner) runDOMTaint(ctx context.Context, target ScanTarget) []ModuleFinding {
	if ok, reason := r.shouldRunModule("dom_taint", target); !ok {
		r.emitSkip("dom_taint", target, reason)
		return nil
	}
	if isVendorScriptURL(target.EndpointURL) {
		return nil
	}
	rr, err := r.cachedEmptyProbe(ctx, target)
	if err != nil || rr.Response.StatusCode < 200 || rr.Response.StatusCode >= 300 {
		return nil
	}
	ct := strings.ToLower(headerValue(rr.Response.Headers, "Content-Type"))
	if !strings.Contains(ct, "html") && !strings.Contains(ct, "javascript") && !strings.Contains(ct, "ecmascript") {
		return nil
	}
	body := rr.Response.Body
	if strings.TrimSpace(body) == "" {
		return nil
	}

	warnings := domtaint.StaticScanCode(body)
	if len(warnings) == 0 {
		return nil
	}

	var out []ModuleFinding
	seen := make(map[string]bool, len(warnings))
	control := httpclient.RequestResponse{Response: httpclient.ResponseRecord{
		StatusCode: 200,
		Body:       "/* clean client-side script without unsanitized DOM source-to-sink flows */",
	}}
	for _, w := range warnings {
		signal := domTaintSignalForWarning(w)
		if signal == "" || seen[signal] {
			continue
		}
		p := defaultPayload("dom_taint", signal, w.Snippet, signal)
		f := r.verifyAndBuildWithCandidate(ctx, "dom_taint", target, p, control, rr, signal, false, false, "", w.Snippet, func(c *verification.Candidate) {
			c.RequestedProofType = verification.ProofContentEvidence
			c.ExpectedEquivalent = true
		})
		if f == nil {
			continue
		}
		f.Title = w.Title
		f.Severity = strings.ToLower(strings.TrimSpace(w.Severity))
		if f.Severity == "" {
			f.Severity = "medium"
		}
		f.Description = w.Description
		if r.recordFinding(ctx, &out, f, "dom_taint", signal) {
			seen[signal] = true
		}
	}
	return out
}

func domTaintSignalForWarning(w domtaint.StaticWarning) string {
	title := strings.ToLower(w.Title)
	switch {
	case strings.Contains(title, "postmessage"):
		return "dom_postmessage_missing_origin"
	case strings.Contains(title, "eval"):
		return "dom_source_to_eval"
	case strings.Contains(title, "innerhtml"):
		return "dom_source_to_innerhtml"
	default:
		return ""
	}
}

func domTaintSignalConfirmed(body, signal string) bool {
	if strings.TrimSpace(body) == "" {
		return false
	}
	for _, w := range domtaint.StaticScanCode(body) {
		if domTaintSignalForWarning(w) == signal {
			return true
		}
	}
	return false
}

func isVendorScriptURL(rawURL string) bool {
	lower := strings.ToLower(strings.TrimSpace(rawURL))
	for _, hint := range vendorBundleHints {
		if strings.Contains(lower, hint) {
			return true
		}
	}
	return false
}
