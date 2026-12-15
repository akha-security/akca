package modules

import (
	"context"
	"net/url"
	"strings"

	"github.com/akha-security/akca/engine/internal/httpclient"
	"github.com/akha-security/akca/engine/internal/verification"
)

var recoveryRouteKeywords = []string{
	"forgot-password", "forgot_password", "forgotpassword",
	"reset-password", "reset_password", "resetpassword",
	"recovery", "account-recovery", "recover",
	"change-password", "change_password", "changepassword",
	"update-password", "update_password", "updatepassword",
	"change-email", "change_email", "changeemail",
}

var recoveryTokenParams = []string{
	"token", "reset_token", "recovery_token", "code", "otp", "key", "nonce",
}

func (r *Runner) runAccountRecovery(ctx context.Context, target ScanTarget) []ModuleFinding {
	if ok, reason := r.shouldRunModule("account_recovery", target); !ok {
		r.emitSkip("account_recovery", target, reason)
		return nil
	}
	if !isAccountRecoveryRoute(strings.ToLower(strings.TrimSpace(target.EndpointURL))) {
		return nil
	}
	out := r.runStatefulSecurityProof(ctx, "account_recovery", target,
		r.cfg.AccountRecoveryProofPolicies, statefulSecurityFinding{
			Signal: "recovery_state_mutation", Variant: "recorded_recovery_invariant",
			Title:       "Account recovery invariant bypass changed account state",
			Description: "the unsafe recovery action changed independently observed account state, the negative control did not, and cleanup restored the original snapshot.",
			Severity:    "Critical",
		})
	out = append(out, r.checkRecoveryTokenTransportHeaders(ctx, target)...)
	return out
}

func (r *Runner) checkRecoveryTokenTransportHeaders(ctx context.Context, target ScanTarget) []ModuleFinding {
	if !hasRecoveryTokenInQuery(target.EndpointURL) {
		return nil
	}
	rr, err := r.cachedEmptyProbe(ctx, target)
	if err != nil || rr.Response.StatusCode < 200 || rr.Response.StatusCode >= 300 {
		return nil
	}
	if !recoveryTokenHeadersWeak(rr.Response.Headers) {
		return nil
	}
	signal := "recovery_token_exposure_headers"
	p := defaultPayload("account_recovery", signal, target.EndpointURL, signal)
	control := httpclient.RequestResponse{
		Request: rr.Request,
		Response: httpclient.ResponseRecord{
			StatusCode: 200,
			Body:       "hardened recovery response",
			Headers: map[string]string{
				"Cache-Control":   "no-store",
				"Referrer-Policy": "no-referrer",
			},
		},
	}
	f := r.verifyAndBuildWithCandidate(ctx, "account_recovery", target, p, control, rr, signal, false, false, "", "", func(c *verification.Candidate) {
		c.RequestedProofType = verification.ProofConfiguration
		c.ExpectedEquivalent = true
		c.NegativeControlSet = true
		c.NegativeControlOK = true
		c.TypedReplayHits = []bool{true}
		c.Observations = append(c.Observations,
			r.observation("account_recovery", target, verification.RoleNegativeControl, 1, control))
	})
	if f == nil {
		return nil
	}
	f.Title = "Account Recovery Token URL Missing Referrer-Policy and Cache-Control: no-store"
	f.Severity = "medium"
	f.Description = "The account recovery endpoint accepts a secret token in the URL query string without setting both Cache-Control: no-store and a restrictive Referrer-Policy (no-referrer/same-origin), risking token leakage via browser history, proxies, or Referer headers."
	var out []ModuleFinding
	r.recordFinding(ctx, &out, f, "account_recovery", signal)
	return out
}

func hasRecoveryTokenInQuery(rawURL string) bool {
	u, err := url.Parse(strings.TrimSpace(rawURL))
	if err != nil {
		return false
	}
	q := u.Query()
	for _, key := range recoveryTokenParams {
		if strings.TrimSpace(q.Get(key)) != "" {
			return true
		}
	}
	return false
}

func recoveryTokenHeadersWeak(headers map[string]string) bool {
	cc := strings.ToLower(headerValue(headers, "Cache-Control"))
	rp := strings.ToLower(strings.TrimSpace(headerValue(headers, "Referrer-Policy")))
	hasNoStore := strings.Contains(cc, "no-store")
	hasSafeReferrer := rp == "no-referrer" || rp == "same-origin" || rp == "strict-origin"
	return !hasNoStore && !hasSafeReferrer
}

func isAccountRecoveryRoute(urlLower string) bool {
	for _, keyword := range recoveryRouteKeywords {
		if strings.Contains(urlLower, keyword) {
			return true
		}
	}
	return false
}
