package modules

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"net/url"
	"strings"
)

func (r *Runner) runHostPoisoning(ctx context.Context, target ScanTarget) []ModuleFinding {
	return r.runHostPoisoningAs(ctx, target, "host_poisoning")
}

func (r *Runner) runHostPoisoningAs(ctx context.Context, target ScanTarget, module string) []ModuleFinding {
	if ok, reason := r.shouldRunModule(module, target); !ok {
		r.emitSkip(module, target, reason)
		return nil
	}

	tokenBytes := make([]byte, 5)
	_, _ = rand.Read(tokenBytes)
	canaryDomain := fmt.Sprintf("akca-poison-%s.com", hex.EncodeToString(tokenBytes))

	poisonHeaders := []struct {
		header string
		value  string
		signal string
	}{
		{"Host", canaryDomain, "host_header_poisoning"},
		{"X-Forwarded-Host", canaryDomain, "x_forwarded_host_poisoning"},
		{"X-Host", canaryDomain, "x_host_poisoning"},
		{"X-Forwarded-Server", canaryDomain, "x_forwarded_server_poisoning"},
		{"Forwarded", "host=" + canaryDomain, "forwarded_header_poisoning"},
		{"X-Original-Host", canaryDomain, "x_original_host_poisoning"},
		{"X-HTTP-Host-Override", canaryDomain, "x_http_host_override_poisoning"},
	}

	baseline, err := r.probeHeadersOnlyForModule(ctx, module, target, nil)
	if err != nil {
		return nil
	}

	var out []ModuleFinding

	for _, ph := range poisonHeaders {
		if ctx.Err() != nil {
			break
		}

		headers := map[string]string{ph.header: ph.value}
		rr, err := r.probeHeadersOnlyForModule(ctx, module, target, headers)
		if err != nil {
			continue
		}

		// 1. Check Location header poisoning (Redirect poisoning)
		locHeader := headerValue(rr.Response.Headers, "Location")
		if locHeader != "" {
			u, parseErr := url.Parse(locHeader)
			if parseErr == nil && strings.Contains(strings.ToLower(u.Hostname()), canaryDomain) {
				p := defaultPayload(module, ph.header, ph.value, ph.signal)
				f := r.verifyAndBuild(ctx, module, target, p, baseline, rr, ph.signal, false, false, "", "")
				if f != nil {
					f.Title = fmt.Sprintf("Host Header Injection via %s (Redirect Poisoning)", ph.header)
					f.Severity = "high"
					f.Description = fmt.Sprintf("Injecting custom host header '%s: %s' poisoned the HTTP Location response header to redirect clients to an untrusted domain.", ph.header, ph.value)
					r.recordFinding(ctx, &out, f, module, ph.signal)
					break
				}
			}
		}

		// 2. Check HTML body link poisoning (Password Reset / Email Link Poisoning)
		bodyLower := strings.ToLower(rr.Response.Body)
		baseLower := strings.ToLower(baseline.Response.Body)

		if strings.Contains(bodyLower, canaryDomain) && !strings.Contains(baseLower, canaryDomain) {
			signal := ph.signal + "_body_reflection"
			p := defaultPayload(module, ph.header, ph.value, signal)
			f := r.verifyAndBuild(ctx, module, target, p, baseline, rr, signal, false, false, "", "")
			if f != nil {
				f.Title = fmt.Sprintf("Password Reset / Body Link Poisoning via %s", ph.header)
				f.Severity = "high"
				f.Description = fmt.Sprintf("Injecting header '%s: %s' caused the application to generate body URLs pointing to the attacker-controlled host.", ph.header, ph.value)
				r.recordFinding(ctx, &out, f, module, signal)
				break
			}
		}
	}

	return out
}
