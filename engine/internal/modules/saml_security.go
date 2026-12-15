package modules

import (
	"context"
	"net/url"
	"regexp"
	"strings"

	"github.com/akha-security/akca/engine/internal/httpclient"
	"github.com/akha-security/akca/engine/internal/verification"
)

var (
	reSAMLMetadataRoot   = regexp.MustCompile(`(?i)<(?:[a-z0-9_]+:)?EntityDescriptor\b`)
	reSAMLUnsignedAssert = regexp.MustCompile(`(?i)<(?:[a-z0-9_]+:)?SPSSODescriptor\b[^>]*\bWantAssertionsSigned\s*=\s*["']false["']`)
	reSAMLInsecureACS    = regexp.MustCompile(`(?i)<(?:[a-z0-9_]+:)?AssertionConsumerService\b[^>]*\bLocation\s*=\s*["'](http://[^"']+)["']`)
	reSAMLWeakSHA1       = regexp.MustCompile(`(?i)http://www\.w3\.org/2000/09/xmldsig#(?:sha1|rsa-sha1|dsa-sha1)`)
)

var samlRouteKeywords = []string{
	"/saml", "/sso", "/acs", "/adfs", "/simplesaml",
	"/federationmetadata", "/saml2", "/shibboleth", "/idp/metadata", "/sp/metadata",
}

func (r *Runner) runSAMLSecurity(ctx context.Context, target ScanTarget) []ModuleFinding {
	if ok, reason := r.shouldRunModule("saml_security", target); !ok {
		r.emitSkip("saml_security", target, reason)
		return nil
	}
	rr, err := r.cachedEmptyProbe(ctx, target)
	if err != nil || rr.Response.StatusCode < 200 || rr.Response.StatusCode >= 300 {
		return nil
	}
	body := rr.Response.Body
	if !isSAMLRoute(strings.ToLower(strings.TrimSpace(target.EndpointURL))) && !reSAMLMetadataRoot.MatchString(body) {
		return nil
	}
	if !reSAMLMetadataRoot.MatchString(body) {
		return nil
	}

	type samlCheck struct {
		signal      string
		title       string
		severity    string
		description string
		match       bool
		evidence    string
	}

	insecureACSURL := findInsecureSAMLACS(body)
	checks := []samlCheck{
		{
			signal:      "saml_unsigned_assertions_allowed",
			title:       "SAML SP Metadata Allows Unsigned Assertions (WantAssertionsSigned=false)",
			severity:    "high",
			description: "The published SAML 2.0 SPSSODescriptor explicitly sets WantAssertionsSigned=\"false\", weakening assertion integrity enforcement unless full response signatures are strictly verified.",
			match:       reSAMLUnsignedAssert.MatchString(body),
			evidence:    reSAMLUnsignedAssert.FindString(body),
		},
		{
			signal:      "saml_insecure_acs_transport",
			title:       "SAML Assertion Consumer Service Uses Plaintext HTTP Transport",
			severity:    "high",
			description: "The SAML 2.0 metadata declares an AssertionConsumerService Location over plaintext HTTP (" + insecureACSURL + "), exposing SAML assertions to interception.",
			match:       insecureACSURL != "",
			evidence:    insecureACSURL,
		},
		{
			signal:      "saml_weak_signature_algorithm",
			title:       "SAML Metadata Declares Deprecated SHA-1 Signature or Digest Algorithm",
			severity:    "medium",
			description: "The SAML 2.0 metadata advertises a deprecated SHA-1 XML signature or digest algorithm (xmldsig#sha1 / rsa-sha1) instead of SHA-256 or stronger.",
			match:       reSAMLWeakSHA1.MatchString(body),
			evidence:    reSAMLWeakSHA1.FindString(body),
		},
	}

	control := httpclient.RequestResponse{Response: httpclient.ResponseRecord{
		StatusCode: 200,
		Body:       `<EntityDescriptor><SPSSODescriptor WantAssertionsSigned="true"><AssertionConsumerService Location="https://sp.example.com/saml/acs"/></SPSSODescriptor></EntityDescriptor>`,
	}}

	var out []ModuleFinding
	for _, chk := range checks {
		if !chk.match {
			continue
		}
		p := defaultPayload("saml_security", chk.signal, chk.evidence, chk.signal)
		f := r.verifyAndBuildWithCandidate(ctx, "saml_security", target, p, control, rr, chk.signal, false, false, "", chk.evidence, func(c *verification.Candidate) {
			c.RequestedProofType = verification.ProofContentEvidence
			c.ExpectedEquivalent = true
		})
		if f == nil {
			continue
		}
		f.Title = chk.title
		f.Severity = chk.severity
		f.Description = chk.description
		r.recordFinding(ctx, &out, f, "saml_security", chk.signal)
	}
	return out
}

func isSAMLRoute(urlLower string) bool {
	for _, kw := range samlRouteKeywords {
		if strings.Contains(urlLower, kw) {
			return true
		}
	}
	return false
}

func findInsecureSAMLACS(body string) string {
	matches := reSAMLInsecureACS.FindAllStringSubmatch(body, 5)
	for _, m := range matches {
		if len(m) < 2 {
			continue
		}
		u, err := url.Parse(strings.TrimSpace(m[1]))
		if err != nil {
			continue
		}
		host := strings.ToLower(u.Hostname())
		if host == "" || host == "localhost" || host == "127.0.0.1" || host == "::1" {
			continue
		}
		return m[1]
	}
	return ""
}

func samlSignalConfirmed(body, signal string) bool {
	if !reSAMLMetadataRoot.MatchString(body) {
		return false
	}
	switch signal {
	case "saml_unsigned_assertions_allowed":
		return reSAMLUnsignedAssert.MatchString(body)
	case "saml_insecure_acs_transport":
		return findInsecureSAMLACS(body) != ""
	case "saml_weak_signature_algorithm":
		return reSAMLWeakSHA1.MatchString(body)
	default:
		return false
	}
}
