package shadowapi

import (
	"slices"
	"testing"
)

func TestMineTargetVocabulary_DomainSynthesisAndBounds(t *testing.T) {
	urls := []string{
		"https://app.example.test/api/v2/invoices/12345",
		"https://app.example.test/api/v2/tenants/550e8400-e29b-41d4-a716-446655440000",
		"https://app.example.test/dashboard?workspace_id=7",
	}
	bodies := []string{
		`{"invoice_id":10,"tenant_id":"t1","billing":"pro","function":"ignore","true":true,"deadbeef01234567":"hex"}`,
		`<form><input name="billing" id="invoice_id" data-tenant="acme"><div class="card"></div></form>`,
		`const x = fetch('/api/v2/billing'); axios.get('/api/v2/invoices');`,
	}

	wl := MineTargetVocabulary(bodies, urls, 20)
	if len(wl.Tokens) == 0 {
		t.Fatal("expected mined domain tokens")
	}
	for _, want := range []string{"invoice", "invoices", "billing", "workspace"} {
		found := false
		for _, tok := range wl.Tokens {
			if tok == want {
				found = true
				break
			}
		}
		if !found && want == "billing" {
			t.Fatalf("expected domain token %q in %v", want, wl.Tokens)
		}
	}
	for _, banned := range []string{"function", "true", "div", "deadbeef01234567", "12345"} {
		if slices.Contains(wl.Tokens, banned) {
			t.Fatalf("noise token %q should have been filtered: %v", banned, wl.Tokens)
		}
	}
	if !slices.Contains(wl.CandidateParams, "billing_id") {
		t.Fatalf("expected billing_id in CandidateParams, got %v", wl.CandidateParams)
	}
	if !slices.Contains(wl.CandidatePaths, "/api/v2/billing") || !slices.Contains(wl.CandidatePaths, "/api/v2/billing/export") {
		t.Fatalf("expected /api/v2/billing and /api/v2/billing/export in CandidatePaths, got %v", wl.CandidatePaths)
	}
	if len(wl.CandidateParams) > 120 || len(wl.CandidatePaths) > 120 {
		t.Fatalf("expected bounded output, got params=%d paths=%d", len(wl.CandidateParams), len(wl.CandidatePaths))
	}
}
