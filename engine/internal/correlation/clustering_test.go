package correlation

import (
	"path/filepath"
	"testing"

	"github.com/akha-security/akca/engine/internal/storage"
)

func TestEnhancedRootCauseClustering(t *testing.T) {
	db, err := storage.Open(filepath.Join(t.TempDir(), "corr.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if err := db.Migrate(); err != nil {
		t.Fatal(err)
	}
	const scanID = "scan-corr"
	if err := db.EnsureScan(scanID); err != nil {
		t.Fatal(err)
	}

	// 1. Origin policy clustering across distinct paths
	_, _ = db.SaveFinding(scanID, "Missing HSTS", "low", "security_headers", "desc", "https://app.test/home", "", 0.9, "{}")
	_, _ = db.SaveFinding(scanID, "Missing HSTS", "low", "security_headers", "desc", "https://app.test/about", "", 0.9, "{}")

	// 2. Shared parameter clustering across distinct routes on same host
	_, _ = db.SaveFinding(scanID, "Reflected XSS", "high", "xss", "desc", "https://app.test/search", "q", 0.9, "{}")
	_, _ = db.SaveFinding(scanID, "Reflected XSS", "high", "xss", "desc", "https://app.test/archive", "q", 0.9, "{}")

	// 3. Date & hex template clustering
	if got := templateKey("https://app.test/reports/2026-12-21/507f1f77bcf86cd799439011"); got != "https://app.test/reports/{id}/{id}" {
		t.Fatalf("unexpected templateKey: %q", got)
	}

	groups, err := NewEngine(db).Run(scanID)
	if err != nil {
		t.Fatal(err)
	}
	var sawPolicy, sawSharedParam bool
	for _, g := range groups {
		if g.GroupKind == "origin_policy" && g.Count == 2 {
			sawPolicy = true
		}
		if g.GroupKind == "shared_parameter" && g.Parameter == "q" && g.Count == 2 {
			sawSharedParam = true
		}
	}
	if !sawPolicy {
		t.Fatalf("expected origin_policy root cause group, got %+v", groups)
	}
	if !sawSharedParam {
		t.Fatalf("expected shared_parameter root cause group, got %+v", groups)
	}
}

func TestExpandedAttackChainRules(t *testing.T) {
	db, err := storage.Open(filepath.Join(t.TempDir(), "chains.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if err := db.Migrate(); err != nil {
		t.Fatal(err)
	}
	const scanID = "scan-chains"
	if err := db.EnsureScan(scanID); err != nil {
		t.Fatal(err)
	}

	_, _ = db.SaveFinding(scanID, "Open Redirect", "medium", "open_redirect", "desc", "https://auth.test/next", "url", 0.9, "{}")
	_, _ = db.SaveFinding(scanID, "OAuth Misconfig", "high", "oauth", "desc", "https://auth.test/oauth/callback", "state", 0.9, "{}")
	_, _ = db.SaveFinding(scanID, "IDOR", "high", "idor", "desc", "https://auth.test/api/users/1", "id", 0.9, "{}")
	_, _ = db.SaveFinding(scanID, "Mass Assignment", "high", "mass_assignment", "desc", "https://auth.test/api/profile", "role", 0.9, "{}")

	groups, err := NewEngine(db).Run(scanID)
	if err != nil {
		t.Fatal(err)
	}
	seen := map[string]bool{}
	for _, g := range groups {
		if g.GroupKind == "attack_chain" && g.ChainType != "" {
			seen[g.ChainType] = true
		}
	}
	for _, want := range []string{"oauth_account_takeover_chain", "idor_privilege_escalation_chain"} {
		if !seen[want] {
			t.Fatalf("expected attack chain %q to be synthesized, got chains=%v", want, seen)
		}
	}

	// Verify overlapping rules do not produce duplicate chains for identical finding sets.
	db2, err := storage.Open(filepath.Join(t.TempDir(), "dedup.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db2.Close()
	if err := db2.Migrate(); err != nil {
		t.Fatal(err)
	}
	const scan2 = "scan-chains-dedup"
	_ = db2.EnsureScan(scan2)
	_, _ = db2.SaveFinding(scan2, "Reflected XSS", "high", "xss", "desc", "https://dup.test/s", "q", 0.9, "{}")
	_, _ = db2.SaveFinding(scan2, "CORS", "medium", "cors", "desc", "https://dup.test/p", "Origin", 0.9, "{}")
	groups2, err := NewEngine(db2).Run(scan2)
	if err != nil {
		t.Fatal(err)
	}
	chainCount := 0
	for _, g := range groups2 {
		if g.GroupKind == "attack_chain" {
			chainCount++
		}
	}
	if chainCount != 1 {
		t.Fatalf("expected exactly 1 chain for xss+cors, got %d (%+v)", chainCount, groups2)
	}

	db3, err := storage.Open(filepath.Join(t.TempDir(), "dedup-oauth.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db3.Close()
	if err := db3.Migrate(); err != nil {
		t.Fatal(err)
	}
	const scan3 = "scan-chains-oauth"
	_ = db3.EnsureScan(scan3)
	_, _ = db3.SaveFinding(scan3, "Open Redirect", "medium", "open_redirect", "desc", "https://o.test/next", "url", 0.9, "{}")
	_, _ = db3.SaveFinding(scan3, "OAuth", "high", "oauth", "desc", "https://o.test/cb", "state", 0.9, "{}")
	groups3, err := NewEngine(db3).Run(scan3)
	if err != nil {
		t.Fatal(err)
	}
	var oauthChains []string
	for _, g := range groups3 {
		if g.GroupKind == "attack_chain" {
			oauthChains = append(oauthChains, g.ChainType)
		}
	}
	if len(oauthChains) != 1 || oauthChains[0] != "oauth_account_takeover_chain" {
		t.Fatalf("expected only oauth_account_takeover_chain, got %v", oauthChains)
	}
}
