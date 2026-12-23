package report

import (
	"bytes"
	"path/filepath"
	"strings"
	"testing"

	"github.com/akha-security/akca/engine/internal/storage"
)

func TestReportVerificationTraceRootCauseAndScanDiff(t *testing.T) {
	db, err := storage.Open(filepath.Join(t.TempDir(), "rep.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if err := db.Migrate(); err != nil {
		t.Fatal(err)
	}

	const prevID = "scan-old"
	const currID = "scan-new"
	_ = db.EnsureScan(prevID)
	_ = db.UpdateScanConfig(prevID, `{"targets":["https://target.test"]}`)
	_ = db.EnsureScan(currID)
	_ = db.UpdateScanConfig(currID, `{"targets":["https://target.test"]}`)

	_, _ = db.SaveFinding(prevID, "Old Issue", "medium", "cors", "old desc", "https://target.test/old", "", 0.9,
		`{"module":"cors","signal":"origin_reflection","verification":{"proof_type":"cross_origin_read","proof_policy_version":"3.2","proof_satisfied":true,"upgrade_reasons":["cors_verified"]}}`)

	fID, _ := db.SaveFinding(currID, "Confirmed SQLi", "critical", "sqli", "desc", "https://target.test/search", "id", 0.95,
		`{"module":"sqli","signal":"error_based","verification":{"proof_type":"differential_replay","proof_policy_version":"3.2","proof_satisfied":true,"upgrade_reasons":["typed_replay_confirmed"],"observations":[{"role":"native_baseline","attempt":1,"status_code":200},{"role":"positive_probe","attempt":1,"status_code":500}]}}`)
	_ = db.SaveFindingGroup(currID, "sqli via shared parameter \"id\" on target.test", map[string]interface{}{
		"finding_ids": []int64{fID},
		"endpoints":   []string{"https://target.test/search", "https://target.test/filter"},
	})
	_ = db.SaveFindingGroup(currID, "Attack chain: oauth_account_takeover_chain on target.test", map[string]interface{}{
		"group_kind": "attack_chain",
		"chain_type": "oauth_account_takeover_chain",
		"severity":   "Critical",
		"summary":    "Open redirect chained with OAuth callback risks token interception.",
		"endpoints":  []string{"https://target.test/next", "https://target.test/oauth/callback"},
		"count":      2,
	})

	b := NewBuilder(nil, db)
	exp := NewExporter(b, nil)
	opts := Options{ScanID: currID, Template: TemplateInternal, Format: FormatHTML}

	var htmlBuf bytes.Buffer
	if err := exp.ExportHTML(&htmlBuf, opts); err != nil {
		t.Fatal(err)
	}
	htmlOut := htmlBuf.String()
	for _, needle := range []string{"Scan-over-Scan Comparison", "1 new", "1 resolved", "Verification decision trace", "typed_replay_confirmed", "Root cause cluster", "Attack Chains", "attack-chain-card", "oauth_account_takeover_chain"} {
		if !strings.Contains(htmlOut, needle) {
			t.Fatalf("expected HTML report to contain %q", needle)
		}
	}

	opts.Format = FormatMarkdown
	var mdBuf bytes.Buffer
	if err := exp.ExportMarkdown(&mdBuf, opts); err != nil {
		t.Fatal(err)
	}
	mdOut := mdBuf.String()
	for _, needle := range []string{"## Scan-over-Scan Comparison", "## Attack Chains", "### Verification Decision Trace", "**Root Cause:**", "oauth_account_takeover_chain"} {
		if !strings.Contains(mdOut, needle) {
			t.Fatalf("expected Markdown report to contain %q", needle)
		}
	}

	// Ensure attack chain is NOT duplicated inside Root Cause Grouping HTML section.
	if rcIdx := strings.Index(htmlOut, `id="root_cause"`); rcIdx >= 0 {
		rcSection := htmlOut[rcIdx:]
		if end := strings.Index(rcSection, `</section>`); end > 0 {
			rcSection = rcSection[:end]
		}
		if strings.Contains(rcSection, "oauth_account_takeover_chain") {
			t.Fatal("attack chain should not be duplicated inside root_cause section")
		}
	}

	// Verify HackerOne and Bugcrowd Markdown templates emit platform-native headings.
	opts.Template = TemplateHackerOne
	var h1Buf bytes.Buffer
	if err := exp.ExportMarkdown(&h1Buf, opts); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(h1Buf.String(), "### Weakness") || !strings.Contains(h1Buf.String(), "### Supporting Material / References") {
		t.Fatalf("expected HackerOne Markdown headings, got:\n%s", h1Buf.String())
	}
	opts.Template = TemplateBugcrowd
	var bcBuf bytes.Buffer
	if err := exp.ExportMarkdown(&bcBuf, opts); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(bcBuf.String(), "### Description") || !strings.Contains(bcBuf.String(), "### Proof of Concept") {
		t.Fatalf("expected Bugcrowd Markdown headings, got:\n%s", bcBuf.String())
	}
}
