package report

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"

	"github.com/akha-security/akca/engine/internal/evidencestore"
	"github.com/akha-security/akca/engine/internal/secretscan"
)

func TestSharedReportShowsMaskedCredentialEvidence(t *testing.T) {
	db, scan := setupReportDB(t, 0)
	defer db.Close()
	const key = "SYNTHETIC-VALUE-FIXTURE-7391"
	const short = "kQ19Z"
	const otherKey = "SYNTHETIC-OTHER-VALIDATION-545"
	const query = "SYNTHETIC-QUERY-DO-NOT-SHOW"
	const asset = "https://example.test/assets/client.js?tracking=" + query + "#ignored"
	_, err := db.SaveFinding(scan, "Fixture credential", "high", "secret_exposure",
		"Fixture credential detected", asset, "", 0.95,
		secretscan.EvidenceJSONWithResponse("github_pat", key, asset, 37, "fixture "+key))
	if err != nil {
		t.Fatal(err)
	}
	_, err = db.SaveFinding(scan, "Fixture credential with missing line", "high", "secret_exposure",
		"Fixture credential detected", "https://example.test/assets/short.js", "", 0.95,
		secretscan.EvidenceJSON("github_pat", short, "https://example.test/assets/short.js", 0))
	if err != nil {
		t.Fatal(err)
	}
	if err := db.SaveAPIKeyValidation(scan, "github", "expired", map[string]string{"token": key}); err != nil {
		t.Fatal(err)
	}
	if err := db.SaveAPIKeyValidation(scan, "github", "valid", map[string]string{"token": otherKey}); err != nil {
		t.Fatal(err)
	}
	const otherScan = "different-scan"
	if err := db.EnsureScan(otherScan); err != nil {
		t.Fatal(err)
	}
	if err := db.SaveAPIKeyValidation(otherScan, "github", "active", map[string]string{"token": short}); err != nil {
		t.Fatal(err)
	}

	for _, tc := range []struct {
		name string
		opts Options
	}{
		{"explicit-redacted-html", Options{Template: TemplateInternal, Format: FormatHTML, Redact: true}},
		{"hackerone-html", Options{Template: TemplateHackerOne, Format: FormatHTML}},
		{"bugcrowd-markdown", Options{Template: TemplateBugcrowd, Format: FormatMarkdown}},
		{"bugcrowd-json", Options{Template: TemplateBugcrowd, Format: FormatJSON}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var out bytes.Buffer
			tc.opts.ScanID = scan
			ex := NewExporter(NewBuilder(evidencestore.New(db), db), nil)
			if err := ex.Export(&out, tc.opts); err != nil {
				t.Fatal(err)
			}
			if strings.Contains(out.String(), "[REDACTED]") {
				t.Fatal("report unexpectedly redacted credential output")
			}
			if !strings.Contains(out.String(), key) || !strings.Contains(out.String(), otherKey) {
				t.Fatal("report filtered or masked API key values")
			}
			if tc.opts.Format != FormatJSON {
				return
			}
			var report struct {
				Primary []json.RawMessage `json:"findings"`
				Records []struct {
					Service string `json:"service"`
					Status  string `json:"status"`
					Details string `json:"details_redacted"`
				} `json:"api_key_validations"`
			}
			if err := json.Unmarshal(out.Bytes(), &report); err != nil {
				t.Fatal(err)
			}
			if len(report.Primary) != 0 {
				t.Fatal("credential inventory should not promote an unproven finding")
			}
			if len(report.Records) == 0 {
				t.Fatal("expected API key validation records")
			}
		})
	}
}
