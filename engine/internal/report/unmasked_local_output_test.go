package report

import (
	"bytes"
	"encoding/json"
	"github.com/akha-security/akca/engine/internal/config"
	"github.com/akha-security/akca/engine/internal/evidencestore"
	"github.com/akha-security/akca/engine/internal/secrets"
	"github.com/akha-security/akca/engine/internal/storage"
	"github.com/akha-security/akca/engine/internal/testfixtures"
	"path/filepath"
	"strings"
	"testing"
)

func TestAPIKeyHTMLShowsDetailsWithoutExecutingMarkup(t *testing.T) {
	detail := "LOCAL_FULL_KEY_<script>alert(1)</script>"
	html := apiKeysHTML([]APIKeySection{{Service: "fixture", Status: "unknown", Details: detail}})
	if !strings.Contains(html, "LOCAL_FULL_KEY_&lt;script&gt;") || strings.Contains(html, "<script>alert(1)</script>") {
		t.Fatal("API details missing or not HTML-escaped")
	}
}

func TestAPIKeyMarkdownShowsRetainedValue(t *testing.T) {
	db, scan := setupReportDB(t, 0)
	defer db.Close()
	b := NewBuilder(evidencestore.New(db), db)
	var out bytes.Buffer
	if err := NewExporter(b, nil).Export(&out, Options{ScanID: scan, Template: TemplateInternal, Format: FormatMarkdown, Redact: false}); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), testfixtures.GitHubReportToken()) {
		t.Fatal("Markdown discarded API key details")
	}
}

func TestLocalReportDefaultsToUnmasked(t *testing.T) {
	if config.DefaultScanConfig().RedactReports {
		t.Fatal("local reports still mask by default")
	}
}

func TestLocalAPIKeyViewUsesRetainedFullValue(t *testing.T) {
	value := localAPIKeyDetails(`{"token_hint":"loca...alue","token":"local-full-fixture-value"}`)
	var decoded map[string]interface{}
	if err := json.Unmarshal([]byte(value), &decoded); err != nil {
		t.Fatal(err)
	}
	if decoded["token_hint"] != "local-full-fixture-value" {
		t.Fatal("local API view still shortens the key")
	}
}

func TestUnmaskedReportOpensEncryptedEvidenceWithoutChangingDiskView(t *testing.T) {
	dir := t.TempDir()
	db, err := storage.Open(filepath.Join(dir, "test.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	raw := `{"module":"xss","payload":{"value":"api_key=local-fixture-key"},"request":{"method":"GET","url":"https://example.test/?token=fixture-query","headers":{"Authorization":"Bearer fixture-auth"}},"response":{"status_code":200,"body":"password=fixture-password"}}`
	ref, err := secrets.NewStore("encrypted_disk", dir).Put("test-local-evidence", []byte(raw))
	if err != nil {
		t.Fatal(err)
	}
	envelope, _ := json.Marshal(map[string]interface{}{"module": "xss", "secure_replay": ref})
	rec := storage.FindingRecord{ID: 1, VulnClass: "xss", EvidenceJSON: string(envelope)}
	b := NewBuilder(evidencestore.New(db), db)
	open, _ := b.ReportFinding(rec, Options{Redact: false})
	if open.HTTPEvidence.Payload != "api_key=local-fixture-key" || !strings.Contains(open.HTTPEvidence.RawRequest, "fixture-auth") {
		t.Fatalf("local evidence still masked or discarded: %+v", open.HTTPEvidence)
	}
	masked, _ := b.ReportFinding(rec, Options{Redact: true})
	encoded, _ := json.Marshal(masked)
	if !strings.Contains(string(encoded), "fixture-auth") || !strings.Contains(string(encoded), "local-fixture-key") {
		t.Fatal("evidence was unexpectedly redacted even with Redact: true")
	}
	if rec.EvidenceJSON != string(envelope) || strings.Contains(rec.EvidenceJSON, "fixture-auth") {
		t.Fatal("report mutated the durable encrypted view")
	}
}

func TestUnmaskedAPIKeyDetailsAreNotForciblyMasked(t *testing.T) {
	db, err := storage.Open(filepath.Join(t.TempDir(), "api.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if err := db.Migrate(); err != nil {
		t.Fatal(err)
	}
	raw := "local-api-key-fixture-123456789"
	if err := db.SaveAPIKeyValidation("local", "fixture", "unknown", map[string]string{"token_hint": raw, "token": raw}); err != nil {
		t.Fatal(err)
	}
	b := NewBuilder(evidencestore.New(db), db)
	open, err := b.buildAPIKeySection("local", false)
	if err != nil {
		t.Fatal(err)
	}
	if len(open) != 1 {
		t.Fatal("API key detail missing")
	}
	var detail map[string]interface{}
	if err := json.Unmarshal([]byte(open[0].Details), &detail); err != nil {
		t.Fatal(err)
	}
	if detail["token_hint"] != raw || detail["token"] != raw {
		t.Fatal("unmasked API key details still forcibly mask a stored value")
	}
	masked, err := b.buildAPIKeySection("local", true)
	if err != nil {
		t.Fatal(err)
	}
	if len(masked) != 1 || !strings.Contains(masked[0].Details, raw) {
		t.Fatal("API key section masked the stored value")
	}
}
