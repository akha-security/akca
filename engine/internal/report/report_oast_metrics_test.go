package report

import (
	"bytes"
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	"github.com/akha-security/akca/engine/internal/evidencestore"
)

func TestReportOASTMetricsExcludeHealthCallbacks(t *testing.T) {
	db, scanID := setupReportDB(t, 0)
	defer db.Close()
	save := func(scan, id, class, endpoint string) {
		t.Helper()
		row := map[string]interface{}{
			"protocol":          "http",
			"protocol_strength": 3,
			"correlation": map[string]string{
				"correlation_token": id, "vuln_class": class, "endpoint_url": endpoint,
			},
		}
		// A normal callback may have the same label; classification uses metadata.
		if err := db.SaveOASTCallback(scan, "preflight", row); err != nil {
			t.Fatal(err)
		}
	}
	save(scanID, "fixture-health-class", " OAST_HEALTH ", "")
	save(scanID, "fixture-health-url", "", "OAST://HEALTH-CHECK")
	save(scanID, "fixture-health-both", "oast_health", "oast://health-check")
	exporter := NewExporter(NewBuilder(evidencestore.New(db), db), nil)
	check := func(t *testing.T, want, all int) {
		t.Helper()
		var html, output bytes.Buffer
		if err := exporter.Export(&html, Options{ScanID: scanID, Template: TemplateInternal, Format: FormatHTML}); err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(html.String(), fmt.Sprintf(`<div class="n">%d</div><div class="l">OAST</div>`, want)) {
			t.Errorf("HTML OAST metric did not show %d", want)
		}
		if err := exporter.Export(&output, Options{ScanID: scanID, Template: TemplateInternal, Format: FormatJSON}); err != nil {
			t.Fatal(err)
		}
		var doc struct {
			Metrics struct {
				Count int `json:"oast_callbacks"`
			} `json:"metrics"`
		}
		if err := json.Unmarshal(output.Bytes(), &doc); err != nil {
			t.Fatal(err)
		}
		if doc.Metrics.Count != want {
			t.Errorf("JSON OAST count=%d, want %d", doc.Metrics.Count, want)
		}
		n, err := db.CountOASTCallbacks(scanID)
		if err != nil || n != all {
			t.Fatalf("diagnostic callback count=%d err=%v, want %d", n, err, all)
		}
		list, err := db.ListOASTCallbackRecords(scanID, 20)
		if err != nil || len(list) != all {
			t.Fatalf("diagnostic callback list count=%d err=%v, want %d", len(list), err, all)
		}
		t.Logf("report_json_oast=%d diagnostic_count=%d diagnostic_list=%d", doc.Metrics.Count, n, len(list))
	}
	t.Run("health_only", func(t *testing.T) { check(t, 0, 3) })

	save(scanID, "fixture-target", "test_fixture", "https://example.test/record")
	if _, err := db.Conn().Exec(`INSERT INTO oast_callbacks (scan_id,payload_id,callback_json)
		VALUES (?, 'fixture-legacy', '{}'), (?, 'fixture-malformed', 'unreadable')`, scanID, scanID); err != nil {
		t.Fatal(err)
	}
	const other = "other-scan"
	if err := db.EnsureScan(other); err != nil {
		t.Fatal(err)
	}
	save(other, "fixture-other", "test_fixture", "https://example.test/different-record")
	t.Run("health_and_other_callbacks", func(t *testing.T) { check(t, 3, 6) })
}
