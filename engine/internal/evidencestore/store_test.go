package evidencestore

import (
	"path/filepath"
	"testing"

	"github.com/akha-security/akca/engine/internal/storage"
)

func TestEvidenceStoreLoadBundleIterateAndSaveReport(t *testing.T) {
	db, err := storage.Open(filepath.Join(t.TempDir(), "evidence.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if err := db.Migrate(); err != nil {
		t.Fatal(err)
	}

	const scanID = "scan-ev-1"
	if err := db.EnsureScan(scanID); err != nil {
		t.Fatal(err)
	}
	if err := db.UpdateScanConfig(scanID, `{"targets":["https://example.test"]}`); err != nil {
		t.Fatal(err)
	}
	if _, err := db.SaveFinding(scanID, "SQL Injection", "high", "sqli", "boolean sqli", "https://example.test/items", "id", 0.95, `{"signal":"boolean_pair"}`); err != nil {
		t.Fatal(err)
	}
	if err := db.SaveFindingGroup(scanID, "sqli-root", map[string]string{"root_cause": "sqli"}); err != nil {
		t.Fatal(err)
	}

	store := New(db)
	bundle, err := store.LoadBundle(scanID, true, storage.EvidenceLimits{})
	if err != nil {
		t.Fatalf("LoadBundle failed: %v", err)
	}
	if bundle.ScanID != scanID || !bundle.Partial {
		t.Fatalf("unexpected bundle metadata: scan=%q partial=%v", bundle.ScanID, bundle.Partial)
	}
	if bundle.ConfigJSON == "" {
		t.Fatal("expected ConfigJSON to be populated")
	}
	if len(bundle.Findings) != 1 || bundle.Findings[0].Title != "SQL Injection" {
		t.Fatalf("unexpected findings in bundle: %+v", bundle.Findings)
	}
	if len(bundle.FindingGroups) != 1 {
		t.Fatalf("expected 1 finding group, got %d", len(bundle.FindingGroups))
	}

	iterated := 0
	if err := store.IterateFindings(scanID, func(rec storage.FindingRecord) error {
		iterated++
		return nil
	}); err != nil {
		t.Fatalf("IterateFindings failed: %v", err)
	}
	if iterated != 1 {
		t.Fatalf("iterated %d findings, want 1", iterated)
	}

	if err := store.SaveReportRecord(scanID, "internal", "json", "report.json", map[string]int{"findings": 1}); err != nil {
		t.Fatalf("SaveReportRecord failed: %v", err)
	}
	var reportCount int
	if err := db.Conn().QueryRow(`SELECT COUNT(*) FROM reports WHERE scan_id = ?`, scanID).Scan(&reportCount); err != nil {
		t.Fatalf("query reports failed: %v", err)
	}
	if reportCount != 1 {
		t.Fatalf("reportCount = %d, want 1", reportCount)
	}
}
