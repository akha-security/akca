package storage

import (
	"path/filepath"
	"testing"
)

func TestScanRegressionAndFalsePositiveMemory(t *testing.T) {
	db, err := Open(filepath.Join(t.TempDir(), "reg.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if err := db.Migrate(); err != nil {
		t.Fatal(err)
	}

	const prevID = "scan-prev"
	const currID = "scan-curr"
	_ = db.EnsureScan(prevID)
	_ = db.UpdateScanConfig(prevID, `{"targets":["https://app.example.test"]}`)
	_ = db.EnsureScan(currID)
	_ = db.UpdateScanConfig(currID, `{"targets":["https://app.example.test"]}`)

	// Same canonical fingerprint across numeric IDs
	fp1 := CanonicalFindingFingerprint("xss", "https://app.example.test/users/101/bio?a=1&b=2", "q")
	fp2 := CanonicalFindingFingerprint("xss", "https://app.example.test/users/202/bio?b=9&a=8", "q")
	if fp1 != fp2 {
		t.Fatalf("expected identical canonical fingerprint, got %q vs %q", fp1, fp2)
	}

	// Previous scan findings: persisted (xss), resolved (sqli), changed severity (cors)
	fPersisted, _ := db.SaveFinding(prevID, "Reflected XSS", "high", "xss", "desc", "https://app.example.test/users/10/bio", "q", 0.9, "{}")
	_, _ = db.SaveFinding(prevID, "SQL Injection", "critical", "sqli", "desc", "https://app.example.test/search", "id", 0.95, "{}")
	_, _ = db.SaveFinding(prevID, "CORS Misconfig", "medium", "cors", "desc", "https://app.example.test/api", "", 0.85, "{}")

	// Annotate persisted finding in previous scan as false_positive
	if err := db.SaveAnnotation(fPersisted, "false_positive", "benign echo", "analyst"); err != nil {
		t.Fatal(err)
	}

	// Current scan findings: persisted (xss on /users/99/bio), changed (cors -> high), new (ssrf)
	_, _ = db.SaveFinding(currID, "Reflected XSS", "high", "xss", "desc", "https://app.example.test/users/99/bio", "q", 0.9, "{}")
	_, _ = db.SaveFinding(currID, "CORS Misconfig", "high", "cors", "desc", "https://app.example.test/api", "", 0.9, "{}")
	_, _ = db.SaveFinding(currID, "SSRF", "critical", "ssrf", "desc", "https://app.example.test/fetch", "url", 0.95, "{}")

	reg, err := db.ComputeScanRegression(currID)
	if err != nil || reg == nil {
		t.Fatalf("expected scan regression, got reg=%+v err=%v", reg, err)
	}
	if reg.PreviousScanID != prevID || reg.NewCount != 1 || reg.ResolvedCount != 1 || reg.PersistingCount != 1 || reg.ChangedCount != 1 {
		t.Fatalf("unexpected regression counts: %+v", reg)
	}

	knownFP, err := db.LoadKnownFalsePositiveFingerprints([]string{"app.example.test"}, currID)
	if err != nil {
		t.Fatal(err)
	}
	key := CanonicalFindingFingerprint("xss", "https://app.example.test/users/999/bio", "q")
	if note, ok := knownFP[key]; !ok || note != "benign echo" {
		t.Fatalf("expected known FP fingerprint with note, got ok=%v note=%q", ok, note)
	}
}
