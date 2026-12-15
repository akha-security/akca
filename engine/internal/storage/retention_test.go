package storage

import (
	"testing"
	"time"
)

func TestPruneScansBeforeRemovesChildrenAndKeepsRecentScans(t *testing.T) {
	db, err := Open(t.TempDir() + "/retention.db")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if err := db.Migrate(); err != nil {
		t.Fatal(err)
	}
	oldID, newID := "old-scan", "new-scan"
	for _, id := range []string{oldID, newID} {
		if err := db.EnsureScan(id); err != nil {
			t.Fatal(err)
		}
	}
	if err := db.UpdateScanFinished(oldID, "completed", 1, time.Now().Add(-100*24*time.Hour), time.Now().Add(-100*24*time.Hour)); err != nil {
		t.Fatal(err)
	}
	if err := db.UpdateScanFinished(newID, "completed", 1, time.Now(), time.Now()); err != nil {
		t.Fatal(err)
	}
	for _, scanID := range []string{oldID, newID} {
		if _, err := db.Conn().Exec(`INSERT INTO endpoints (scan_id, url, method, normalized_url) VALUES (?, ?, 'GET', ?)`,
			scanID, "https://example.test/"+scanID, "https://example.test/"+scanID); err != nil {
			t.Fatal(err)
		}
		var endpointID int64
		if err := db.Conn().QueryRow(`SELECT id FROM endpoints WHERE scan_id = ?`, scanID).Scan(&endpointID); err != nil {
			t.Fatal(err)
		}
		if _, err := db.Conn().Exec(`INSERT INTO parameters (endpoint_id, name, location) VALUES (?, 'q', 'query')`, endpointID); err != nil {
			t.Fatal(err)
		}
		res, err := db.Conn().Exec(`INSERT INTO request_records (scan_id, method, url) VALUES (?, 'GET', ?)`,
			scanID, "https://example.test/"+scanID)
		if err != nil {
			t.Fatal(err)
		}
		requestID, _ := res.LastInsertId()
		if _, err := db.Conn().Exec(`INSERT INTO response_records (request_id, status_code) VALUES (?, 200)`, requestID); err != nil {
			t.Fatal(err)
		}
		res, err = db.Conn().Exec(`INSERT INTO findings (scan_id, title, severity, confidence, vuln_class) VALUES (?, 'XSS', 'high', 'confirmed', 'xss')`, scanID)
		if err != nil {
			t.Fatal(err)
		}
		findingID, _ := res.LastInsertId()
		if _, err := db.Conn().Exec(`INSERT INTO evidence (scan_id, finding_id, evidence_type, evidence_json) VALUES (?, ?, 'xss_signal', '{}')`, scanID, findingID); err != nil {
			t.Fatal(err)
		}
		if _, err := db.Conn().Exec(`INSERT INTO user_finding_annotations (finding_id, annotation_type) VALUES (?, 'note')`, findingID); err != nil {
			t.Fatal(err)
		}
	}

	result, err := db.PruneScansBefore(time.Now().UTC().Add(-30*24*time.Hour), 0)
	if err != nil {
		t.Fatal(err)
	}
	if result.ScansDeleted != 1 {
		t.Fatalf("scans deleted = %d, want 1", result.ScansDeleted)
	}
	for _, query := range []string{
		`SELECT COUNT(*) FROM scans WHERE id = ?`,
		`SELECT COUNT(*) FROM findings WHERE scan_id = ?`,
		`SELECT COUNT(*) FROM evidence WHERE scan_id = ?`,
		`SELECT COUNT(*) FROM endpoints WHERE scan_id = ?`,
		`SELECT COUNT(*) FROM request_records WHERE scan_id = ?`,
	} {
		var count int
		if err := db.Conn().QueryRow(query, oldID).Scan(&count); err != nil {
			t.Fatal(err)
		}
		if count != 0 {
			t.Fatalf("old scan data still present for %q: %d", query, count)
		}
		if err := db.Conn().QueryRow(query, newID).Scan(&count); err != nil {
			t.Fatal(err)
		}
		if count == 0 {
			t.Fatalf("recent scan data was removed for %q", query)
		}
	}
	var orphanCount int
	if err := db.Conn().QueryRow(`SELECT COUNT(*) FROM response_records`).Scan(&orphanCount); err != nil {
		t.Fatal(err)
	}
	if orphanCount != 1 {
		t.Fatalf("response rows = %d, want only the recent scan", orphanCount)
	}
	if err := db.Checkpoint(); err != nil {
		t.Fatal(err)
	}
	if size, err := db.DatabaseSizeBytes(); err != nil || size <= 0 {
		t.Fatalf("database size = %d, err=%v", size, err)
	}
}

func TestPruneScansBeforeRespectsMaxStoredScans(t *testing.T) {
	db, err := Open(t.TempDir() + "/retention-max.db")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if err := db.Migrate(); err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{"scan-1", "scan-2", "scan-3"} {
		if err := db.EnsureScan(id); err != nil {
			t.Fatal(err)
		}
		if err := db.UpdateScanFinished(id, "completed", 1, time.Now(), time.Now()); err != nil {
			t.Fatal(err)
		}
	}
	result, err := db.PruneScansBefore(time.Time{}, 2)
	if err != nil {
		t.Fatal(err)
	}
	if result.ScansDeleted != 1 {
		t.Fatalf("scans deleted = %d, want 1", result.ScansDeleted)
	}
}
