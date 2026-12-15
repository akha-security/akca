package report

import (
	"errors"
	"testing"

	"github.com/akha-security/akca/engine/internal/evidencestore"
)

var errAuditWrite = errors.New("fixture writer failure")

type auditFailWriter struct{}

func (auditFailWriter) Write([]byte) (int, error) { return 0, errAuditWrite }

func TestReviewCSVFlushReportsWriteError(t *testing.T) {
	db, id := setupReportDB(t, 0)
	defer db.Close()
	e := NewExporter(NewBuilder(evidencestore.New(db), db), nil)
	err := e.ExportCSV(auditFailWriter{}, Options{ScanID: id, Format: FormatCSV})
	if !errors.Is(err, errAuditWrite) {
		t.Fatalf("ExportCSV error=%v; want %v", err, errAuditWrite)
	}
}

func TestReviewCoverageStatusIgnoresDisplayLimit(t *testing.T) {
	db, id := setupReportDB(t, 0)
	defer db.Close()
	if _, err := db.Conn().Exec(`
    WITH RECURSIVE series(n) AS (SELECT 1 UNION ALL SELECT n+1 FROM series WHERE n<5000)
    INSERT INTO timeline_events (scan_id,event_type,summary,event_json)
    SELECT ?, 'module_readiness', 'Ready fixture', '{"configured":true}' FROM series
  `, id); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Conn().Exec(`
    INSERT INTO timeline_events (scan_id,event_type,summary,event_json)
    VALUES (?, 'coverage_gap', 'Late gap fixture', '{}')
  `, id); err != nil {
		t.Fatal(err)
	}
	doc, err := NewBuilder(evidencestore.New(db), db).BuildMeta(Options{ScanID: id, Template: TemplateInternal})
	if err != nil {
		t.Fatal(err)
	}
	if !doc.Partial {
		t.Fatalf("BuildMeta partial=%v coverage_rows=%d; want partial=true (persisted gap)", doc.Partial, len(doc.Coverage))
	}
}
