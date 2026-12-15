package app

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/akha-security/akca/engine/internal/storage"
)

func TestReviewExportFailurePreservesExistingReport(t *testing.T) {
	dir := t.TempDir()
	prev := storage.SetDataDirOverride(dir)
	t.Cleanup(func() { storage.SetDataDirOverride(prev) })
	db, err := storage.Open(filepath.Join(dir, "review.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if err := db.Migrate(); err != nil {
		t.Fatal(err)
	}
	const id = "fixture"
	if err := db.EnsureScan(id); err != nil {
		t.Fatal(err)
	}
	exports := filepath.Join(dir, "exports")
	if err := os.Mkdir(exports, 0o700); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(exports, "akca-report-"+id+".json")
	const original = "previous report fixture"
	if err := os.WriteFile(path, []byte(original), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	e := &Engine{db: db}
	exportErr := e.exportReportQuery(CommandInput{}, map[string]interface{}{"format": "json"}, id)
	actual, readErr := os.ReadFile(path)
	if exportErr == nil || readErr != nil || string(actual) != original {
		t.Fatalf("export error=%v, previous report exists=%v, preserved=%v; want export failure and old bytes preserved", exportErr, !os.IsNotExist(readErr), readErr == nil && string(actual) == original)
	}
}
