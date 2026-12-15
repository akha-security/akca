package policy

import (
	"path/filepath"
	"testing"

	"github.com/akha-security/akca/engine/internal/storage"
)

func TestPolicyUsesSharedCoverageCriteria(t *testing.T) {
	db, err := storage.Open(filepath.Join(t.TempDir(), "policy.db"))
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
	if err := db.UpdateScanStatus(id, "completed"); err != nil {
		t.Fatal(err)
	}
	if err := db.SaveTimelineEvent(id, "plugin_skipped", "routine fixture", "{}"); err != nil {
		t.Fatal(err)
	}
	initial, err := Evaluate(db, id, "", DefaultConfig())
	if err != nil || !initial.Passed {
		t.Fatalf("routine skip should not fail policy: %+v, %v", initial, err)
	}
	if err := db.SaveTimelineEvent(id, "resource_limit_reached", "incomplete fixture", "{}"); err != nil {
		t.Fatal(err)
	}
	result, err := Evaluate(db, id, "", DefaultConfig())
	if err != nil || result.Passed || len(result.Violations) != 1 {
		t.Fatalf("incomplete persisted scan should fail default policy: %+v, %v", result, err)
	}
}
