package policy

import (
	"github.com/akha-security/akca/engine/internal/storage"
	"path/filepath"
	"testing"
)

func TestPolicyRequiresCompletedCoverage(t *testing.T) {
	db, err := storage.Open(filepath.Join(t.TempDir(), "policy.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if err = db.Migrate(); err != nil {
		t.Fatal(err)
	}
	for _, status := range []string{"failed", "running", "partial", "timeout", "stopped", "completed"} {
		if err = db.EnsureScan(status); err != nil {
			t.Fatal(err)
		}
		if _, err = db.Conn().Exec("UPDATE scans SET status=? WHERE id=?", status, status); err != nil {
			t.Fatal(err)
		}
		e, err := Evaluate(db, status, "", DefaultConfig())
		if err != nil {
			t.Fatal(err)
		}
		if e.Passed != (status == "completed") {
			t.Fatalf("status=%s passed=%v", status, e.Passed)
		}
	}
	if _, err = Evaluate(db, "missing", "", DefaultConfig()); err == nil {
		t.Fatal("unknown scan accepted")
	}
	if err = db.SaveTimelineEvent("completed", "coverage_gap", "fixture", "{}"); err != nil {
		t.Fatal(err)
	}
	e, err := Evaluate(db, "completed", "", DefaultConfig())
	if err != nil || e.Passed {
		t.Fatalf("coverage gap accepted: %v %v", e, err)
	}
}
