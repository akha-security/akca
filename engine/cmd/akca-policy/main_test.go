package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/akha-security/akca/engine/internal/policy"
	"github.com/akha-security/akca/engine/internal/storage"
)

func TestPolicyCLIMissingCurrentReturnsUsageCode(t *testing.T) {
	var stdout, stderr bytes.Buffer
	if code := run(nil, &stdout, &stderr); code != 2 {
		t.Fatalf("run(nil) = %d, want 2 (stderr=%q)", code, stderr.String())
	}
}

func TestPolicyCLIInvalidConfigReturnsErrorCode(t *testing.T) {
	cfgPath := filepath.Join(t.TempDir(), "bad.json")
	if err := os.WriteFile(cfgPath, []byte("{not-json"), 0o600); err != nil {
		t.Fatal(err)
	}
	var stdout, stderr bytes.Buffer
	if code := run([]string{"--current", "scan-1", "--config", cfgPath}, &stdout, &stderr); code != 1 {
		t.Fatalf("run with invalid config = %d, want 1 (stderr=%q)", code, stderr.String())
	}
}

func TestPolicyCLIPassAndFailAgainstTempDB(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "policy.db")
	db, err := storage.Open(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	if err := db.Migrate(); err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{"prev", "curr"} {
		if err := db.EnsureScan(id); err != nil {
			t.Fatal(err)
		}
		if _, err := db.Conn().Exec("UPDATE scans SET status = 'completed' WHERE id = ?", id); err != nil {
			t.Fatal(err)
		}
	}
	xssEvidence := `{"verification":{"proof_satisfied":true,"proof_type":"dom_execution","proof_policy_version":"3.2","observations":[{"id":"obs-1","role":"dom_execution","attempt":1}]}}`
	if _, err := db.SaveFinding("prev", "Existing XSS", "medium", "xss", "desc", "https://example.test/a", "q", 0.95, xssEvidence); err != nil {
		t.Fatal(err)
	}
	if _, err := db.SaveFinding("curr", "Existing XSS", "medium", "xss", "desc", "https://example.test/a", "q", 0.95, xssEvidence); err != nil {
		t.Fatal(err)
	}
	_ = db.Close()

	var stdout, stderr bytes.Buffer
	if code := run([]string{"--current", "curr", "--previous", "prev", "--db", dbPath}, &stdout, &stderr); code != 0 {
		t.Fatalf("expected policy pass (exit 0), got %d (stderr=%q stdout=%q)", code, stderr.String(), stdout.String())
	}
	var passEval policy.Evaluation
	if err := json.Unmarshal(stdout.Bytes(), &passEval); err != nil {
		t.Fatalf("invalid stdout JSON: %v", err)
	}
	if !passEval.Passed {
		t.Fatalf("expected evaluation.Passed=true, got %+v", passEval)
	}

	// Add a new confirmed critical finding to fail the policy gate.
	db, err = storage.Open(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	sqliEvidence := `{"verification":{"proof_satisfied":true,"proof_type":"boolean_pair","proof_policy_version":"3.2","observations":[{"id":"obs-2","role":"positive_probe","attempt":1}]}}`
	if _, err := db.SaveFinding("curr", "New Critical SQLi", "critical", "sqli", "desc", "https://example.test/b", "id", 0.98, sqliEvidence); err != nil {
		t.Fatal(err)
	}
	_ = db.Close()

	stdout.Reset()
	stderr.Reset()
	if code := run([]string{"--current", "curr", "--previous", "prev", "--db", dbPath}, &stdout, &stderr); code != 3 {
		t.Fatalf("expected policy violation (exit 3), got %d (stderr=%q stdout=%q)", code, stderr.String(), stdout.String())
	}
	var failEval policy.Evaluation
	if err := json.Unmarshal(stdout.Bytes(), &failEval); err != nil {
		t.Fatalf("invalid stdout JSON on failure: %v", err)
	}
	if failEval.Passed || len(failEval.Violations) == 0 {
		t.Fatalf("expected policy failure with violations, got %+v", failEval)
	}
}
