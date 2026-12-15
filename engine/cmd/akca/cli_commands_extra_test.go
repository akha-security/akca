package main

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/akha-security/akca/engine/internal/comparison"
	"github.com/akha-security/akca/engine/internal/integrations"
	"github.com/akha-security/akca/engine/internal/storage"
)

func TestRunInitCommandCreatesAndGuardsFile(t *testing.T) {
	dir := t.TempDir()
	out := filepath.Join(dir, "akca.yaml")

	if code := runInitCommand([]string{"-o", out}); code != 0 {
		t.Fatalf("expected exit 0 on initial init, got %d", code)
	}
	raw, err := os.ReadFile(out)
	if err != nil {
		t.Fatalf("read generated config: %v", err)
	}
	if !strings.Contains(string(raw), "smart_scan_profile:") {
		t.Fatalf("expected starter config content, got %q", string(raw))
	}
	if code := runInitCommand([]string{"-o", out}); code == 0 {
		t.Fatal("expected non-zero exit when file exists without --force")
	}
	if code := runInitCommand([]string{"-o", out, "--force"}); code != 0 {
		t.Fatalf("expected exit 0 with --force, got %d", code)
	}
}

func TestRunCompletionCommand(t *testing.T) {
	for _, shell := range []string{"bash", "zsh", "powershell"} {
		if code := runCompletionCommand([]string{shell}); code != 0 {
			t.Fatalf("expected exit 0 for shell %s, got %d", shell, code)
		}
	}
	if code := runCompletionCommand([]string{"fish-unsupported"}); code != 2 {
		t.Fatalf("expected exit 2 for unsupported shell, got %d", code)
	}
}

func TestParseIntegrationKind(t *testing.T) {
	cases := map[string]integrations.Kind{
		"jira":          integrations.Jira,
		"github_issues": integrations.GitHubIssues,
		"github":        integrations.GitHubIssues,
		"defectdojo":    integrations.DefectDojo,
		"slack":         integrations.Slack,
		"teams":         integrations.Teams,
		"waf":           integrations.WAF,
	}
	for input, want := range cases {
		got, err := parseIntegrationKind(input)
		if err != nil || got != want {
			t.Fatalf("parseIntegrationKind(%q) = (%q, %v), want %q", input, got, err, want)
		}
	}
	if _, err := parseIntegrationKind("unknown"); err == nil {
		t.Fatal("expected error for unknown integration kind")
	}
}

func TestFormatDiffText(t *testing.T) {
	diff := comparison.Diff{
		ComparisonDiff: storage.ComparisonDiff{
			PreviousScanID:   "scan-1",
			CurrentScanID:    "scan-2",
			NewFindings:      []string{"SQLi on /api/users"},
			ResolvedFindings: []string{"Old XSS on /search"},
		},
	}
	out := formatDiffText(diff)
	if !strings.Contains(out, "New findings:      1") || !strings.Contains(out, "SQLi on /api/users") || !strings.Contains(out, "Old XSS on /search") {
		t.Fatalf("unexpected diff text:\n%s", out)
	}
}

func TestListScansAndDispatchNotifications(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "akca-cli-test.db")
	db, err := storage.Open(dbPath)
	if err != nil {
		t.Fatalf("storage.Open: %v", err)
	}
	defer db.Close()
	if err := db.Migrate(); err != nil {
		t.Fatalf("db.Migrate: %v", err)
	}

	if err := db.EnsureScan("scan-alpha"); err != nil {
		t.Fatalf("EnsureScan: %v", err)
	}
	if _, err := db.SaveFinding("scan-alpha", "Confirmed SQL Injection", "Critical", "sqli", "SQLi confirmed", "https://example.com/api/users", "id", 0.95, `{}`); err != nil {
		t.Fatalf("SaveFinding: %v", err)
	}
	if _, err := db.SaveFinding("scan-alpha", "Missing Header", "Low", "security_headers", "Header missing", "https://example.com/", "", 0.95, `{}`); err != nil {
		t.Fatalf("SaveFinding low: %v", err)
	}

	scans, err := db.ListScans(10)
	if err != nil || len(scans) != 1 || scans[0].ID != "scan-alpha" || scans[0].Findings != 2 {
		t.Fatalf("unexpected ListScans result: %+v, err=%v", scans, err)
	}

	var received atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		received.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	sent, err := dispatchScanNotifications(context.Background(), db, "scan-alpha", srv.URL, "slack", "high")
	if err != nil {
		t.Fatalf("dispatchScanNotifications: %v", err)
	}
	if sent != 1 || received.Load() != 1 {
		t.Fatalf("expected 1 high+ confirmed alert sent, got sent=%d received=%d", sent, received.Load())
	}
}
