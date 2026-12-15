package storage

import (
	"github.com/akha-security/akca/engine/internal/secretscan"
	"github.com/akha-security/akca/engine/internal/testfixtures"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestRegressionMemoryEvidenceDoesNotWriteWorkingDirectory(t *testing.T) {
	db, err := Open(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if err := db.Migrate(); err != nil {
		t.Fatal(err)
	}
	dir := db.privateDir
	if !db.privateEphemeral || !filepath.IsAbs(dir) {
		t.Fatal("memory database did not get an owned temporary key directory")
	}
	if err := db.SaveDiscoveredEndpoint("memory", map[string]interface{}{"url": "https://example.test/", "request_template": map[string]string{"body": "private fixture"}}); err != nil {
		t.Fatal(err)
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(dir); !os.IsNotExist(err) {
		t.Fatal("ephemeral database left its key directory behind")
	}
}

func TestRegressionPrivateEvidenceSurvivesReopenWithoutPlaintext(t *testing.T) {
	path := t.TempDir() + "/evidence.db"
	db, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if db != nil {
			db.Close()
		}
	}()
	if err := db.Migrate(); err != nil {
		t.Fatal(err)
	}
	if err := db.EnsureScan("private"); err != nil {
		t.Fatal(err)
	}
	raw := testfixtures.GitHubToken()
	evidence := secretscan.EvidenceJSONWithResponse("github_token", raw, "https://example.test/config", 1, "token="+raw)
	id, err := db.SaveFinding("private", "Secret", "high", "secret_exposure", "masked description", "https://example.test/config", "", .95, evidence)
	if err != nil {
		t.Fatal(err)
	}
	var disk string
	if err := db.Conn().QueryRow("SELECT evidence_json FROM findings WHERE id = ?", id).Scan(&disk); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(disk, raw) {
		t.Fatal("exact secret was filtered or masked on disk")
	}
	db.Close()
	db = nil
	db, err = Open(path)
	if err != nil {
		t.Fatal(err)
	}
	records, err := db.ListFindings("private", 10, 0)
	if err != nil || len(records) != 1 || records[0].EvidenceJSON != evidence {
		t.Fatalf("exact local evidence lost after reopen: %v", err)
	}
	rec, err := db.GetFinding(id)
	if err != nil || rec.EvidenceJSON != evidence {
		t.Fatalf("single finding read lost evidence: %v", err)
	}
}

func TestRegressionEncryptedDiscoveryPreservesNativeReplay(t *testing.T) {
	db, err := Open(t.TempDir() + "/capture.db")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if err := db.Migrate(); err != nil {
		t.Fatal(err)
	}
	body := `{"name":"captured-private-body"}`
	ep := map[string]interface{}{"url": "https://example.test/api/save", "method": "POST", "source": "browser_xhr", "request_template": map[string]interface{}{
		"method": "POST", "url": "https://example.test/api/save", "headers": map[string]string{"Authorization": "Bearer captured-private-header"}, "body": body, "content_type": "application/json", "response_status": 200}}
	if err := db.SaveDiscoveredEndpoint("capture", ep); err != nil {
		t.Fatal(err)
	}
	id, err := db.GetEndpointID("capture", "https://example.test/api/save", "POST")
	if err != nil {
		t.Fatal(err)
	}
	if err := db.SaveParameter(id, "name", "json", 10); err != nil {
		t.Fatal(err)
	}
	if err := db.SaveEndpointResponseStatus(id, 201); err != nil {
		t.Fatal(err)
	}
	// A weaker duplicate must not overwrite the captured native request.
	if err := db.SaveDiscoveredEndpoint("capture", map[string]interface{}{"url": "https://example.test/api/save", "method": "POST", "source": "link"}); err != nil {
		t.Fatal(err)
	}
	var disk string
	if err := db.Conn().QueryRow("SELECT discovery_trail_json FROM endpoints WHERE id = ?", id).Scan(&disk); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(disk, "captured-private-") {
		t.Fatal("captured request was filtered or masked in discovery metadata")
	}
	endpoints, err := db.ListDiscoveryEndpoints("capture", 10)
	if err != nil || len(endpoints) != 1 {
		t.Fatalf("discovery read: %v", err)
	}
	got := endpoints[0].RequestTemplate
	if got.Body != body || got.Headers["Authorization"] != "Bearer captured-private-header" || got.ResponseStatus != 201 {
		t.Fatalf("native capture changed: %+v", got)
	}
	targets, err := db.ListParameterTargets("capture", 10)
	if err != nil || len(targets) != 1 || targets[0].BodyTemplate != body || targets[0].Headers["Authorization"] != got.Headers["Authorization"] {
		t.Fatalf("parameter replay lost capture: %+v %v", targets, err)
	}
}
