package correlation

import (
	"strings"
	"testing"

	"github.com/akha-security/akca/engine/internal/storage"
)

func TestTemplateKey(t *testing.T) {
	got := templateKey("https://app.test/api/users/42/orders/7?foo=bar#frag")
	if !strings.Contains(got, "{id}") || strings.Contains(got, "?") || strings.Contains(got, "#") {
		t.Fatalf("expected clean normalized template without query/fragment, got %s", got)
	}
	uuidURL := templateKey("https://app.test/api/items/123e4567-e89b-12d3-a456-426614174000")
	if uuidURL != "https://app.test/api/items/{id}" {
		t.Fatalf("expected UUID normalized to {id}, got %s", uuidURL)
	}
	hexURL := templateKey("https://app.test/api/docs/507f1f77bcf86cd799439011")
	if hexURL != "https://app.test/api/docs/{id}" {
		t.Fatalf("expected 24-hex ObjectID normalized to {id}, got %s", hexURL)
	}
}

func TestCorrelationDetectsCrossClassChainsAndHotspots(t *testing.T) {
	db, err := storage.Open(t.TempDir() + "/chains.db")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if err := db.Migrate(); err != nil {
		t.Fatal(err)
	}
	scanID := "scan-chains"
	_ = db.EnsureScan(scanID)
	_ = db.SeedFindingForTest(scanID, "Exposed API Key", "high", "firm", "secret_exposure", "desc", "https://app.test/app.js")
	_ = db.SeedFindingForTest(scanID, "IDOR", "high", "firm", "idor", "desc", "https://app.test/api/users/12")
	_ = db.SeedFindingForTest(scanID, "Reflected XSS", "high", "firm", "xss", "desc", "https://app.test/api/users/12")
	_ = db.SeedFindingForTest(scanID, "Permissive CORS", "medium", "firm", "cors", "desc", "https://app.test/api/users/12")

	groups, err := NewEngine(db).Run(scanID)
	if err != nil {
		t.Fatal(err)
	}
	found := map[string]bool{}
	for _, g := range groups {
		if g.ChainType != "" {
			found[g.ChainType] = true
		}
	}
	for _, want := range []string{"credential_access_chain", "client_session_chain", "endpoint_hotspot"} {
		if !found[want] {
			t.Fatalf("expected chain %q in correlation output, got %+v", want, groups)
		}
	}
}

func TestCorrelationGroupsDuplicates(t *testing.T) {
	db, err := storage.Open(t.TempDir() + "/akca.db")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if err := db.Migrate(); err != nil {
		t.Fatal(err)
	}
	scanID := "scan-corr"
	_ = db.EnsureScan(scanID)
	for _, ep := range []string{
		"https://app.test/users/1", "https://app.test/users/2", "https://app.test/users/3",
	} {
		if err := db.SeedFindingForTest(scanID, "IDOR", "high", "firm", "idor", "desc", ep); err != nil {
			t.Fatal(err)
		}
	}
	groups, err := NewEngine(db).Run(scanID)
	if err != nil {
		t.Fatal(err)
	}
	if len(groups) != 1 || groups[0].Count < 3 {
		t.Fatalf("expected one grouped root cause, got %+v", groups)
	}
}
