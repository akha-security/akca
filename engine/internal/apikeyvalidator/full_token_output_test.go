package apikeyvalidator

import (
	"context"
	"github.com/akha-security/akca/engine/internal/storage"
	"path/filepath"
	"strings"
	"testing"
)

func TestFullTokenAvailableLocallyButEncryptedAtRest(t *testing.T) {
	db, err := storage.Open(filepath.Join(t.TempDir(), "api.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if err := db.Migrate(); err != nil {
		t.Fatal(err)
	}
	if err := db.EnsureScan("fixture"); err != nil {
		t.Fatal(err)
	}
	token := "local-fixture-token-not-a-real-service-key"
	v := New(db)
	if v.DetectService(token) != "unknown" {
		t.Fatal("fixture must never contact a real service")
	}
	res, err := v.Validate(context.Background(), "fixture", token)
	if err != nil {
		t.Fatal(err)
	}
	if res.Token != token {
		t.Fatal("local result lost the exact token")
	}
	var disk string
	if err := db.Conn().QueryRow("SELECT result_json FROM api_key_validation_results LIMIT 1").Scan(&disk); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(disk, token) {
		t.Fatal("exact API token was filtered or masked on disk")
	}
	rows, err := db.ListAPIKeyValidationRecords("fixture", 10)
	if err != nil || len(rows) != 1 || !strings.Contains(rows[0].ResultJSON, token) {
		t.Fatalf("trusted local read lost the token: %v", err)
	}
}
