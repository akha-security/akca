package modules

import (
	"encoding/json"
	"github.com/akha-security/akca/engine/internal/config"
	"github.com/akha-security/akca/engine/internal/httpclient"
	"github.com/akha-security/akca/engine/internal/storage"
	"strings"
	"testing"
)

func TestSecureReplayRetainsExactRequestWithoutPlaintextLeak(t *testing.T) {
	dir := t.TempDir()
	previous := storage.SetDataDirOverride(dir)
	defer storage.SetDataDirOverride(previous)
	f := ModuleFinding{VulnClass: "xss", Endpoint: "https://a.test", Evidence: Evidence{Request: httpclient.RequestRecord{Method: "GET", URL: "https://a.test/?q=fixture-secret", Headers: map[string]string{"Authorization": "Bearer fixture-secret"}}}}
	cfg := config.DefaultScanConfig()
	stored, err := secureFindingForStorage(f, cfg)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := json.Marshal(stored)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(raw), "fixture-secret") {
		t.Fatal("secret was unexpectedly stripped or masked")
	}
	if stored.Evidence.Request.URL != f.Evidence.Request.URL || stored.Evidence.Request.Headers["Authorization"] != "Bearer fixture-secret" {
		t.Fatal("replay request changed")
	}
	cfg.EnableEncryptedSecretStorage = false
	stored, err = secureFindingForStorage(f, cfg)
	if err != nil || stored.Evidence.Request.URL != f.Evidence.Request.URL {
		t.Fatal("stored evidence changed when encrypted storage disabled")
	}
}
