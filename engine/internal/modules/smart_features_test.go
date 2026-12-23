package modules

import (
	"context"
	"path/filepath"
	"testing"

	"github.com/akha-security/akca/engine/internal/config"
	"github.com/akha-security/akca/engine/internal/httpclient"
	"github.com/akha-security/akca/engine/internal/payloadgen"
	"github.com/akha-security/akca/engine/internal/storage"
	"github.com/akha-security/akca/engine/internal/verification"
)

func TestSessionDriftShieldSuppressesGuestFallbackFindings(t *testing.T) {
	cfg := config.DefaultScanConfig()
	cfg.SessionCookies = map[string]string{"sid": "active-token"}
	v := verification.NewEngine(nil, nil)
	r := NewRunner("scan-drift", nil, nil, nil, v, nil, nil, cfg)

	authURL := "https://app.example.test/dashboard"
	r.observeAuthenticatedResponse("sqli", authURL, httpclient.RequestResponse{
		Response: httpclient.ResponseRecord{
			StatusCode: 200,
			Headers:    map[string]string{"Content-Type": "text/html"},
			Body:       `<html><body><nav>Logout</nav><p>{"email":"alice@example.test"}</p></body></html>`,
		},
	})

	guestResp := httpclient.RequestResponse{
		Response: httpclient.ResponseRecord{
			StatusCode: 200,
			Headers:    map[string]string{"Content-Type": "text/html"},
			Body:       `<html><body><h1>Please sign in</h1><form><input type="password" name="pw"></form></body></html>`,
		},
	}
	baseResp := httpclient.RequestResponse{
		Response: httpclient.ResponseRecord{
			StatusCode: 200,
			Body:       `<html><body><nav>Logout</nav></body></html>`,
		},
	}

	cand := r.buildCandidate(context.Background(), "sqli",
		ScanTarget{EndpointURL: authURL, Method: "GET", Parameter: "tab", Location: "query"},
		payloadgen.Payload{Value: "x", VulnClass: "sqli"},
		baseResp, guestResp, "error_based")
	if !cand.SessionDrifted {
		t.Fatal("expected candidate.SessionDrifted to be true on silent login form fallback")
	}
	res := v.Verify(cand)
	if !res.Suppressed {
		t.Fatalf("expected drifted candidate to be suppressed, got %+v", res)
	}
}

func TestPersistentFalsePositiveMemorySuppressesRepeatFinding(t *testing.T) {
	db, err := storage.Open(filepath.Join(t.TempDir(), "fpmem.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if err := db.Migrate(); err != nil {
		t.Fatal(err)
	}
	_ = db.EnsureScan("scan-1")
	_ = db.EnsureScan("scan-2")
	prevID, _ := db.SaveFinding("scan-1", "Reflected XSS", "high", "xss", "desc", "https://app.example.test/items/12", "q", 0.9, "{}")
	if err := db.SaveAnnotation(prevID, "false_positive", "triaged benign", "sec"); err != nil {
		t.Fatal(err)
	}

	cfg := config.DefaultScanConfig()
	cfg.Targets = []string{"https://app.example.test"}
	r := NewRunner("scan-2", nil, nil, db, verification.NewEngine(db, nil), nil, nil, cfg)

	f := ModuleFinding{
		Title:      "Reflected XSS",
		VulnClass:  "xss",
		Severity:   "high",
		Endpoint:   "https://app.example.test/items/999",
		Parameter:  "q",
		Confidence: verification.Confirmed,
		Evidence:   Evidence{Module: "xss"},
	}
	if _, known := r.isKnownFalsePositiveMemory(f); !known {
		t.Fatal("expected repeat finding to match persistent false-positive memory")
	}
}
