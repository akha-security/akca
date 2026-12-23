package storage

import (
	"encoding/json"
	"fmt"
	"testing"
)

func TestMergeDiscoveryTrailPrefersCapturedBrowserRequest(t *testing.T) {
	existing := `{"url":"https://example.test/login","method":"POST","source":"browser_xhr","request_template":{"method":"POST","url":"https://example.test/login","headers":{"Content-Type":"application/x-www-form-urlencoded","X-Requested-With":"XMLHttpRequest","Referer":"https://example.test/"},"body":"username=alice&password=secret","content_type":"application/x-www-form-urlencoded"}}`
	incoming := `{"url":"https://example.test/login","method":"POST","source":"form","request_template":{"method":"POST","url":"https://example.test/login","headers":{"content-type":"text/plain"},"body":"username=admin&password=Password123%21","content_type":"application/x-www-form-urlencoded"}}`
	merged := mergeDiscoveryTrail(existing, incoming)
	var doc struct {
		RequestTemplate struct {
			Body    string            `json:"body"`
			Headers map[string]string `json:"headers"`
		} `json:"request_template"`
	}
	if err := json.Unmarshal([]byte(merged), &doc); err != nil {
		t.Fatal(err)
	}
	if doc.RequestTemplate.Body != "username=alice&password=secret" {
		t.Fatalf("browser request body was replaced: %q", doc.RequestTemplate.Body)
	}
	if doc.RequestTemplate.Headers["X-Requested-With"] != "XMLHttpRequest" || doc.RequestTemplate.Headers["Referer"] == "" {
		t.Fatalf("captured browser headers were lost: %#v", doc.RequestTemplate.Headers)
	}
	if doc.RequestTemplate.Headers["Content-Type"] != "application/x-www-form-urlencoded" || doc.RequestTemplate.Headers["content-type"] != "" {
		t.Fatalf("case-insensitive captured header precedence was lost: %#v", doc.RequestTemplate.Headers)
	}
}

func TestSaveDiscoveredEndpointsBatchSingleTransaction(t *testing.T) {
	db, err := Open(t.TempDir() + "/batch.db")
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer func() { _ = db.Close() }()
	if err := db.Migrate(); err != nil {
		t.Fatalf("Migrate: %v", err)
	}

	const scanID = "scan-batch-1"
	batch := make([]interface{}, 0, 25)
	for i := 0; i < 25; i++ {
		raw := fmt.Sprintf("https://example.test/api/items/%d", i)
		batch = append(batch, map[string]interface{}{
			"url":            raw,
			"method":         "GET",
			"normalized_url": raw,
			"source":         "link",
			"confidence":     0.7,
			"why_discovered": "initial batch",
		})
	}
	if err := db.SaveDiscoveredEndpointsBatch(scanID, batch); err != nil {
		t.Fatalf("SaveDiscoveredEndpointsBatch failed: %v", err)
	}

	got, err := db.ListDiscoveryEndpoints(scanID, 100)
	if err != nil {
		t.Fatalf("ListDiscoveryEndpoints failed: %v", err)
	}
	if len(got) != 25 {
		t.Fatalf("expected 25 stored endpoints, got %d", len(got))
	}

	// Re-saving in batch must upsert cleanly without duplicating rows.
	for i := range batch {
		ep := batch[i].(map[string]interface{})
		ep["confidence"] = 0.95
	}
	if err := db.SaveDiscoveredEndpointsBatch(scanID, batch); err != nil {
		t.Fatalf("second SaveDiscoveredEndpointsBatch failed: %v", err)
	}
	got, err = db.ListDiscoveryEndpoints(scanID, 100)
	if err != nil {
		t.Fatalf("second ListDiscoveryEndpoints failed: %v", err)
	}
	if len(got) != 25 {
		t.Fatalf("expected 25 endpoints after upsert, got %d", len(got))
	}
}
