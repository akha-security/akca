package modules

import (
	"testing"

	"github.com/akha-security/akca/engine/internal/config"
	"github.com/akha-security/akca/engine/internal/httpclient"
)

func TestPrioritizeTargetsByAnomalyAndDuplicateCollapse(t *testing.T) {
	var events []string
	r := NewRunner("anom-rank", nil, nil, nil, nil, nil, func(eventType, _ string, _ map[string]interface{}) error {
		events = append(events, eventType)
		return nil
	}, config.DefaultScanConfig())

	normalRR := &httpclient.RequestResponse{
		Response: httpclient.ResponseRecord{
			StatusCode: 200,
			Headers:    map[string]string{"Content-Type": "application/json"},
			Body:       `{"status":"ok","items":[]}`,
		},
	}
	outlierRR := &httpclient.RequestResponse{
		Response: httpclient.ResponseRecord{
			StatusCode: 500,
			Headers:    map[string]string{"Content-Type": "application/json", "X-Debug-Id": "dbg-1"},
			Body:       `{"error":"db crash","stack":["a","b"],"trace":"line 42"}`,
		},
	}

	targets := []ScanTarget{
		{EndpointURL: "https://example.test/api/a?p=1", Method: "GET", Parameter: "p", Priority: 10, ObservedResponse: normalRR},
		// Duplicate param on same URL should not skew endpoint frequency.
		{EndpointURL: "https://example.test/api/a?p=1", Method: "GET", Parameter: "q", Priority: 10, ObservedResponse: normalRR},
		{EndpointURL: "https://example.test/api/b", Method: "GET", Parameter: "p", Priority: 10, ObservedResponse: normalRR},
		{EndpointURL: "https://example.test/api/c", Method: "GET", Parameter: "p", Priority: 10, ObservedResponse: normalRR},
		{EndpointURL: "https://example.test/api/d", Method: "GET", Parameter: "p", Priority: 10, ObservedResponse: normalRR},
		{EndpointURL: "https://example.test/api/outlier", Method: "GET", Parameter: "id", Priority: 10, ObservedResponse: outlierRR},
	}

	ranked, leads := r.PrioritizeTargetsByAnomaly(targets)
	if len(leads) == 0 || leads[0].EndpointURL != "https://example.test/api/outlier" {
		t.Fatalf("expected /api/outlier as top anomaly lead, got %+v", leads)
	}
	if ranked[0].EndpointURL != "https://example.test/api/outlier" || ranked[0].Priority <= 10 {
		t.Fatalf("expected outlier target boosted to index 0, got %+v", ranked[0])
	}
	foundEvent := false
	for _, ev := range events {
		if ev == "anomaly_prioritization_applied" {
			foundEvent = true
		}
	}
	if !foundEvent {
		t.Fatalf("expected anomaly_prioritization_applied event, got %v", events)
	}
}

func TestBoostTargetsFromFindings(t *testing.T) {
	r := &Runner{}
	targets := []ScanTarget{
		{EndpointURL: "https://example.test/other/path", Method: "GET", Priority: 5},
		{EndpointURL: "https://example.test/api/orders/list", Method: "GET", Priority: 5},
		{EndpointURL: "https://example.test/api/orders?id=1", Method: "GET", Priority: 5},
	}
	findings := []ModuleFinding{
		{Endpoint: "https://example.test/api/orders?id=2", Title: "SQLi"},
	}

	boosted := r.BoostTargetsFromFindings(targets, findings)
	if boosted[0].EndpointURL != "https://example.test/api/orders?id=1" || boosted[0].Priority != 30 {
		t.Fatalf("expected exact endpoint boosted +25 to 30, got %+v", boosted[0])
	}
	if boosted[1].EndpointURL != "https://example.test/api/orders/list" || boosted[1].Priority != 15 {
		t.Fatalf("expected sibling endpoint boosted +10 to 15, got %+v", boosted[1])
	}
	if boosted[2].EndpointURL != "https://example.test/other/path" || boosted[2].Priority != 5 {
		t.Fatalf("expected unrelated endpoint untouched at 5, got %+v", boosted[2])
	}
}
