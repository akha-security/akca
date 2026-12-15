package config

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestScanConfigRejectsUnknownJSONField(t *testing.T) {
	cfg := DefaultScanConfig()
	err := json.Unmarshal([]byte(`{"targets":["https://a.test"],"request_budgte":1}`), &cfg)
	if err == nil || !strings.Contains(err.Error(), "request_budgte") {
		t.Fatalf("unknown field accepted: %v", err)
	}
	raw, err := json.Marshal(DefaultScanConfig())
	if err != nil {
		t.Fatal(err)
	}
	if err = json.Unmarshal(raw, &cfg); err != nil {
		t.Fatalf("native config round trip: %v", err)
	}
	if err = json.Unmarshal([]byte(`{"request_budget":1,"time_budget":"2m"}`), &cfg); err != nil || cfg.RequestBudget != 1 {
		t.Fatalf("valid partial config rejected: %v", err)
	}
}
