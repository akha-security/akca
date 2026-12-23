package anomaly

import (
	"testing"
)

func TestAnomalyEngine(t *testing.T) {
	engine := NewDefaultEngine()

	// Create 10 normal responses (status 200, normal HTML)
	var records []*ResponseRecord
	for i := 0; i < 10; i++ {
		attrs := ExtractAttributes(200, "<html><head><title>Dashboard</title></head><body>Welcome User</body></html>", map[string]string{"Content-Type": "text/html"})
		records = append(records, NewResponseRecord(attrs, "normal"))
	}

	// Create 1 anomalous response (status 500, SQL error, different title and div)
	anomAttrs := ExtractAttributes(500, "<html><head><title>Database Fatal Error</title></head><body><div id='sql-stack'>Syntax error in SQL statement</div></body></html>", map[string]string{"Content-Type": "text/html", "Server": "Apache"})
	anomRecord := NewResponseRecord(anomAttrs, "anomalous")
	records = append(records, anomRecord)

	err := engine.RankAndSort(records)
	if err != nil {
		t.Fatalf("RankAndSort failed: %v", err)
	}

	// The first record must be the anomalous response with the highest score!
	if records[0].Metadata != "anomalous" {
		t.Fatalf("expected highest ranked record to be anomalous, got: %v with score %d", records[0].Metadata, records[0].Score)
	}

	if records[0].Score <= records[len(records)-1].Score {
		t.Fatalf("anomalous score %d should be higher than normal score %d", records[0].Score, records[len(records)-1].Score)
	}
}

func TestAnomalyEngineRanksJSONAPIOutliers(t *testing.T) {
	engine := NewDefaultEngine()
	var records []*ResponseRecord
	for i := 0; i < 8; i++ {
		attrs := ExtractAttributes(200, `{"status":"ok","items":[{"id":1,"name":"item"}]}`, map[string]string{"Content-Type": "application/json"})
		records = append(records, NewResponseRecord(attrs, "normal_json"))
	}
	outlierAttrs := ExtractAttributes(200, `{"error":"internal failure","stack":["frame1","frame2"],"debug":{"sql":"SELECT 1"}}`, map[string]string{"Content-Type": "application/json", "X-Debug-Trace": "enabled", "X-Internal-Node": "api-03"})
	records = append(records, NewResponseRecord(outlierAttrs, "outlier_json"))

	if err := engine.RankAndSort(records); err != nil {
		t.Fatalf("RankAndSort failed: %v", err)
	}
	if records[0].Metadata != "outlier_json" || records[0].Score <= records[len(records)-1].Score {
		t.Fatalf("expected JSON outlier ranked first, got %v (score=%d vs %d)", records[0].Metadata, records[0].Score, records[len(records)-1].Score)
	}
}
