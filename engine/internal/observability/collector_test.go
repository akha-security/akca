package observability

import (
	"testing"

	"github.com/akha-security/akca/engine/internal/storage"
)

func TestCollectorCapture(t *testing.T) {
	db, err := storage.Open(t.TempDir() + "/akca.db")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if err := db.Migrate(); err != nil {
		t.Fatal(err)
	}
	c := NewCollector(db)
	c.RecordRequest(false)
	c.SetBacklog(3)
	snap, err := c.Capture("scan-h", map[string]float64{"crawler": 1.2}, "listening", map[string]int{"crawl": 2, "browser": 1})
	if err != nil {
		t.Fatal(err)
	}
	if snap.Goroutines <= 0 || snap.EngineStatus != "healthy" {
		t.Fatalf("unexpected snapshot: %+v", snap)
	}
	rows, err := db.ListHealthSnapshotRecords("scan-h", 5)
	if err != nil || len(rows) == 0 {
		t.Fatalf("health snapshot not persisted: %v", err)
	}
}

func TestCollectorMeasuresWritesAndReportsClosedDatabase(t *testing.T) {
	db, err := storage.Open(t.TempDir() + "/akca.db")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if err := db.Migrate(); err != nil {
		t.Fatal(err)
	}
	c := NewCollector(db)
	first, err := c.Capture("fixture", nil, "disabled", nil)
	if err != nil || first.DBPingLatencyMs == nil || first.DBWriteLatencyMs == nil || first.ModuleRuntime != nil {
		t.Fatalf("expected measured ping and write, and no manufactured runtimes: %+v, %v", first, err)
	}
	persisted, err := db.HealthMetricsUI("fixture")
	if err != nil || persisted.DBWriteLatencyMs != nil {
		t.Fatalf("first stored sample should have unknown write latency: %+v, %v", persisted, err)
	}
	if _, err := c.Capture("fixture", nil, "disabled", nil); err != nil {
		t.Fatal(err)
	}
	persisted, err = db.HealthMetricsUI("fixture")
	if err != nil || persisted.DBWriteLatencyMs == nil || *persisted.DBWriteLatencyMs != *first.DBWriteLatencyMs {
		t.Fatalf("second row did not preserve the previous measured write: %+v, %v", persisted, err)
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	failed, err := c.Capture("fixture", nil, "disabled", nil)
	if err == nil || failed.EngineStatus != "degraded" || failed.DBPingLatencyMs != nil {
		t.Fatalf("failed ping should not report healthy: %+v, %v", failed, err)
	}
}
