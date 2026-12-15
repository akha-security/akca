package storage

import (
	"path/filepath"
	"testing"
	"time"
)

func TestCoverageCountsAndPriorityAgree(t *testing.T) {
	db := maintenanceDB(t)
	const id = "audit"
	if err := db.EnsureScan(id); err != nil {
		t.Fatal(err)
	}
	for _, e := range []struct{ kind, payload string }{
		{"module_readiness", `{"configured":true}`},
		{"module_readiness", `{"configured":false}`},
		{"module_readiness", `{"configured":"true"}`},
		{"module_readiness", `{`},
		{"verification_suppressed", "{}"},
		{"plugin_skipped", "{}"},
		{"resource_limit_reached", "{}"},
		{"scan_error", "{}"},
	} {
		if err := db.SaveTimelineEvent(id, e.kind, e.kind, e.payload); err != nil {
			t.Fatal(err)
		}
	}
	counts, err := db.CoverageEventCounts(id)
	if err != nil || counts.Gaps != 5 || counts.Diagnostics != 7 || counts.RoutineSkips != 1 {
		t.Fatalf("counts=%+v err=%v; want 5 gaps, 7 diagnostics and 1 routine skip", counts, err)
	}
	got, err := db.ListCoverageDiagnostics(id, 5)
	if err != nil || len(got) != 5 || got[0].EventJSON != `{"configured":false}` || got[4].EventType != "scan_error" {
		t.Fatalf("bounded diagnostics=%+v err=%v; gaps should rank ahead of routine diagnostics", got, err)
	}
}

func TestRetentionFailureRollsBackDeletionAndTemporarySelection(t *testing.T) {
	db := maintenanceDB(t)
	old := time.Now().AddDate(0, 0, -3)
	if err := db.EnsureScan("audit"); err != nil {
		t.Fatal(err)
	}
	if err := db.UpdateScanFinished("audit", "completed", 0, old, old); err != nil {
		t.Fatal(err)
	}
	if err := db.SeedEndpointForTest("audit", "https://example.test/record"); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Conn().Exec(`CREATE TRIGGER stop_retention BEFORE DELETE ON scans BEGIN SELECT RAISE(ABORT, 'fixture'); END`); err != nil {
		t.Fatal(err)
	}
	result, err := db.PruneScansBefore(time.Now(), 0)
	if err == nil || result.ScansDeleted != 0 || len(result.Tables) != 0 {
		t.Fatalf("partial prune was reported as committed: %+v, %v", result, err)
	}
	endpoints, err := db.ListEndpointURLs("audit")
	if err != nil || len(endpoints) != 1 {
		t.Fatalf("prune failed to roll back child rows: %v, %v", endpoints, err)
	}
	if _, err := db.Conn().Exec("DROP TRIGGER stop_retention"); err != nil {
		t.Fatal(err)
	}
	result, err = db.PruneScansBefore(time.Now(), 0)
	if err != nil || result.ScansDeleted != 1 {
		t.Fatalf("prune could not be retried: %+v, %v", result, err)
	}
}

func TestHealthMetricsUseLatestMeasuredSnapshot(t *testing.T) {
	db := maintenanceDB(t)
	const id = "audit"
	if err := db.SaveHealthSnapshot(id, `{"memory_mb":1,"throughput_rps":2,"db_write_latency_ms":99,"module_runtime":{"fake":1}}`); err != nil {
		t.Fatal(err)
	}
	m, err := db.HealthMetricsUI(id)
	if err != nil || m.DBPingLatencyMs == nil || m.DBWriteLatencyMs != nil || m.ModuleBreakdown != nil {
		t.Fatalf("legacy sample mislabeled: %+v, %v", m, err)
	}
	if err := db.SaveHealthSnapshot(id, `{"metrics_version":2,"request_rate":4,"db_write_latency_ms":6,"event_backlog":3}`); err != nil {
		t.Fatal(err)
	}
	m, err = db.HealthMetricsUI(id)
	if err != nil || m.ThroughputRPS != 4 || m.EventBacklog != 3 || m.DBWriteLatencyMs == nil || *m.DBWriteLatencyMs != 6 || len(m.History) != 2 {
		t.Fatalf("latest sample not reflected: %+v, %v", m, err)
	}
}

func maintenanceDB(t *testing.T) *DB {
	t.Helper()
	db, err := Open(filepath.Join(t.TempDir(), "review.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	if err := db.Migrate(); err != nil {
		t.Fatal(err)
	}
	return db
}
