package storage

import (
	"testing"
	"time"
)

func TestCronHumanPreview(t *testing.T) {
	if got := CronHumanPreview("0 0 * * *"); got != "Daily at midnight" {
		t.Fatalf("unexpected preview: %s", got)
	}
}

func TestSaveScheduledScanHonorsCronExpression(t *testing.T) {
	db, err := Open(t.TempDir() + "/schedule.db")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if err := db.Migrate(); err != nil {
		t.Fatal(err)
	}
	before := time.Now().UTC()
	if err := db.SaveScheduledScan("s1", "0 */6 * * *", "{}", "", true); err != nil {
		t.Fatal(err)
	}
	rows, err := db.ListScheduledScans()
	if err != nil || len(rows) != 1 {
		t.Fatalf("list schedules: %v rows=%d", err, len(rows))
	}
	next, err := time.Parse(time.RFC3339, rows[0].NextRunAt)
	if err != nil {
		t.Fatalf("next_run_at %q is not RFC3339: %v", rows[0].NextRunAt, err)
	}
	if next.Before(before) || next.After(before.Add(6*time.Hour)) || next.Minute() != 0 || next.Hour()%6 != 0 {
		t.Fatalf("six-hour schedule next run = %s (saved at %s)", next, before)
	}
	if err := db.SaveScheduledScan("bad", "not a cron", "{}", "", true); err == nil {
		t.Fatal("invalid cron expression was accepted")
	}
}

func TestClaimDueScheduledScansIsAtomic(t *testing.T) {
	path := t.TempDir() + "/claim.db"
	first, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer first.Close()
	if err := first.Migrate(); err != nil {
		t.Fatal(err)
	}
	second, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer second.Close()
	if err := first.SaveScheduledScan("s1", "*/5 * * * *", "{}", "", true); err != nil {
		t.Fatal(err)
	}
	if err := first.MarkScheduleDue("s1", time.Now().Add(-time.Minute).UTC().Format(time.RFC3339)); err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	a, err := first.ClaimDueScheduledScans(now, "owner-a", time.Hour, 10)
	if err != nil {
		t.Fatal(err)
	}
	b, err := second.ClaimDueScheduledScans(now, "owner-b", time.Hour, 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(a) != 1 || len(b) != 0 {
		t.Fatalf("claim was not atomic: first=%d second=%d", len(a), len(b))
	}
}

func TestSeedBenchmarkIfEmpty(t *testing.T) {
	db, err := Open(t.TempDir() + "/akca.db")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if err := db.Migrate(); err != nil {
		t.Fatal(err)
	}
	if err := db.SeedBenchmarkIfEmpty(); err != nil {
		t.Fatal(err)
	}
	rows, err := db.ListBenchmarkResults(5)
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 1 {
		t.Fatalf("expected 1 benchmark row, got %d", len(rows))
	}
}

func TestHealthMetricsUI_RealValues(t *testing.T) {
	db, err := Open(t.TempDir() + "/akca.db")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if err := db.Migrate(); err != nil {
		t.Fatal(err)
	}

	m, err := db.HealthMetricsUI("test-scan")
	if err != nil {
		t.Fatal(err)
	}
	if m.Goroutines <= 0 {
		t.Fatalf("expected positive goroutine count, got %d", m.Goroutines)
	}
	if m.MemoryMB <= 0 {
		t.Fatalf("expected positive memory measurement, got %f", m.MemoryMB)
	}
	if m.EngineStatus != "healthy" {
		t.Fatalf("unexpected engine status: %s", m.EngineStatus)
	}
}
