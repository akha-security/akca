package scheduler

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"os"
	"sync"
	"time"

	"github.com/akha-security/akca/engine/internal/config"
	"github.com/akha-security/akca/engine/internal/storage"
)

type ScanStarter func(cfg config.ScanConfig) error

// ConfigLoader resolves the executable config for a scheduled scan. Production
// callers decrypt the stored secret reference; tests may omit it and use the
// display JSON directly.
type ConfigLoader func(row storage.ScheduledScanRow) (config.ScanConfig, error)

// DefaultRunTimeout bounds a scheduled scan so a stuck pipeline cannot hold a
// worker slot (or a "running" run row) forever.
const DefaultRunTimeout = 12 * time.Hour

type Runner struct {
	mu         sync.Mutex
	db         *storage.DB
	start      ScanStarter
	load       ConfigLoader
	limit      int
	running    int
	stopCh     chan struct{}
	stopOnce   sync.Once
	tick       time.Duration
	owner      string
	lease      time.Duration
	runTimeout time.Duration
	now        func() time.Time
	onError    func(error)
}

func NewRunner(db *storage.DB, start ScanStarter) *Runner {
	host, _ := os.Hostname()
	return &Runner{
		db:         db,
		start:      start,
		limit:      2,
		stopCh:     make(chan struct{}),
		tick:       30 * time.Second,
		owner:      fmt.Sprintf("%s-%d", host, os.Getpid()),
		lease:      2 * time.Hour,
		runTimeout: 12 * time.Hour,
		now:        time.Now,
		onError:    func(err error) { log.Printf("scheduler: %v", err) },
	}
}

// SetConfigLoader installs the production config resolver. Without it the
// runner uses the redacted display JSON, which is only suitable for tests.
func (r *Runner) SetConfigLoader(load ConfigLoader) { r.load = load }

// SetRunTimeout bounds how long a scheduled run may occupy a worker slot. The
// starter is expected to honor the same timeout and stop the scan.
func (r *Runner) SetRunTimeout(timeout time.Duration) {
	if timeout > 0 {
		r.runTimeout = timeout
	}
}

func (r *Runner) SetErrorHandler(handler func(error)) {
	if handler != nil {
		r.onError = handler
	}
}

func (r *Runner) SetClock(now func() time.Time) {
	if now != nil {
		r.now = now
	}
}

func (r *Runner) Start(ctx context.Context) {
	r.reap()
	r.pollDue()
	t := time.NewTicker(r.tick)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-r.stopCh:
			return
		case <-t.C:
			r.reap()
			r.pollDue()
		}
	}
}

func (r *Runner) Stop() {
	r.stopOnce.Do(func() {
		close(r.stopCh)
	})
}

func (r *Runner) pollDue() {
	r.mu.Lock()
	available := r.limit - r.running
	r.mu.Unlock()
	if available <= 0 {
		return
	}
	rows, err := r.db.ClaimDueScheduledScans(r.now().UTC(), r.owner, r.lease, available)
	if err != nil {
		r.reportError(fmt.Errorf("claim due schedules: %w", err))
		return
	}
	for _, row := range rows {
		r.mu.Lock()
		if r.running >= r.limit {
			r.mu.Unlock()
			return
		}
		r.running++
		r.mu.Unlock()
		go r.execute(row)
	}
}

func (r *Runner) reap() {
	now := r.now().UTC()
	cutoff := now.Add(-(r.runTimeout + r.lease))
	if _, err := r.db.ReapStaleScheduledRuns(cutoff); err != nil {
		r.reportError(fmt.Errorf("reap stale runs: %w", err))
	}
}

func (r *Runner) execute(row storage.ScheduledScanRow) {
	defer func() {
		_ = r.db.ClearScheduledLease(row.ID)
		r.mu.Lock()
		r.running--
		r.mu.Unlock()
	}()

	cfg, err := r.loadConfig(row)
	if err != nil {
		if runID, startErr := r.db.StartScheduledRun(row.ID); startErr == nil {
			_ = r.db.FinishScheduledRun(runID, "", "failed_invalid_config")
		}
		r.reportError(fmt.Errorf("load schedule %s config: %w", row.ID, err))
		return
	}
	// Every run owns a fresh scan record; reusing a configured ScanID would
	// overwrite history and conflate scheduled runs.
	cfg.ScanID = fmt.Sprintf("sched-%s-%d", row.ID, r.now().UTC().UnixNano())

	runID, err := r.db.StartScheduledRun(row.ID)
	if err != nil {
		r.reportError(fmt.Errorf("start schedule %s run: %w", row.ID, err))
		return
	}
	status := "completed"
	if r.start != nil {
		if err := r.start(cfg); err != nil {
			status = "failed"
			r.reportError(fmt.Errorf("run schedule %s: %w", row.ID, err))
		}
	}
	if scanStatus, err := r.db.ScanStatus(cfg.ScanID); err == nil {
		switch scanStatus {
		case "completed", "partial", "stopped", "timeout", "failed":
			status = scanStatus
		}
	}
	if err := r.db.FinishScheduledRun(runID, cfg.ScanID, status); err != nil {
		r.reportError(fmt.Errorf("finish schedule %s run %d: %w", row.ID, runID, err))
	}
}

func (r *Runner) loadConfig(row storage.ScheduledScanRow) (config.ScanConfig, error) {
	if r.load != nil {
		return r.load(row)
	}
	var cfg config.ScanConfig
	if err := json.Unmarshal([]byte(row.ConfigJSON), &cfg); err != nil {
		return cfg, err
	}
	return cfg, nil
}

func (r *Runner) reportError(err error) {
	if r.onError != nil {
		r.onError(err)
	}
}

func ParseCronPreview(expr string) string {
	return storage.CronHumanPreview(expr)
}
