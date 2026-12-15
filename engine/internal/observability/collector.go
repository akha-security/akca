package observability

import (
	"encoding/json"
	"runtime"
	"sync/atomic"
	"time"

	"github.com/akha-security/akca/engine/internal/storage"
)

type Collector struct {
	db              *storage.DB
	started         time.Time
	reqCount        atomic.Int64
	errCount        atomic.Int64
	backlog         atomic.Int64
	lastWriteSample atomic.Int64 // nanoseconds + 1; zero means unmeasured
}

func NewCollector(db *storage.DB) *Collector {
	return &Collector{db: db, started: time.Now()}
}

type Snapshot struct {
	MemoryMB         float64            `json:"memory_mb"`
	Goroutines       int                `json:"goroutines"`
	QueueSizes       map[string]int     `json:"queue_sizes"`
	RequestRate      float64            `json:"request_rate"`
	ErrorRate        float64            `json:"error_rate"`
	DBPingLatencyMs  *float64           `json:"db_ping_latency_ms"`
	DBWriteLatencyMs *float64           `json:"db_write_latency_ms"`
	EventBacklog     int                `json:"event_backlog"`
	BrowserWorkers   *int               `json:"browser_workers"`
	OASTStatus       string             `json:"oast_status"`
	ModuleRuntime    map[string]float64 `json:"module_runtime"`
	MetricsVersion   int                `json:"metrics_version"`
	EngineStatus     string             `json:"engine_status"`
}

func (c *Collector) RecordRequest(err bool) {
	c.reqCount.Add(1)
	if err {
		c.errCount.Add(1)
	}
}

func (c *Collector) RequestCount() int64 {
	return c.reqCount.Load()
}

func (c *Collector) SetBacklog(n int) {
	c.backlog.Store(int64(n))
}

func (c *Collector) Capture(scanID string, moduleRuntime map[string]float64, oastStatus string, queueSizes map[string]int) (Snapshot, error) {
	var ms runtime.MemStats
	runtime.ReadMemStats(&ms)
	elapsed := time.Since(c.started).Seconds()
	if elapsed < 1 {
		elapsed = 1
	}
	rCount := c.reqCount.Load()
	eCount := c.errCount.Load()
	bLog := c.backlog.Load()

	snap := Snapshot{
		MemoryMB:       float64(ms.Alloc) / (1024 * 1024),
		Goroutines:     runtime.NumGoroutine(),
		QueueSizes:     queueSizes,
		RequestRate:    float64(rCount) / elapsed,
		ErrorRate:      float64(eCount) / elapsed,
		MetricsVersion: 2,
		EventBacklog:   int(bLog),
		OASTStatus:     oastStatus,
		ModuleRuntime:  moduleRuntime,
		EngineStatus:   "healthy",
	}
	if workers, measured := queueSizes["browser"]; measured {
		snap.BrowserWorkers = &workers
	}
	if sample := c.lastWriteSample.Load(); sample > 0 {
		ms := float64(sample-1) / float64(time.Millisecond)
		snap.DBWriteLatencyMs = &ms
	}
	start := time.Now()
	if err := c.db.Ping(); err != nil {
		snap.EngineStatus = "degraded"
		return snap, err
	}
	msPing := float64(time.Since(start)) / float64(time.Millisecond)
	snap.DBPingLatencyMs = &msPing
	raw, err := json.Marshal(snap)
	if err != nil {
		snap.EngineStatus = "unknown"
		return snap, err
	}
	start = time.Now()
	if err := c.db.SaveHealthSnapshot(scanID, string(raw)); err != nil {
		snap.EngineStatus = "degraded"
		return snap, err
	}
	// The returned value measures this write; the persisted value is from the
	// previous successful write, because this row's write has not yet happened.
	duration := time.Since(start)
	c.lastWriteSample.Store(duration.Nanoseconds() + 1)
	msWrite := float64(duration) / float64(time.Millisecond)
	snap.DBWriteLatencyMs = &msWrite
	return snap, nil
}
