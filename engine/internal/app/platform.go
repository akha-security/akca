package app

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/akha-security/akca/engine/internal/apikeyvalidator"
	"github.com/akha-security/akca/engine/internal/auth"
	"github.com/akha-security/akca/engine/internal/benchmark"
	"github.com/akha-security/akca/engine/internal/browserpool"
	"github.com/akha-security/akca/engine/internal/checkpoint"
	"github.com/akha-security/akca/engine/internal/comparison"
	"github.com/akha-security/akca/engine/internal/config"
	"github.com/akha-security/akca/engine/internal/correlation"
	"github.com/akha-security/akca/engine/internal/logincapture"
	"github.com/akha-security/akca/engine/internal/observability"
	"github.com/akha-security/akca/engine/internal/packs"
	"github.com/akha-security/akca/engine/internal/proxy"
	"github.com/akha-security/akca/engine/internal/scheduler"
	"github.com/akha-security/akca/engine/internal/scope"
	"github.com/akha-security/akca/engine/internal/secrets"
	"github.com/akha-security/akca/engine/internal/sensor"
	"github.com/akha-security/akca/engine/internal/storage"
	"github.com/akha-security/akca/engine/internal/workspace"
)

type Platform struct {
	mu           sync.Mutex
	auth         *auth.Manager
	checkpoint   *checkpoint.Store
	correlation  *correlation.Engine
	benchmark    *benchmark.Lab
	health       *observability.Collector
	packs        *packs.Manager
	browserPool  *browserpool.Pool
	proxy        *proxy.InterceptServer
	loginCapture *logincapture.Manager
	scheduler    *scheduler.Runner
	compare      *comparison.Engine
	apiKeys      *apikeyvalidator.Validator
	workspace    *workspace.API
	secrets      *secrets.Store
	sensor       *sensor.Collector
	sensorServer *sensor.Server
	platCtx      context.Context
	platCancel   context.CancelFunc
}

func platformDataDir() string {
	dir, err := storage.DataDir()
	if err != nil {
		return ""
	}
	return dir
}

func (e *Engine) initPlatform(dataDir string) {
	e.initPlatformWithConfig(dataDir, e.session.Snapshot().Config)
}

func (e *Engine) initPlatformWithConfig(dataDir string, cfg config.ScanConfig) {
	if e.platform != nil {
		return
	}
	secretStore := secrets.NewStore(string(cfg.CredentialStorageMode), dataDir)
	if err := secrets.EnsureDataDir(dataDir); err != nil {
		_ = e.Emit("log", "data directory initialization failed: "+err.Error(), map[string]interface{}{"data_dir": dataDir})
	}
	ctx, cancel := context.WithCancel(context.Background())
	e.platform = &Platform{
		auth:        auth.NewManager(e.db, secretStore),
		checkpoint:  checkpoint.NewStore(e.db),
		correlation: correlation.NewEngine(e.db),
		benchmark:   benchmark.NewLab(e.db),
		health:      observability.NewCollector(e.db),
		packs:       packs.NewManager(e.db),
		apiKeys:     apikeyvalidator.New(e.db),
		compare:     comparison.NewEngine(e.db),
		secrets:     secretStore,
		platCtx:     ctx,
		platCancel:  cancel,
	}
	wsDB := &workspaceDBAdapter{db: e.db}
	e.platform.workspace = workspace.NewAPI(wsDB)
	e.migrateScheduledScanSecrets()
	e.startRetention(ctx, cfg)
	if cfg.EnableScanScheduler {
		runner := scheduler.NewRunner(e.db, func(cfg config.ScanConfig) error {
			if err := e.StartScan(cfg); err != nil {
				return err
			}
			ctx, cancel := context.WithTimeout(context.Background(), scheduler.DefaultRunTimeout)
			err := e.WaitScanDone(ctx)
			cancel()
			if errors.Is(err, context.DeadlineExceeded) {
				_ = e.StopScan()
				stopCtx, stopCancel := context.WithTimeout(context.Background(), 30*time.Second)
				_ = e.WaitScanDone(stopCtx)
				stopCancel()
				return err
			}
			return err
		})
		runner.SetConfigLoader(func(row storage.ScheduledScanRow) (config.ScanConfig, error) {
			var cfg config.ScanConfig
			if strings.TrimSpace(row.ConfigSecret) == "" {
				if err := json.Unmarshal([]byte(row.ConfigJSON), &cfg); err != nil {
					return cfg, err
				}
				return cfg, nil
			}
			var ref secrets.Ref
			if err := json.Unmarshal([]byte(row.ConfigSecret), &ref); err != nil {
				return cfg, fmt.Errorf("decode schedule secret reference: %w", err)
			}
			raw, err := secretStore.Get(ref)
			if err != nil {
				return cfg, fmt.Errorf("decrypt schedule config: %w", err)
			}
			if err := json.Unmarshal(raw, &cfg); err != nil {
				return cfg, fmt.Errorf("decode schedule config: %w", err)
			}
			return cfg, nil
		})
		runner.SetErrorHandler(func(err error) {
			_ = e.Emit("scheduler_error", err.Error(), nil)
		})
		e.platform.scheduler = runner
		go e.platform.scheduler.Start(ctx)
	}
}

// startRetention periodically enforces the configured scan retention policy.
// A zero day count and zero scan cap disables the job.
func (e *Engine) startRetention(ctx context.Context, cfg config.ScanConfig) {
	if cfg.DataRetentionDays <= 0 && cfg.MaxStoredScans <= 0 {
		return
	}
	go func() {
		e.pruneRetainedData(cfg)
		ticker := time.NewTicker(6 * time.Hour)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				e.pruneRetainedData(cfg)
			}
		}
	}()
}

func (e *Engine) pruneRetainedData(cfg config.ScanConfig) {
	var cutoff time.Time
	if cfg.DataRetentionDays > 0 {
		cutoff = time.Now().UTC().AddDate(0, 0, -cfg.DataRetentionDays)
	}
	result, err := e.db.PruneScansBefore(cutoff, cfg.MaxStoredScans)
	if err != nil {
		_ = e.Emit("data_retention_error", "scan retention failed", map[string]interface{}{"error": err.Error()})
		return
	}
	if result.ScansDeleted == 0 {
		return
	}
	if err := e.db.Checkpoint(); err != nil {
		_ = e.Emit("data_retention_error", "WAL checkpoint failed", map[string]interface{}{"error": err.Error()})
	}
	_ = e.Emit("data_retention", "old scans pruned", map[string]interface{}{
		"scans_deleted": result.ScansDeleted,
		"tables":        result.Tables,
	})
}

// migrateScheduledScanSecrets upgrades schedules written by older versions
// that stored the full config (including credentials) as plaintext JSON.
func (e *Engine) migrateScheduledScanSecrets() {
	if e.platform == nil || e.platform.secrets == nil {
		return
	}
	rows, err := e.db.ListScheduledScans()
	if err != nil {
		_ = e.Emit("scheduler_error", "list schedules for secret migration: "+err.Error(), nil)
		return
	}
	for _, row := range rows {
		if strings.TrimSpace(row.ConfigSecret) != "" {
			continue
		}
		raw := strings.TrimSpace(row.ConfigJSON)
		if raw == "" || raw == "{}" || raw == "null" {
			continue
		}
		var cfg config.ScanConfig
		if err := json.Unmarshal([]byte(raw), &cfg); err != nil {
			continue
		}
		redacted, err := json.Marshal(cfg.RedactedForStorage())
		if err != nil {
			continue
		}
		ref, err := e.platform.secrets.Put("scheduled-scan:"+row.ID, []byte(raw))
		if err != nil {
			_ = e.Emit("scheduler_error", "encrypt legacy schedule config: "+err.Error(), map[string]interface{}{"schedule_id": row.ID})
			continue
		}
		if err := e.db.UpdateScheduledScanConfig(row.ID, string(redacted), secrets.MarshalRef(ref)); err != nil {
			_ = e.Emit("scheduler_error", "persist encrypted schedule config: "+err.Error(), map[string]interface{}{"schedule_id": row.ID})
		}
	}
}

func (e *Engine) bootstrapPlatform(cfg config.ScanConfig, scanScope *scope.Engine) error {
	dataDir, _ := storage.DataDir()
	e.initPlatformWithConfig(dataDir, cfg)
	e.resetPlatformWorkers()
	if e.platform.auth != nil {
		if err := e.platform.auth.PersistProfiles(cfg.ScanID, cfg); err != nil {
			_ = e.Emit("log", "auth profile persistence failed: "+err.Error(), map[string]interface{}{"scan_id": cfg.ScanID})
		}
	}
	if cfg.EnableBrowserWorkerPool {
		e.platform.browserPool = browserpool.NewPool(e.db, cfg.BrowserWorkerPoolSize)
		e.platform.browserPool.Start(e.platform.platCtx)
	}
	if cfg.EnableProxyInterceptMode {
		e.platform.proxy = proxy.NewInterceptServer(e.db, scanScope, "proxy-"+cfg.ScanID)
		if err := e.platform.proxy.Start("127.0.0.1:0"); err != nil {
			_ = e.Emit("proxy_intercept_unavailable", "proxy intercept listener could not start",
				map[string]interface{}{"scan_id": cfg.ScanID, "error": err.Error()})
		}
	}
	if cfg.EnableRuntimeSensor {
		token := os.Getenv(cfg.RuntimeSensorTokenEnv)
		if token == "" {
			var err error
			token, err = sensor.GenerateToken()
			if err != nil {
				_ = e.Emit("runtime_sensor_unavailable", "runtime sensor token generation failed",
					map[string]interface{}{"scan_id": cfg.ScanID, "error": err.Error()})
				return nil
			}
		}
		collector := sensor.NewCollector(token, e.db)
		server, err := sensor.StartServer(cfg.RuntimeSensorListenAddr, collector)
		if err != nil {
			_ = e.Emit("runtime_sensor_unavailable", "runtime sensor collector could not start; sensorless DAST continues",
				map[string]interface{}{"scan_id": cfg.ScanID, "error": fmt.Errorf("start runtime sensor collector: %w", err).Error()})
			return nil
		}
		e.platform.sensor = collector
		e.platform.sensorServer = server
		_ = e.Emit("runtime_sensor_started", "runtime sensor collector listening",
			map[string]interface{}{"scan_id": cfg.ScanID, "listen_addr": server.Addr()})
	}
	return nil
}

func (e *Engine) resetPlatformWorkers() {
	if e.platform == nil {
		return
	}
	if e.platform.browserPool != nil {
		e.platform.browserPool.Stop()
		e.platform.browserPool = nil
	}
	if e.platform.proxy != nil {
		e.platform.proxy.Stop()
		e.platform.proxy = nil
	}
	if e.platform.sensorServer != nil {
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		_ = e.platform.sensorServer.Close(ctx)
		cancel()
		e.platform.sensorServer = nil
		e.platform.sensor = nil
	}
}

func (e *Engine) shutdownPlatform() {
	if e.platform == nil {
		return
	}
	if e.platform.loginCapture != nil {
		e.platform.loginCapture.StopAll()
	}
	e.resetPlatformWorkers()
	if e.platform.scheduler != nil {
		e.platform.scheduler.Stop()
	}
	if e.platform.platCancel != nil {
		e.platform.platCancel()
	}
}

func (e *Engine) checkpointPhase(scanID, phase string, completed []string, status map[string]string) {
	if !e.session.Config.EnableScanResume || e.platform == nil {
		return
	}
	cfgJSON, marshalErr := json.Marshal(e.session.Config.RedactedForStorage())
	if marshalErr != nil {
		_ = e.Emit("checkpoint_save_error", marshalErr.Error(), map[string]interface{}{"scan_id": scanID, "phase": phase})
		return
	}
	if err := e.platform.checkpoint.Save(scanID, checkpoint.State{
		Phase: phase, Completed: completed, PhaseStatus: status,
		CrawlQueue:  e.reqQueue.Snapshot(),
		ModuleState: map[string]interface{}{"phase": phase},
		Config:      cfgJSON,
	}); err != nil {
		_ = e.Emit("checkpoint_save_error", err.Error(), map[string]interface{}{"scan_id": scanID, "phase": phase})
	}
}

func (e *Engine) finalizePlatform(scanID string) {
	if e.platform == nil {
		return
	}
	if e.session.Config.EnableFindingCorrelation {
		if groups, err := e.platform.correlation.Run(scanID); err == nil && len(groups) > 0 {
			chains := 0
			for _, g := range groups {
				if g.ChainType != "" {
					chains++
				}
			}
			_ = e.Emit("correlation_summary", "Finding correlation and chaining completed", map[string]interface{}{
				"scan_id": scanID,
				"groups":  len(groups),
				"chains":  chains,
			})
		}
	}
	if e.session.Config.EnableHealthMonitoring {
		oastStatus := "disabled"
		if e.oast != nil {
			oastStatus = "listening"
		}
		if _, err := e.platform.health.Capture(scanID, nil, oastStatus, map[string]int{"crawl": e.reqQueue.Len()}); err != nil {
			_ = e.Emit("health_capture_error", err.Error(), map[string]interface{}{"scan_id": scanID})
		}
	}
}

type workspaceDBAdapter struct {
	db *storage.DB
}

func (a *workspaceDBAdapter) SaveWorkspace(id, name, raw string) error {
	return a.db.SaveWorkspace(id, name, raw)
}
func (a *workspaceDBAdapter) ListWorkspaces() ([]workspace.Workspace, error) {
	rows, err := a.db.Conn().Query(`SELECT workspace_json FROM workspaces ORDER BY created_at, id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []workspace.Workspace
	for rows.Next() {
		var raw string
		if err := rows.Scan(&raw); err != nil {
			return nil, err
		}
		var item workspace.Workspace
		if err := json.Unmarshal([]byte(raw), &item); err != nil {
			return nil, fmt.Errorf("decode workspace: %w", err)
		}
		out = append(out, item)
	}
	return out, rows.Err()
}
func (a *workspaceDBAdapter) SaveMember(workspaceID, raw string) error {
	return a.db.SaveWorkspaceMember(workspaceID, raw)
}
func (a *workspaceDBAdapter) ListMembers(workspaceID string) ([]workspace.Member, error) {
	raws, err := a.db.ListWorkspaceMembers(workspaceID)
	if err != nil {
		return nil, err
	}
	var out []workspace.Member
	for _, raw := range raws {
		var m workspace.Member
		_ = json.Unmarshal([]byte(raw), &m)
		out = append(out, m)
	}
	return out, nil
}
func (a *workspaceDBAdapter) SaveAudit(workspaceID, action, actor, details string) error {
	return a.db.SaveWorkspaceAudit(workspaceID, action, actor, details)
}
func (a *workspaceDBAdapter) CheckPermission(workspaceID, email, perm string) bool {
	return a.db.WorkspacePermissionAllowed(workspaceID, email, perm)
}
