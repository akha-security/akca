package app

import (
	"context"
	"errors"
	"time"

	"github.com/akha-security/akca/engine/internal/bypass403"
	"github.com/akha-security/akca/engine/internal/httpclient"
)

func (e *Engine) runBypass403Phase(ctx context.Context) error {
	_, err := e.runBypass403PhaseWithCount(ctx)
	return err
}

func (e *Engine) runBypass403PhaseWithCount(ctx context.Context) (unlocked int, phaseErr error) {
	ctx = httpclient.WithBackgroundDiscovery(ctx)
	if !e.session.Config.Enable403BypassChecks || e.queue403 == nil {
		return 0, nil
	}
	e.session.SetPhase("auth_bypass")
	_ = e.Emit("phase_started", "auth bypass", map[string]interface{}{"phase": "auth_bypass"})
	defer func() {
		status := "completed"
		var reason string
		if phaseErr != nil {
			status, reason = "partial", phaseErr.Error()
		}
		_ = e.Emit("phase_finished", "auth bypass", map[string]interface{}{
			"phase": "auth_bypass", "queue_403": e.queue403.Metrics(), "unlocked": unlocked, "status": status, "reason": reason,
		})
	}()

	workers := 2
	if e.session.Config.MaxConcurrency > 0 && e.session.Config.MaxConcurrency < workers {
		workers = e.session.Config.MaxConcurrency
	}
	phaseCtx, cancel := context.WithTimeout(ctx, 3*time.Minute)
	defer cancel()
	for _, base := range uniqueFuzzBases(e.session.Config.Targets) {
		if e.client.HostUnderPressure(base) {
			_ = e.client.RecoverHost(phaseCtx, base)
		}
	}
	if err := phaseCtx.Err(); err != nil {
		return 0, err
	}
	be := bypass403.NewEngine(e.session.ID, e.client, e.scope, e.db, e.queue403, e.Emit, workers)
	if err := be.Run(phaseCtx); err != nil {
		return be.UnlockedCount(), err
	}
	if errors.Is(phaseCtx.Err(), context.DeadlineExceeded) {
		_ = e.Emit("bypass403_budget_exhausted", "auth bypass phase time budget exhausted", map[string]interface{}{
			"phase": "auth_bypass", "timeout_sec": 180, "queue_403": e.queue403.Metrics(),
		})
	}
	return be.UnlockedCount(), phaseCtx.Err()
}

// runClosedLoopDeepening feeds endpoints unlocked by late discovery back into
// incremental reflection and follow-up scanning without re-testing completed targets.
func (e *Engine) runClosedLoopDeepening(ctx context.Context, unlockedCount int) {
	if unlockedCount <= 0 || ctx.Err() != nil {
		return
	}
	_ = e.Emit("closed_loop_deepening_started", "deepening scan on newly unlocked endpoints", map[string]interface{}{
		"scan_id": e.session.ID, "unlocked_endpoints": unlockedCount,
	})
	_ = e.runReflectionPayloadStage(ctx, true)
	if ctx.Err() == nil {
		_ = e.runVulnModulesStage(ctx, "followup")
	}
	_ = e.Emit("closed_loop_deepening_finished", "closed-loop deepening complete", map[string]interface{}{
		"scan_id": e.session.ID, "unlocked_endpoints": unlockedCount,
	})
}
