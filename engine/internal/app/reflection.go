package app

import (
	"context"

	"github.com/akha-security/akca/engine/internal/httpclient"
	"github.com/akha-security/akca/engine/internal/payloadgen"
	"github.com/akha-security/akca/engine/internal/reflection"
)

func (e *Engine) runReflectionPayloadPhase(ctx context.Context) error {
	return e.runReflectionPayloadStage(ctx, false)
}

func (e *Engine) runReflectionPayloadStage(ctx context.Context, extended bool) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	phase := "reflection"
	if extended {
		phase = "reflection_extended"
	}
	e.session.SetPhase(phase)
	_ = e.Emit("phase_started", "reflection and payload generation", map[string]interface{}{"phase": phase})

	ra := reflection.NewAnalyzer(e.session.ID, e.client, e.scope, e.db, e.Emit)
	ra.SetIncremental(extended)
	ra.SetForcedActiveURLs(e.session.Config.ForceActiveScanURLs)
	if e.session.Config.MaxConcurrency > 0 {
		ra.SetConcurrency(e.session.Config.MaxConcurrency)
	}
	limit := e.session.Config.ReflectionProfileLimit()
	if e.session.Config.RequestBudget > 0 {
		remaining := e.session.Config.RequestBudget
		if e.client != nil {
			if rem := e.client.RemainingBudget(); rem > 0 || e.client.NetworkAttempts() > 0 {
				remaining = rem
			}
		}
		paramBudget := remaining / 12
		if paramBudget < 1 && remaining > 0 {
			paramBudget = 1
		}
		if paramBudget > 0 && (limit <= 0 || paramBudget < limit) {
			limit = paramBudget
		}
	}
	ra.SetMaxParams(limit)
	activeCtx := httpclient.WithActiveScan(ctx)
	profiles, err := ra.Run(activeCtx, limit)
	if err != nil {
		return err
	}
	if err := ctx.Err(); err != nil {
		return err
	}

	pg := payloadgen.NewGenerator(e.session.ID, e.db, e.session.Config, e.Emit)
	if _, err := pg.Run(ctx, profiles); err != nil {
		return err
	}
	if err := ctx.Err(); err != nil {
		return err
	}

	_ = e.Emit("phase_finished", "reflection and payload generation", map[string]interface{}{
		"phase": phase, "profiles": len(profiles),
	})
	return ctx.Err()
}
