package modules

import (
	"context"
	"fmt"
	"sync"
	"sync/atomic"
)

func (r *Runner) RunGroupC(ctx context.Context, targets []ScanTarget) ([]ModuleFinding, error) {
	_ = r.emit("vuln_modules_c_started", "Authentication & API security scanning started", map[string]interface{}{
		"scan_id": r.scanID, "targets": len(targets),
	})

	workers := r.cfg.PerHostConcurrency
	if workers <= 0 {
		workers = 8
	}
	if workers > len(targets) {
		workers = len(targets)
	}

	var mu sync.Mutex
	var findings []ModuleFinding
	var testedCount atomic.Int64
	var skippedBudgetCount atomic.Int64

	targetCh := make(chan ScanTarget, moduleQueueCapacity(workers, len(targets)))

	var wg sync.WaitGroup
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			defer func() {
				if rec := recover(); rec != nil {
					_ = r.emit("log", fmt.Sprintf("RunGroupC worker recovered from panic: %v", rec), map[string]interface{}{"scan_id": r.scanID})
				}
			}()
			for target := range targetCh {
				if ctx.Err() != nil {
					return
				}
				if !r.scope.IsInScope(target.EndpointURL) {
					continue
				}
				ranAny := false
				budgetBlocked := false
				canRun := func(mod string) bool {
					if !r.cfg.AllowsModule(mod) {
						return false
					}
					if !r.canModuleProbe(mod) {
						budgetBlocked = true
						return false
					}
					ranAny = true
					return true
				}
				func() {
					defer func() {
						if rec := recover(); rec != nil {
							_ = r.emit("log", fmt.Sprintf("RunGroupC target %s recovered from panic: %v", target.EndpointURL, rec), map[string]interface{}{"scan_id": r.scanID})
						}
					}()
					var localFindings []ModuleFinding
					if canRun("cors") && r.endpointModuleOnce("cors", target) {
						localFindings = append(localFindings, r.runCORS(ctx, target)...)
					}
					if canRun("jwt") {
						localFindings = append(localFindings, r.runJWT(ctx, target)...)
					}
					if canRun("oauth") {
						localFindings = append(localFindings, r.runOAuth(ctx, target)...)
					}
					if canRun("cache_poisoning") {
						localFindings = append(localFindings, r.runCachePoisoning(ctx, target)...)
					}
					if canRun("cache_deception") && r.endpointModuleOnce("cache_deception", target) {
						localFindings = append(localFindings, r.runCacheDeception(ctx, target)...)
					}
					if canRun("mass_assignment") && r.endpointModuleOnce("mass_assignment", target) {
						localFindings = append(localFindings, r.runMassAssignment(ctx, target)...)
					}
					if canRun("api_exposure") {
						localFindings = append(localFindings, r.runAPIExposure(ctx, target)...)
					}
					if canRun("rate_limit") {
						localFindings = append(localFindings, r.runRateLimit(ctx, target)...)
					}
					if canRun("account_enum") {
						localFindings = append(localFindings, r.runAccountEnum(ctx, target)...)
					}
					if canRun("hpp") {
						localFindings = append(localFindings, r.runHPP(ctx, target)...)
					}
					if canRun("broken_auth") && r.endpointModuleOnce("broken_auth", target) {
						localFindings = append(localFindings, r.runBrokenAuth(ctx, target)...)
					}
					if canRun("crlf") {
						localFindings = append(localFindings, r.runCRLF(ctx, target)...)
					}
					if canRun("xpath") {
						localFindings = append(localFindings, r.runXPathInjection(ctx, target)...)
					}
					if canRun("ldap") {
						localFindings = append(localFindings, r.runLDAPInjection(ctx, target)...)
					}
					if canRun("graphql") {
						localFindings = append(localFindings, r.runGraphQL(ctx, target)...)
					}
					if canRun("websocket") {
						localFindings = append(localFindings, r.runWebSocket(ctx, target)...)
					}
					if canRun("business_logic") {
						localFindings = append(localFindings, r.runBusinessLogic(ctx, target)...)
					}
					if canRun("race_condition") {
						localFindings = append(localFindings, r.runRaceCondition(ctx, target)...)
					}
					if canRun("smuggling") {
						localFindings = append(localFindings, r.runSmuggling(ctx, target)...)
					}

					if len(localFindings) > 0 {
						mu.Lock()
						findings = append(findings, localFindings...)
						mu.Unlock()
					}
				}()
				if !ranAny && budgetBlocked {
					skippedBudgetCount.Add(1)
				} else {
					testedCount.Add(1)
				}
			}
		}()
	}
	feedModuleTargets(ctx, targetCh, targets)
	wg.Wait()

	r.releaseUnusedCategoryBudget("logic_auth")
	totalTargets := len(targets)
	tested := int(testedCount.Load())
	skipped := int(skippedBudgetCount.Load())
	coveragePct := 100.0
	if totalTargets > 0 {
		coveragePct = float64(tested) / float64(totalTargets) * 100.0
	}
	_ = r.emit("vuln_modules_c_finished", "Authentication & API security scanning finished", map[string]interface{}{
		"scan_id": r.scanID, "findings": len(findings),
		"targets_tested": tested, "targets_total": totalTargets,
		"coverage_percentage": fmt.Sprintf("%.1f%%", coveragePct),
	})
	if skipped > 0 {
		r.emitOnce("group_budget_starved:group_c", "coverage_gap",
			fmt.Sprintf("Authentication & API scan group was budget-starved: tested %d of %d targets (%.1f%% coverage)", tested, totalTargets, coveragePct),
			map[string]interface{}{
				"scan_id": r.scanID, "group": "group_c",
				"targets_tested": tested, "targets_total": totalTargets,
				"coverage_pct": coveragePct,
			},
		)
	}
	return findings, nil
}

func (r *Runner) RunGroupCFromDB(ctx context.Context, limit int) ([]ModuleFinding, error) {
	targets, err := r.LoadTargetsWithEndpointsFromDB(limit)
	if err != nil {
		return nil, err
	}
	return r.RunGroupC(ctx, targets)
}
