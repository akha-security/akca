package modules

import (
	"context"
	"fmt"
	"sync"
	"sync/atomic"
)

func (r *Runner) RunGroupD(ctx context.Context, targets []ScanTarget) ([]ModuleFinding, error) {
	_ = r.emit("vuln_modules_d_started", "Configuration & exposure scanning started", map[string]interface{}{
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
					_ = r.emit("log", fmt.Sprintf("RunGroupD worker recovered from panic: %v", rec), map[string]interface{}{"scan_id": r.scanID})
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
							_ = r.emit("log", fmt.Sprintf("RunGroupD target %s recovered from panic: %v", target.EndpointURL, rec), map[string]interface{}{"scan_id": r.scanID})
						}
					}()
					var localFindings []ModuleFinding
					if canRun("security_headers") {
						localFindings = append(localFindings, r.runSecurityHeaders(ctx, target)...)
					}
					if canRun("cookie_security") {
						localFindings = append(localFindings, r.runCookieSecurity(ctx, target)...)
					}
					if canRun("tls_misconfig") && r.endpointModuleOnce("tls_misconfig", target) {
						localFindings = append(localFindings, r.runTLSMisconfig(ctx, target)...)
					}
					if canRun("vulnerable_components") {
						localFindings = append(localFindings, r.runVulnerableComponents(ctx, target)...)
					}
					if canRun("php2shell") {
						localFindings = append(localFindings, r.runPHP2Shell(ctx, target)...)
					}
					if canRun("sensitive_data") {
						localFindings = append(localFindings, r.runSensitiveData(ctx, target)...)
					}
					if canRun("secret_exposure") && r.contentModuleOnce("secret_exposure", target) {
						localFindings = append(localFindings, r.runSecretExposure(ctx, target)...)
					}
					if canRun("cicd_exposure") && r.endpointModuleOnce("cicd_exposure", target) {
						localFindings = append(localFindings, r.runCICDExposure(ctx, target)...)
					}
					if canRun("git_recovery") && r.endpointModuleOnce("git_recovery", target) {
						localFindings = append(localFindings, r.runGitDeepRecovery(ctx, target)...)
					}
					if canRun("source_code_disclosure") {
						localFindings = append(localFindings, r.runSourceCodeDisclosure(ctx, target)...)
					}
					if canRun("graphql") {
						localFindings = append(localFindings, r.runGraphQL(ctx, target)...)
					}
					if canRun("script_source") {
						localFindings = append(localFindings, r.runScriptSource(ctx, target)...)
					}
					if canRun("websocket") {
						localFindings = append(localFindings, r.runWebSocket(ctx, target)...)
					}
					if canRun("cloud_storage") && r.endpointModuleOnce("cloud_storage", target) {
						localFindings = append(localFindings, r.runCloudStorage(ctx, target)...)
					}
					if canRun("cloud_posture") && r.endpointModuleOnce("cloud_posture", target) {
						localFindings = append(localFindings, r.runCloudPosture(ctx, target)...)
					}
					if canRun("client_ssti") {
						localFindings = append(localFindings, r.runClientSSTI(ctx, target)...)
					}
					if canRun("smuggling") && r.endpointModuleOnce("smuggling", target) {
						localFindings = append(localFindings, r.runSmuggling(ctx, target)...)
					}
					if canRun("prototype_pollution") {
						localFindings = append(localFindings, r.runPrototypePollution(ctx, target)...)
					}
					if canRun("insecure_deserialization") {
						localFindings = append(localFindings, r.runInsecureDeserialization(ctx, target)...)
					}
					if canRun("ldap_xpath_injection") {
						localFindings = append(localFindings, r.runLDAPXPathInjection(ctx, target)...)
					}
					if canRun("crlf") {
						localFindings = append(localFindings, r.runCRLF(ctx, target)...)
					}
					if canRun("debug_admin") {
						localFindings = append(localFindings, r.runDebugAdmin(ctx, target)...)
					}
					if canRun("actuator") && r.endpointModuleOnce("actuator", target) {
						localFindings = append(localFindings, r.runSpringActuator(ctx, target)...)
					}
					if canRun("cloud_takeover") && r.endpointModuleOnce("cloud_takeover", target) {
						localFindings = append(localFindings, r.runCloudTakeover(ctx, target)...)
					}
					if canRun("business_logic") {
						localFindings = append(localFindings, r.runBusinessLogic(ctx, target)...)
					}
					if canRun("race_condition") {
						localFindings = append(localFindings, r.runRaceCondition(ctx, target)...)
					}
					if canRun("api_versioning") && r.endpointModuleOnce("api_versioning", target) {
						localFindings = append(localFindings, r.runAPIVersioning(ctx, target)...)
					}
					if canRun("known_cve") {
						localFindings = append(localFindings, r.runKnownCVE(ctx, target)...)
					}
					if canRun("http_methods") && r.endpointModuleOnce("http_methods", target) {
						localFindings = append(localFindings, r.runHTTPMethods(ctx, target)...)
					}
					if canRun("host_poisoning") && r.endpointModuleOnce("host_poisoning", target) {
						localFindings = append(localFindings, r.runHostPoisoning(ctx, target)...)
					}
					if canRun("devops_exposure") && r.endpointModuleOnce("devops_exposure", target) {
						localFindings = append(localFindings, r.runDevOpsExposure(ctx, target)...)
					}
					if canRun("backup_archives") && r.endpointModuleOnce("backup_archives", target) {
						localFindings = append(localFindings, r.runBackupArchives(ctx, target)...)
					}
					if canRun("ldap") {
						localFindings = append(localFindings, r.runLDAPInjection(ctx, target)...)
					}
					if canRun("xpath") {
						localFindings = append(localFindings, r.runXPathInjection(ctx, target)...)
					}
					if canRun("dom_taint") && r.contentModuleOnce("dom_taint", target) {
						localFindings = append(localFindings, r.runDOMTaint(ctx, target)...)
					}
					if canRun("saml_security") && r.endpointModuleOnce("saml_security", target) {
						localFindings = append(localFindings, r.runSAMLSecurity(ctx, target)...)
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

	r.releaseUnusedCategoryBudget("client_exposure")
	totalTargets := len(targets)
	tested := int(testedCount.Load())
	skipped := int(skippedBudgetCount.Load())
	coveragePct := 100.0
	if totalTargets > 0 {
		coveragePct = float64(tested) / float64(totalTargets) * 100.0
	}
	_ = r.emit("vuln_modules_d_finished", "Configuration & exposure scanning finished", map[string]interface{}{
		"scan_id": r.scanID, "findings": len(findings),
		"targets_tested": tested, "targets_total": totalTargets,
		"coverage_percentage": fmt.Sprintf("%.1f%%", coveragePct),
	})
	if skipped > 0 {
		r.emitOnce("group_budget_starved:group_d", "coverage_gap",
			fmt.Sprintf("Configuration & exposure scan group was budget-starved: tested %d of %d targets (%.1f%% coverage)", tested, totalTargets, coveragePct),
			map[string]interface{}{
				"scan_id": r.scanID, "group": "group_d",
				"targets_tested": tested, "targets_total": totalTargets,
				"coverage_pct": coveragePct,
			},
		)
	}
	return findings, nil
}

func (r *Runner) RunGroupDFromDB(ctx context.Context, limit int) ([]ModuleFinding, error) {
	targets, err := r.LoadTargetsWithEndpointsFromDB(limit)
	if err != nil {
		return nil, err
	}
	return r.RunGroupD(ctx, targets)
}
