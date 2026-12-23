package modules

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"

	"github.com/akha-security/akca/engine/internal/httpclient"
)

var ErrModuleCoverageIncomplete = errors.New("module coverage incomplete")

// A completed assessment can still lack the evidence needed for a conclusion.
var ErrModuleAssessmentInconclusive = errors.New("module assessment inconclusive")

func moduleCoverageMessage(module string, failed, exhausted, unfinished int) string {
	parts := make([]string, 0, 3)
	if failed > 0 {
		parts = append(parts, fmt.Sprintf("%d failed target(s)", failed))
	}
	if exhausted > 0 {
		parts = append(parts, fmt.Sprintf("%d budget-limited target(s)", exhausted))
	}
	if unfinished > 0 {
		parts = append(parts, fmt.Sprintf("%d unfinished target(s)", unfinished))
	}
	message := fmt.Sprintf("Module %s coverage incomplete: %s", module, strings.Join(parts, ", "))
	if failed > 0 && exhausted == 0 {
		message += "; request budget was not the cause"
	}
	return message
}

// classifyTargetRun keeps per-request failures from masking useful work that
// completed on the same target. Active modules commonly try several payload
// variants; a rejected or failed variant is diagnostic, but it must not turn a
// target with a usable response (or a finding) into a module-wide failure.
func classifyTargetRun(state *targetRun, panicked bool, findingCount int, ctxErr error) (status, reason string) {
	if state == nil {
		return "incomplete", "target was not processed"
	}
	state.mu.Lock()
	reason = state.skip
	state.mu.Unlock()

	switch {
	case state.deferred.Load():
		return "incomplete", "active tests deferred after WAF/rate-limit response"
	case state.budgetExhausted.Load():
		return "incomplete", reason
	case state.interrupted.Load() || state.pendingTiming.Load() > 0:
		reason = "verification did not finish"
		if ctxErr != nil {
			reason = ctxErr.Error()
		}
		return "incomplete", reason
	case panicked:
		return "error", reason
	case state.failures.Load() > 0 && reason != "" && findingCount == 0:
		return "error", reason
	case state.inconclusive.Load():
		return "inconclusive", reason
	case findingCount > 0:
		return "completed", reason
	case state.blockedResponse.Load() && !state.usableResponse.Load():
		if reason == "" {
			reason = "only authentication, WAF, rate-limit or gateway rejection responses were observed"
		}
		return "blocked", reason
	case state.failures.Load() > 0 && !state.usableResponse.Load() && !state.evidence.Load():
		return "error", reason
	case reason == "" && state.evidence.Load():
		return "completed", reason
	default:
		return "skipped", reason
	}
}

func (r *Runner) RunModuleFromDB(ctx context.Context, module string, limit int) ([]ModuleFinding, error) {
	targets, err := r.LoadTargetsWithEndpointsFromDB(limit)
	if err != nil {
		return nil, err
	}
	if module == "sqli" {
		targets = r.sqliHeaderTargets(targets)
	}
	if module == "tenant_isolation" || module == "idor" || module == "bfla" {
		r.PrepareAuthMatrix(ctx, targets)
		if module == "idor" || module == "tenant_isolation" {
			targets = r.AuthMatrixTargets(targets)
		}
	}
	return r.RunModule(ctx, module, targets)
}

func (r *Runner) RunModule(ctx context.Context, module string, targets []ScanTarget) ([]ModuleFinding, error) {
	ctx = httpclient.WithActiveScan(ctx)
	if !r.cfg.AllowsModule(module) {
		r.setModuleStatus(module, "skipped")
		return nil, nil
	}
	if module == "php2shell" && r.cfg.PHP2ShellActive {
		if err := r.cfg.ValidatePHP2ShellOptions(); err != nil {
			r.setModuleStatus(module, "failed")
			return nil, err
		}
		if r.cfg.OnlyPHP2Shell() {
			labURL, _ := r.cfg.PHP2ShellLabURL()
			targets = []ScanTarget{{EndpointURL: labURL, Method: "GET"}}
		} else {
			targets = r.php2ShellFullScanTargets(targets)
		}
	} else if module == "php2shell" && !r.cfg.OnlyPHP2Shell() {
		// Discovery can contain thousands of routes and adopted subdomains.
		// This origin-level assessment needs only one root/index response per
		// explicitly configured target, never one assessment per discovered URL.
		targets = r.php2ShellFullScanTargets(targets)
	}
	if len(targets) > 6 {
		var collapsed int
		targets, collapsed = ClusterRouteTargets(module, targets, 3)
		if collapsed > 0 && r.emit != nil {
			_ = r.emit("route_cluster_deduped",
				fmt.Sprintf("Clustered %d redundant route targets for %s (%d representatives kept)", collapsed, module, len(targets)),
				map[string]interface{}{"scan_id": r.scanID, "module": module, "collapsed": collapsed, "kept": len(targets)})
		}
	}
	allocation := r.allocateModuleBudget(module, targets)
	defer r.finishModuleBudget(module, allocation)
	eligibleWork := make(map[string]struct{})
	eligibleEndpoints := make(map[string]struct{})
	workKeys := make([]string, len(targets))
	for i, target := range targets {
		if r.budgetEligible(module, target) {
			key := budgetWorkKey(module, target)
			workKeys[i] = key
			eligibleWork[key] = struct{}{}
			eligibleEndpoints[targetSurfaceKey(target.EndpointURL, target.Method)] = struct{}{}
		}
	}
	eligible := len(eligibleWork)
	planData := map[string]interface{}{"scan_id": r.scanID, "module": module, "targets": len(targets), "targets_eligible": eligible, "budget_mode": "unlimited"}
	planData["endpoints_eligible"] = len(eligibleEndpoints)
	planData["assurance_profile"] = AssuranceProfile(module)
	if allocation != nil {
		planData["budget_mode"] = "adaptive"
		planData["requests_allocated"] = allocation.allocated
	}
	_ = r.emit("module_budget_planned", module+" request allocation", planData)
	_ = r.emit("vuln_module_started", module+" scanning started", planData)

	workers := r.cfg.PerHostConcurrency
	if workers <= 0 {
		workers = 8
	}
	if module == "php2shell" && r.cfg.PHP2ShellActive {
		// Keep memory pressure probes serial across configured origins.
		workers = 1
	}
	workers = min(workers, len(targets))
	type result struct {
		state    *targetRun
		findings []ModuleFinding
		panicked bool
	}
	results := make([]result, len(targets))
	errorsBefore := r.executionErrors.Load()
	jobs := make(chan int, moduleQueueCapacity(workers, len(targets)))
	var wg sync.WaitGroup
	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := range jobs {
				target := targets[i]
				state := &targetRun{managed: true}
				results[i].state = state
				if workKeys[i] == "" {
					_, reason := r.shouldRunModule(module, target)
					if reason == "" {
						reason = "no applicable in-scope mutation surface"
					}
					state.skipped(reason)
					continue
				}
				if ctx.Err() != nil {
					state.interrupted.Store(true)
					return
				}
				if allocation != nil {
					state.reserve = func() error { return allocation.reserve(i) }
				}
				target.coverage = state
				func() {
					defer func() {
						if ctx.Err() != nil {
							state.interrupted.Store(true)
						}
					}()
					if allocation != nil {
						defer allocation.release(i)
					}
					defer func() {
						if rec := recover(); rec != nil {
							results[i].panicked = true
							r.executionErrors.Add(1)
							_ = r.emit("log", fmt.Sprintf("RunModule(%s) target %s recovered from panic: %v", module, target.EndpointURL, rec), map[string]interface{}{"scan_id": r.scanID})
						}
					}()
					results[i].findings = r.runSingleModule(withTargetRun(ctx, state), module, target)
				}()
			}
		}()
	}
feed:
	for i := range targets {
		select {
		case <-ctx.Done():
			break feed
		case jobs <- i:
		}
	}
	close(jobs)
	wg.Wait()
	var findings []ModuleFinding
	for _, result := range results {
		findings = append(findings, result.findings...)
	}
	// Delayed probes retain their target's allocation and coverage state. Report
	// completion only after those probes have had a chance to finish.
	if module == "sqli" || module == "command_injection" || module == "nosql" {
		findings = append(findings, r.flushDelayedTimingVerifications(ctx)...)
	}
	tested, attempted, skipped, failed, exhausted, unprocessed, blocked := 0, 0, 0, 0, 0, 0, 0
	inconclusive, deferred := 0, 0
	requests, responses, usableResponses := int64(0), int64(0), int64(0)
	authBlocks, rateBlocks, gatewayBlocks := int64(0), int64(0), int64(0)
	timeoutFailures, transportErrors := int64(0), int64(0)
	testedWork := make(map[string]struct{})
	attemptedEndpoints := make(map[string]struct{})
	for i, result := range results {
		state := result.state
		if state == nil {
			state = &targetRun{}
			if workKeys[i] == "" {
				state.skipped("no applicable in-scope mutation surface")
			} else {
				state.interrupted.Store(true)
			}
		}
		if state.requests.Load() > 0 {
			attempted++
			attemptedEndpoints[targetSurfaceKey(targets[i].EndpointURL, targets[i].Method)] = struct{}{}
		}
		requests += state.requests.Load()
		responses += state.responses.Load()
		usableResponses += state.usableResponses.Load()
		authBlocks += state.authBlocks.Load()
		rateBlocks += state.rateBlocks.Load()
		gatewayBlocks += state.gatewayBlocks.Load()
		timeoutFailures += state.timeoutFailures.Load()
		transportErrors += state.transportErrors.Load()
		status, reason := classifyTargetRun(state, result.panicked, len(result.findings), ctx.Err())
		if state.deferred.Load() {
			deferred++
		}
		// This ledger prevents repeated work in the same scan. It does not
		// imply that the target was tested or that the result was conclusive.
		if status == "completed" || status == "inconclusive" || status == "skipped" || status == "blocked" {
			r.markCompletedWork(module, targets[i])
		}
		r.recordTargetAssessment(module, targets[i], status, reason)
		switch status {
		case "completed":
			tested++
			testedWork[workKeys[i]] = struct{}{}
			r.markEndpointTested(targets[i])
		case "blocked":
			blocked++
			skipped++ // Preserve the existing aggregate; expose the blocked subset.
		case "error":
			failed++
		case "incomplete":
			if state.budgetExhausted.Load() {
				exhausted++
			} else {
				unprocessed++
			}
		case "inconclusive":
			inconclusive++
		default:
			skipped++
		}
		target := targets[i]
		_ = r.emit("module_target_finished", module+" target "+status, map[string]interface{}{
			"scan_id": r.scanID, "module": module, "endpoint": target.EndpointURL, "method": target.Method,
			"parameter": target.Parameter, "location": target.Location, "status": status, "reason": reason,
			"requests": state.requests.Load(), "responses": state.responses.Load(), "usable_responses": state.usableResponses.Load(),
			"auth_blocks": state.authBlocks.Load(), "rate_limit_blocks": state.rateBlocks.Load(), "gateway_blocks": state.gatewayBlocks.Load(),
			"timeout_failures": state.timeoutFailures.Load(), "transport_errors": state.transportErrors.Load(), "findings": len(result.findings),
		})
	}
	coverage := 0.0
	if eligible > 0 {
		coverage = float64(len(testedWork)) / float64(eligible) * 100
	}
	data := map[string]interface{}{
		"scan_id": r.scanID, "module": module, "findings": len(findings), "targets_total": len(targets), "targets_eligible": eligible,
		"targets_tested": tested, "targets_attempted": attempted, "targets_skipped": skipped, "targets_failed": failed,
		"targets_budget_exhausted": exhausted, "targets_unprocessed": unprocessed,
		"targets_deferred":     deferred,
		"targets_blocked":      blocked,
		"endpoints_eligible":   len(eligibleEndpoints),
		"endpoints_attempted":  len(attemptedEndpoints),
		"targets_inconclusive": inconclusive,
		"coverage_percentage":  fmt.Sprintf("%.1f%%", coverage), "coverage_pct": coverage,
		"requests_attempted": requests, "responses_received": responses, "usable_responses": usableResponses,
		"auth_blocked_responses": authBlocks, "rate_limited_responses": rateBlocks, "gateway_blocked_responses": gatewayBlocks,
		"timeout_failures": timeoutFailures, "transport_errors": transportErrors,
	}
	var resultErr error
	var reason string
	moduleStatus := "completed"
	switch {
	case ctx.Err() != nil:
		moduleStatus = "partial"
		resultErr = ctx.Err()
		reason = resultErr.Error()
	case failed > 0 || exhausted > 0 || unprocessed > 0:
		moduleStatus = "partial"
		reason = moduleCoverageMessage(module, failed, exhausted, unprocessed)
		if deferred > 0 {
			reason += fmt.Sprintf(" (%d deferred after WAF/rate-limit response)", deferred)
		}
		if timeoutFailures > 0 || transportErrors > 0 {
			reason += fmt.Sprintf(" (%d timeout(s), %d transport error(s))", timeoutFailures, transportErrors)
		}
		resultErr = fmt.Errorf("%w: %s", ErrModuleCoverageIncomplete, reason)
	case r.executionErrors.Load() > errorsBefore:
		moduleStatus = "failed"
		resultErr = fmt.Errorf("module %s completed with execution or persistence errors", module)
		reason = resultErr.Error()
	case inconclusive > 0:
		moduleStatus = "inconclusive"
		reason = fmt.Sprintf("Module %s has %d inconclusive target(s)", module, inconclusive)
		resultErr = fmt.Errorf("%w: %s", ErrModuleAssessmentInconclusive, reason)
	case tested > 0 && blocked > 0:
		moduleStatus = "partial"
		reason = fmt.Sprintf("Module %s tested %d target(s); %d target(s) were blocked", module, tested, blocked)
		resultErr = fmt.Errorf("%w: %s", ErrModuleCoverageIncomplete, reason)
	case tested == 0 && blocked > 0 && len(findings) == 0:
		moduleStatus = "blocked"
		reason = fmt.Sprintf("Module %s received only rejection responses on %d target(s)", module, blocked)
		if rateBlocks+gatewayBlocks > 0 {
			resultErr = fmt.Errorf("%w: %s", ErrModuleCoverageIncomplete, reason)
		}
	case tested == 0 && len(findings) == 0:
		moduleStatus = "skipped"
		if eligible == 0 {
			reason = "no applicable in-scope inputs"
		}
	}
	r.setModuleStatus(module, moduleStatus)
	data["status"] = moduleStatus
	data["reason"] = reason
	for key, value := range summarizeProofCoverage(findings) {
		data[key] = value
	}
	if allocation != nil {
		data["requests_allocated"] = allocation.allocated
		data["requests_used"] = allocation.used
	}
	_ = r.emit("vuln_module_finished", module+" scanning finished", data)
	if moduleStatus == "partial" || moduleStatus == "inconclusive" || errors.Is(resultErr, ErrModuleCoverageIncomplete) {
		_ = r.emit("coverage_gap", reason, data)
	}
	return findings, resultErr
}

func summarizeProofCoverage(findings []ModuleFinding) map[string]interface{} {
	roles := make(map[string]int)
	proofTypes := make(map[string]int)
	payloadFamilies := make(map[string]int)
	verified := 0
	for _, finding := range findings {
		result := finding.Evidence.Verification
		if result.ProofSatisfied && !result.Suppressed {
			verified++
		}
		if result.ProofType != "" {
			proofTypes[string(result.ProofType)]++
		}
		for _, observation := range result.Observations {
			roles[string(observation.Role)]++
		}
		family := strings.TrimSpace(finding.Evidence.Payload.Family)
		if family == "" {
			family = strings.TrimSpace(finding.VulnClass)
		}
		if family != "" {
			payloadFamilies[family]++
		}
	}
	return map[string]interface{}{
		"verified_findings": verified, "proof_types": proofTypes,
		"proof_observation_roles": roles, "finding_payload_families": payloadFamilies,
		"baseline_observations":         roles["native_baseline"] + roles["baseline_replay"],
		"positive_probe_observations":   roles["positive_probe"],
		"positive_replay_observations":  roles["positive_replay"],
		"negative_control_observations": roles["negative_control"],
	}
}

func (r *Runner) runSingleModule(ctx context.Context, module string, target ScanTarget) []ModuleFinding {
	switch module {
	case "xss":
		return r.runXSS(ctx, target)
	case "blind_xss":
		return r.runBlindXSS(ctx, target)
	case "sqli":
		return r.runSQLi(ctx, target)
	case "nosql":
		return r.runNoSQLi(ctx, target)
	case "ssti":
		return r.runSSTI(ctx, target)
	case "command_injection":
		return r.runCommandInjection(ctx, target)
	case "ssrf":
		return r.runSSRF(ctx, target)
	case "xxe":
		return r.runXXE(ctx, target)
	case "lfi":
		return r.runLFI(ctx, target)
	case "file_upload":
		return r.runFileUpload(ctx, target)
	case "idor":
		return r.runIDOR(ctx, target)
	case "bfla":
		return r.runBFLA(ctx, target)
	case "open_redirect":
		return r.runOpenRedirect(ctx, target)
	case "host_header":
		return r.runHostHeader(ctx, target)
	case "second_order":
		return r.runSecondOrder(ctx, target)
	case "cors":
		if !r.endpointModuleOnce("cors", target) {
			return nil
		}
		return r.runCORS(ctx, target)
	case "jwt":
		return r.runJWT(ctx, target)
	case "oauth":
		return r.runOAuth(ctx, target)
	case "cache_poisoning":
		return r.runCachePoisoning(ctx, target)
	case "cache_deception":
		return r.runCacheDeception(ctx, target)
	case "mass_assignment":
		if !r.endpointModuleOnce("mass_assignment", target) {
			return nil
		}
		return r.runMassAssignment(ctx, target)
	case "api_exposure":
		return r.runAPIExposure(ctx, target)
	case "rate_limit":
		return r.runRateLimit(ctx, target)
	case "account_enum":
		return r.runAccountEnum(ctx, target)
	case "hpp":
		return r.runHPP(ctx, target)
	case "broken_auth":
		if !r.endpointModuleOnce("broken_auth", target) {
			return nil
		}
		return r.runBrokenAuth(ctx, target)
	case "improper_auth":
		return r.runImproperAuthentication(ctx, target)
	case "csrf":
		return r.runCSRF(ctx, target)
	case "crlf":
		return r.runCRLF(ctx, target)
	case "xpath":
		return r.runXPathInjection(ctx, target)
	case "ldap":
		return r.runLDAPInjection(ctx, target)
	case "graphql":
		return r.runGraphQL(ctx, target)
	case "websocket":
		return r.runWebSocket(ctx, target)
	case "business_logic":
		return r.runBusinessLogic(ctx, target)
	case "race_condition":
		return r.runRaceCondition(ctx, target)
	case "smuggling":
		if !r.endpointModuleOnce("smuggling", target) {
			return nil
		}
		return r.runSmuggling(ctx, target)
	case "security_headers":
		return r.runSecurityHeaders(ctx, target)
	case "cookie_security":
		return r.runCookieSecurity(ctx, target)
	case "tls_misconfig":
		if !r.endpointModuleOnce("tls_misconfig", target) {
			return nil
		}
		return r.runTLSMisconfig(ctx, target)
	case "vulnerable_components":
		return r.runVulnerableComponents(ctx, target)
	case "php2shell":
		return r.runPHP2Shell(ctx, target)
	case "sensitive_data":
		return r.runSensitiveData(ctx, target)
	case "secret_exposure":
		if !r.contentModuleOnce("secret_exposure", target) {
			return nil
		}
		return r.runSecretExposure(ctx, target)
	case "cicd_exposure":
		if !r.endpointModuleOnce("cicd_exposure", target) {
			return nil
		}
		return r.runCICDExposure(ctx, target)
	case "git_recovery":
		if !r.endpointModuleOnce("git_recovery", target) {
			return nil
		}
		return r.runGitDeepRecovery(ctx, target)
	case "source_code_disclosure":
		if !r.endpointModuleOnce("source_code_disclosure", target) {
			return nil
		}
		return r.runSourceCodeDisclosure(ctx, target)
	case "script_source":
		return r.runScriptSource(ctx, target)
	case "cloud_storage":
		if !r.endpointModuleOnce("cloud_storage", target) {
			return nil
		}
		return r.runCloudStorage(ctx, target)
	case "cloud_posture":
		if !r.endpointModuleOnce("cloud_posture", target) {
			return nil
		}
		return r.runCloudPosture(ctx, target)
	case "client_ssti":
		return r.runClientSSTI(ctx, target)
	case "prototype_pollution":
		return r.runPrototypePollution(ctx, target)
	case "insecure_deserialization":
		return r.runInsecureDeserialization(ctx, target)
	case "ldap_xpath_injection":
		return r.runLDAPXPathInjection(ctx, target)
	case "debug_admin":
		if !r.endpointModuleOnce("debug_admin", target) {
			return nil
		}
		return r.runDebugAdmin(ctx, target)
	case "actuator":
		if !r.endpointModuleOnce("actuator", target) {
			return nil
		}
		return r.runSpringActuator(ctx, target)
	case "cloud_takeover":
		if !r.endpointModuleOnce("cloud_takeover", target) {
			return nil
		}
		return r.runCloudTakeover(ctx, target)
	case "api_versioning":
		return r.runAPIVersioning(ctx, target)
	case "known_cve":
		return r.runKnownCVE(ctx, target)
	case "http_methods":
		if !r.endpointModuleOnce("http_methods", target) {
			return nil
		}
		return r.runHTTPMethods(ctx, target)
	case "host_poisoning":
		if !r.endpointModuleOnce("host_poisoning", target) {
			return nil
		}
		return r.runHostPoisoning(ctx, target)
	case "devops_exposure":
		if !r.endpointModuleOnce("devops_exposure", target) {
			return nil
		}
		return r.runDevOpsExposure(ctx, target)
	case "backup_archives":
		if !r.endpointModuleOnce("backup_archives", target) {
			return nil
		}
		return r.runBackupArchives(ctx, target)
	case "wordpress_fuzz":
		if !r.endpointModuleOnce("wordpress_fuzz", target) {
			return nil
		}
		return r.runWordPressFuzz(ctx, target)
	case "llm_injection":
		return r.runLLMInjection(ctx, target)
	case "route_auth_bypass":
		if !r.endpointModuleOnce("route_auth_bypass", target) {
			return nil
		}
		return r.runRouteAuthBypass(ctx, target)
	case "tenant_isolation":
		return r.runTenantIsolation(ctx, target)
	case "account_recovery":
		if !r.endpointModuleOnce("account_recovery", target) {
			return nil
		}
		return r.runAccountRecovery(ctx, target)
	case "webhook_security":
		if !r.endpointModuleOnce("webhook_security", target) {
			return nil
		}
		return r.runWebhookSecurity(ctx, target)
	case "session_lifecycle":
		if !r.endpointModuleOnce("session_lifecycle", target) {
			return nil
		}
		return r.runSessionLifecycle(ctx, target)
	case "parser_differential":
		return r.runParserDifferential(ctx, target)
	case "dom_taint":
		if !r.contentModuleOnce("dom_taint", target) {
			return nil
		}
		return r.runDOMTaint(ctx, target)
	case "saml_security":
		if !r.endpointModuleOnce("saml_security", target) {
			return nil
		}
		return r.runSAMLSecurity(ctx, target)
	case "nginx_alias":
		if !r.endpointModuleOnce("nginx_alias", target) {
			return nil
		}
		return r.runNginxAlias(ctx, target)
	case "nextjs_bypass":
		if !r.endpointModuleOnce("nextjs_bypass", target) {
			return nil
		}
		return r.runNextJSBypass(ctx, target)
	case "framework_debug":
		if !r.endpointModuleOnce("framework_debug", target) {
			return nil
		}
		return r.runFrameworkDebug(ctx, target)
	case "iis_discovery":
		if !r.endpointModuleOnce("iis_discovery", target) {
			return nil
		}
		return r.runIISDiscovery(ctx, target)
	case "firebase_misconfig":
		if !r.endpointModuleOnce("firebase_misconfig", target) {
			return nil
		}
		return r.runFirebaseMisconfig(ctx, target)
	case "spring_cloud_jolokia":
		if !r.endpointModuleOnce("spring_cloud_jolokia", target) {
			return nil
		}
		return r.runSpringCloudJolokia(ctx, target)
	case "saas_exposure":
		if !r.endpointModuleOnce("saas_exposure", target) {
			return nil
		}
		return r.runSaaSExposure(ctx, target)
	case "cpdos":
		if !r.endpointModuleOnce("cpdos", target) {
			return nil
		}
		return r.runCPDoS(ctx, target)
	case "proxy_path_confusion":
		if !r.endpointModuleOnce("proxy_path_confusion", target) {
			return nil
		}
		return r.runProxyPathConfusion(ctx, target)
	case "ws_cswsh":
		if !r.endpointModuleOnce("ws_cswsh", target) {
			return nil
		}
		return r.runCrossSiteWebSocketHijack(ctx, target)
	case "pdf_injection":
		return r.runPDFInjection(ctx, target)
	case "jsonp_callback":
		return r.runJSONPCallback(ctx, target)
	case "react_rsc_rce":
		if !r.endpointModuleOnce("react_rsc_rce", target) {
			return nil
		}
		return r.runReactRSCRCE(ctx, target)
	case "server_side_js_injection":
		return r.runSSJS(ctx, target)
	case "csti_detection":
		return r.runCSTI(ctx, target)
	case "swagger_exposure":
		if !r.endpointModuleOnce("swagger_exposure", target) {
			return nil
		}
		return r.runSwaggerExposure(ctx, target)
	case "sensitive_file_discovery":
		return r.runSensitiveFiles(ctx, target)
	case "http_smuggling":
		if !r.endpointModuleOnce("http_smuggling", target) {
			return nil
		}
		return r.runHTTPSmuggling(ctx, target)
	case "race_condition_sync":
		return r.runRaceSync(ctx, target)
	case "oauth_flow_audit":
		if !r.endpointModuleOnce("oauth_flow_audit", target) {
			return nil
		}
		return r.runOAuthFlow(ctx, target)
	case "cloud_native_exposure":
		if !r.endpointModuleOnce("cloud_native_exposure", target) {
			return nil
		}
		return r.runCloudNativeExposure(ctx, target)
	case "grpc_scan":
		if !r.endpointModuleOnce("grpc_scan", target) {
			return nil
		}
		return r.runGRPCScan(ctx, target)
	default:
		r.emitSkip(module, target, "unknown module")
		return nil
	}
}
