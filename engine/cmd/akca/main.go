package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"math"
	"os"
	"os/signal"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/akha-security/akca/engine/internal/app"
	"github.com/akha-security/akca/engine/internal/branding"
	"github.com/akha-security/akca/engine/internal/browserpool"
	"github.com/akha-security/akca/engine/internal/config"
	"github.com/akha-security/akca/engine/internal/report"
	"github.com/akha-security/akca/engine/internal/scanapi"
	"github.com/akha-security/akca/engine/internal/session"
	"github.com/akha-security/akca/engine/internal/storage"
)

// ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
//  MAIN — Entry Point
// ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━

func main() {
	os.Exit(runCLI(os.Args[1:]))
}

func runCLI(args []string) (exitCode int) {
	configureTerminalStyle()
	defer func() {
		if recovered := recover(); recovered != nil {
			// Always reset styling before the fallback message. A renderer or
			// dependency panic must result in a clean terminal and non-zero exit,
			// never a raw stack dump in normal operation.
			fmt.Fprint(os.Stderr, ansiReset)
			fmt.Fprintf(os.Stderr, "\nERROR  %s stopped safely after an internal error: %s\n", branding.ProductName, safeTerminalText(fmt.Sprint(recovered)))
			fmt.Fprintln(os.Stderr, "       Run again with --verbose and report the preceding operation if the problem repeats.")
			exitCode = 1
		}
	}()

	if len(args) > 0 {
		switch strings.ToLower(strings.TrimSpace(args[0])) {
		case "scan":
			return runScanCommand(args[1:])
		case "report":
			return runReportCommand(args[1:])
		case "proxy":
			return runProxyCommand(args[1:])
		case "diff":
			return runDiffCommand(args[1:])
		case "history", "list":
			return runHistoryCommand(args[1:])
		case "replay":
			return runReplayCommand(args[1:])
		case "benchmark":
			return runBenchmarkCommand(args[1:])
		case "init":
			return runInitCommand(args[1:])
		case "completion":
			return runCompletionCommand(args[1:])
		case "help":
			printDetailedUsage()
			return 0
		case "version":
			printVersion()
			return 0
		}
	}
	return runScanCommand(args)
}

func runScanCommand(args []string) int {
	var targetURL string
	var proxyURL string
	var insecureTLS bool
	var cookieVal string
	var headers sliceFlag
	var roleBCookie string
	var roleBHeaders sliceFlag
	var adminCookie string
	var adminHeaders sliceFlag
	var apiSpecs sliceFlag
	var forceActiveURLs sliceFlag
	var outputFormat string
	var outputTemplate string
	var outputFilePath string
	var uiListenAddr string
	var noOAST bool
	var oastServer string
	var oastDomain string
	var oastHTTPAddr string
	var oastDNSAddr string
	var oastWait int
	var noFuzzing bool
	var noJS bool
	var wafEvasion bool
	var noWAFEvasion bool
	var wafBypassHeaders bool
	var sstiSandboxBypass bool
	var php2shellActive bool
	var rateLimit float64
	var perHostRate float64
	var concurrency int
	var perHostConcurrency int
	var maxPages int
	var maxEndpoints int
	var maxDepth int
	var crawlerBudget int
	var requestBudget int
	var requestsPerTarget int
	var timeBudget time.Duration
	var memoryLimitMB int
	var includeLinkedAPISubdomains bool
	var showVersion bool
	var showHelp bool
	var showShortHelp bool
	var scanID string
	var scanMode string
	var verbose bool
	var quiet bool
	var redactReport bool
	var noRedactReport bool
	var allowConcurrent bool
	var notifyWebhook string
	var notifyType string
	var notifyMinSeverity string

	fs := flag.NewFlagSet("akca", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	fs.StringVar(&targetURL, "url", "", "")
	fs.StringVar(&targetURL, "u", "", "")
	fs.StringVar(&proxyURL, "proxy", "", "")
	fs.StringVar(&proxyURL, "p", "", "")
	fs.BoolVar(&insecureTLS, "insecure", false, "")
	fs.BoolVar(&insecureTLS, "k", false, "")
	var resumeID string
	fs.StringVar(&resumeID, "resume", "", "")
	fs.StringVar(&resumeID, "r", "", "")
	fs.StringVar(&cookieVal, "cookie", "", "")
	fs.StringVar(&cookieVal, "c", "", "")
	fs.Var(&headers, "header", "")
	fs.Var(&headers, "H", "")
	fs.StringVar(&roleBCookie, "role-b-cookie", "", "")
	fs.Var(&roleBHeaders, "role-b-header", "")
	fs.StringVar(&adminCookie, "admin-cookie", "", "")
	fs.Var(&adminHeaders, "admin-header", "")
	fs.Var(&apiSpecs, "api-spec", "")
	fs.Var(&forceActiveURLs, "force-active-url", "")
	fs.StringVar(&outputFormat, "format", "html", "")
	fs.StringVar(&outputFormat, "f", "html", "")
	fs.StringVar(&outputTemplate, "template", "internal", "")
	fs.StringVar(&outputTemplate, "t", "internal", "")
	fs.StringVar(&outputFilePath, "output", "", "")
	fs.StringVar(&outputFilePath, "o", "", "")
	fs.StringVar(&uiListenAddr, "ui", "", "")
	fs.BoolVar(&redactReport, "redact", false, "")
	fs.BoolVar(&noRedactReport, "no-redact", false, "")
	fs.BoolVar(&allowConcurrent, "allow-concurrent", false, "")
	fs.BoolVar(&noOAST, "no-oast", false, "")
	fs.StringVar(&oastServer, "oast-server", "", "")
	fs.StringVar(&oastDomain, "oast-domain", "", "")
	fs.StringVar(&oastHTTPAddr, "oast-http-addr", "", "")
	fs.StringVar(&oastDNSAddr, "oast-dns-addr", "", "")
	fs.IntVar(&oastWait, "oast-wait", 60, "")
	fs.BoolVar(&noFuzzing, "no-fuzzing", false, "")
	fs.BoolVar(&noJS, "no-js", false, "")
	fs.BoolVar(&wafEvasion, "waf-evasion", false, "")
	fs.BoolVar(&noWAFEvasion, "no-waf-evasion", false, "")
	fs.BoolVar(&wafBypassHeaders, "waf-bypass-headers", false, "")
	fs.BoolVar(&sstiSandboxBypass, "ssti-sandbox-bypass", false, "")
	fs.BoolVar(&php2shellActive, "php2shell-active", false, "")
	fs.IntVar(&maxPages, "max-pages", 0, "")
	fs.IntVar(&maxEndpoints, "max-endpoints", 0, "")
	fs.IntVar(&maxDepth, "max-depth", 0, "")
	fs.IntVar(&crawlerBudget, "crawler-budget", 0, "")
	fs.IntVar(&requestBudget, "request-budget", 0, "")
	fs.IntVar(&requestsPerTarget, "requests-per-target", 0, "")
	fs.DurationVar(&timeBudget, "time-budget", 0, "")
	fs.IntVar(&memoryLimitMB, "memory-limit", 0, "")
	fs.BoolVar(&includeLinkedAPISubdomains, "include-linked-api-subdomains", false, "")
	fs.Float64Var(&rateLimit, "rate-limit", 0, "")
	fs.Float64Var(&perHostRate, "per-host-rate", 0, "")
	fs.IntVar(&concurrency, "concurrency", 0, "")
	fs.IntVar(&perHostConcurrency, "per-host-concurrency", 0, "")
	fs.StringVar(&scanID, "scan-id", "", "")
	fs.BoolVar(&showVersion, "version", false, "")
	fs.BoolVar(&showHelp, "help", false, "")
	fs.BoolVar(&showShortHelp, "h", false, "")
	fs.StringVar(&scanMode, "mode", "full", "")
	fs.StringVar(&scanMode, "m", "full", "")
	fs.BoolVar(&verbose, "verbose", false, "")
	fs.BoolVar(&verbose, "v", false, "")
	fs.BoolVar(&quiet, "quiet", false, "")
	fs.BoolVar(&quiet, "q", false, "")
	fs.StringVar(&notifyWebhook, "notify-webhook", "", "")
	fs.StringVar(&notifyType, "notify-type", "generic", "")
	fs.StringVar(&notifyMinSeverity, "notify-min-severity", "high", "")

	// Parsing errors are rendered below with Neon Pulse semantics. Keeping the
	// FlagSet usage hook silent prevents an unknown flag from dumping the full
	// help screen before the concise error.
	fs.Usage = func() {}
	if err := fs.Parse(args); err != nil {
		printCLIError(err)
		return 2
	}

	if flagWasSet(fs, "mode") || flagWasSet(fs, "m") {
		if _, _, _, err := config.ResolveScanModes(scanMode); err != nil {
			printCLIError(err)
			return 2
		}
	}

	if showVersion {
		printVersion()
		return 0
	}

	if flagWasSet(fs, "help") {
		printDetailedUsage()
		return 0
	}

	if flagWasSet(fs, "h") {
		printShortUsage()
		return 0
	}

	if targetURL == "" && resumeID == "" && fs.NArg() == 0 {
		printShortUsage()
		return 0
	}

	if fs.NArg() > 0 {
		printCLIError(fmt.Errorf("unexpected argument %q; specify the target with -u <url>", fs.Arg(0)))
		return 2
	}
	targetURL = strings.TrimSpace(targetURL)
	resumeID = strings.TrimSpace(resumeID)

	providedSources := 0
	for _, value := range []string{targetURL, resumeID} {
		if value != "" {
			providedSources++
		}
	}
	if providedSources > 1 {
		printCLIError(fmt.Errorf("choose exactly one of --url or --resume"))
		return 2
	}
	if targetURL == "" && resumeID == "" {
		printCLIError(fmt.Errorf("either target URL (-u) or --resume (-r) is required"))
		return 1
	}
	wafEvasionSet := flagWasSet(fs, "waf-evasion")
	noWAFEvasionSet := flagWasSet(fs, "no-waf-evasion")
	if wafEvasionSet && noWAFEvasionSet {
		printCLIError(fmt.Errorf("--waf-evasion and --no-waf-evasion cannot be used together"))
		return 2
	}
	if flagWasSet(fs, "redact") && flagWasSet(fs, "no-redact") {
		printCLIError(fmt.Errorf("--redact and --no-redact cannot be used together"))
		return 2
	}
	if noOAST && strings.TrimSpace(oastServer) != "" {
		printCLIError(fmt.Errorf("--no-oast and --oast-server cannot be used together"))
		return 2
	}
	if resumeID != "" && strings.TrimSpace(scanID) != "" {
		printCLIError(fmt.Errorf("--resume already identifies the scan; remove --scan-id"))
		return 2
	}
	if flagWasSet(fs, "rate-limit") && (rateLimit <= 0 || math.IsNaN(rateLimit) || math.IsInf(rateLimit, 0)) {
		printCLIError(fmt.Errorf("--rate-limit must be greater than zero"))
		return 2
	}
	if flagWasSet(fs, "per-host-rate") && (perHostRate <= 0 || math.IsNaN(perHostRate) || math.IsInf(perHostRate, 0)) {
		printCLIError(fmt.Errorf("--per-host-rate must be greater than zero"))
		return 2
	}
	if flagWasSet(fs, "concurrency") && concurrency <= 0 {
		printCLIError(fmt.Errorf("--concurrency must be greater than zero"))
		return 2
	}
	if flagWasSet(fs, "per-host-concurrency") && perHostConcurrency <= 0 {
		printCLIError(fmt.Errorf("--per-host-concurrency must be greater than zero"))
		return 2
	}
	if flagWasSet(fs, "max-pages") && maxPages < 0 {
		printCLIError(fmt.Errorf("--max-pages cannot be negative"))
		return 2
	}
	if flagWasSet(fs, "max-endpoints") && maxEndpoints < 0 {
		printCLIError(fmt.Errorf("--max-endpoints cannot be negative"))
		return 2
	}
	if flagWasSet(fs, "max-depth") && maxDepth < 0 {
		printCLIError(fmt.Errorf("--max-depth cannot be negative"))
		return 2
	}
	if flagWasSet(fs, "crawler-budget") && crawlerBudget < 0 {
		printCLIError(fmt.Errorf("--crawler-budget cannot be negative"))
		return 2
	}
	if flagWasSet(fs, "request-budget") && requestBudget < 0 {
		printCLIError(fmt.Errorf("--request-budget cannot be negative"))
		return 2
	}
	if flagWasSet(fs, "requests-per-target") && requestsPerTarget < 0 {
		printCLIError(fmt.Errorf("--requests-per-target cannot be negative"))
		return 2
	}
	if flagWasSet(fs, "time-budget") && timeBudget < 0 {
		printCLIError(fmt.Errorf("--time-budget cannot be negative"))
		return 2
	}
	if flagWasSet(fs, "memory-limit") && memoryLimitMB < 0 {
		printCLIError(fmt.Errorf("--memory-limit cannot be negative"))
		return 2
	}
	if oastWait < 0 {
		printCLIError(fmt.Errorf("--oast-wait cannot be negative"))
		return 2
	}
	if verbose && quiet {
		printCLIError(fmt.Errorf("--verbose and --quiet cannot be used together"))
		return 2
	}
	customHeaders, err := parseHeaders(headers)
	if err != nil {
		printCLIError(err)
		return 2
	}

	repFmt, err := normalizeFormat(outputFormat)
	if err != nil {
		printCLIError(err)
		return 2
	}
	repTemplate, err := normalizeTemplate(outputTemplate)
	if err != nil {
		printCLIError(err)
		return 2
	}

	if !quiet {
		if interactiveOutput() {
			printBanner()
		} else {
			printCompactBanner()
		}
	}

	// ── Bootstrap data directory ────────────────────────────────────────
	if _, err := storage.BootstrapDataDir(); err != nil {
		printCLIError(fmt.Errorf("data directory initialization failed: %w", err))
		return 1
	}

	// ── Create engine ───────────────────────────────────────────────────
	cwMode := "normal"
	if verbose {
		cwMode = "verbose"
	} else if quiet {
		cwMode = "quiet"
	}
	cw := NewConsoleWriterMode(cwMode)
	// Kept as a hidden compatibility flag for existing scripts. Concurrent
	// scans are safe by default now that every fresh run receives a unique ID.
	_ = allowConcurrent

	engine, err := app.New(cw)
	if err != nil {
		printCLIError(fmt.Errorf("engine initialization failed: %w", err))
		return 1
	}
	defer engine.Close()

	// ── Build scan config ───────────────────────────────────────────────
	cfg := config.DefaultScanConfig()
	initialTargets := []string{targetURL}
	cfg.Targets = initialTargets
	cfg.ScanID = strings.TrimSpace(scanID)
	if cfg.ScanID == "" && resumeID == "" {
		cfg.ScanID = config.GenerateScanID(cfg.Targets)
	}
	cfg.APIImportFiles = append([]string(nil), apiSpecs...)
	cfg.ForceActiveScanURLs = append([]string(nil), forceActiveURLs...)
	if err := config.ApplyScanModes(&cfg, scanMode); err != nil {
		printCLIError(err)
		return 2
	}
	// Full scans include the bounded PHP2Shell memory-signature assessment on
	// explicitly configured origins. Passive and narrowly scoped module scans
	// remain unaffected; the dedicated mode retains its historical behavior.
	cfg.SetPHP2ShellActive(php2shellActive || cfg.OnlyPHP2Shell() || cfg.SmartScanProfile == "Full Scan")
	cfg.SkipAutoReport = true

	if proxyURL != "" {
		cfg.ProxyURL = strings.TrimSpace(proxyURL)
	}
	cfg.InsecureSkipVerify = insecureTLS
	if cookieVal != "" {
		cfg.SessionCookies = parseCookies(cookieVal)
	}
	if len(customHeaders) > 0 {
		cfg.CustomHeaders = customHeaders
	}
	if err := applyCLIAuthRoles(&cfg, cookieVal, customHeaders, roleBCookie, roleBHeaders, adminCookie, adminHeaders); err != nil {
		printCLIError(err)
		return 2
	}
	cfg.EnableOAST = !noOAST
	if strings.TrimSpace(oastServer) != "" {
		cfg.OASTServerURL = strings.TrimSpace(oastServer)
	}
	if err := applyCLISelfHostedOAST(&cfg, noOAST, oastServer, oastDomain, oastHTTPAddr, oastDNSAddr); err != nil {
		printCLIError(err)
		return 2
	}
	cfg.OASTDrainTimeout = time.Duration(oastWait) * time.Second
	cfg.EnableJSAnalysis = !noJS
	cfg.WAFPayloadMode = wafPayloadModeForFlags(wafEvasion, noWAFEvasion, wafEvasionSet, noWAFEvasionSet)
	if flagWasSet(fs, "waf-bypass-headers") {
		cfg.EnableWAFBypassHeaders = wafBypassHeaders
		cfg.Explicit.EnableWAFBypassHeaders = true
	}
	if flagWasSet(fs, "ssti-sandbox-bypass") {
		cfg.EnableSSTISandboxBypass = sstiSandboxBypass
		cfg.Explicit.EnableSSTISandboxBypass = true
	}
	if noOAST {
		cfg.Explicit.EnableOAST = true
	}
	if noFuzzing {
		cfg.EnableFuzzing = false
		cfg.Explicit.EnableFuzzing = true
	}
	if noJS {
		cfg.Explicit.EnableJSAnalysis = true
	}
	if flagWasSet(fs, "rate-limit") {
		cfg.GlobalRateLimit = rateLimit
		cfg.Explicit.GlobalRateLimit = true
	}
	if flagWasSet(fs, "per-host-rate") {
		cfg.PerHostRateLimit = perHostRate
		cfg.Explicit.PerHostRateLimit = true
	}
	if flagWasSet(fs, "concurrency") {
		cfg.MaxConcurrency = concurrency
		cfg.Explicit.MaxConcurrency = true
	}
	if flagWasSet(fs, "per-host-concurrency") {
		cfg.PerHostConcurrency = perHostConcurrency
		cfg.Explicit.PerHostConcurrency = true
	}
	if flagWasSet(fs, "max-pages") {
		cfg.MaxPages = maxPages
		cfg.Explicit.MaxPages = true
	}
	if flagWasSet(fs, "max-endpoints") {
		cfg.MaxEndpoints = maxEndpoints
		cfg.Explicit.MaxEndpoints = true
	}
	if flagWasSet(fs, "max-depth") {
		cfg.MaxDepth = maxDepth
		cfg.Explicit.MaxDepth = true
	}
	if flagWasSet(fs, "crawler-budget") {
		cfg.CrawlerRequestBudget = crawlerBudget
		cfg.Explicit.CrawlerRequestBudget = true
	}
	if flagWasSet(fs, "request-budget") {
		cfg.RequestBudget = requestBudget
		cfg.Explicit.RequestBudget = true
	}
	if flagWasSet(fs, "requests-per-target") {
		cfg.RequestsPerTarget = requestsPerTarget
		cfg.Explicit.RequestsPerTarget = true
	}
	if flagWasSet(fs, "time-budget") {
		cfg.TimeBudget = timeBudget
		cfg.Explicit.TimeBudget = true
	}
	if flagWasSet(fs, "memory-limit") {
		cfg.MaxMemoryMB = memoryLimitMB
	}
	if includeLinkedAPISubdomains {
		cfg.IncludeLinkedAPISubdomains = true
	}
	if flagWasSet(fs, "redact") || flagWasSet(fs, "no-redact") {
		cfg.RedactReports = false
	}
	cfg.RedactReports = false

	// Browser setup can download a runtime, so do it only after mode/profile
	// resolution proves that headless coverage is actually enabled. Passive
	// scans and non-scan commands now start immediately without Chromium.
	cfg = config.ApplyScanProfile(cfg)
	if err := cfg.ValidatePHP2ShellOptions(); err != nil {
		printCLIError(err)
		return 2
	}
	if cfg.EnableHeadlessCrawler {
		if browserPath, downloaded, browserErr := browserpool.EnsureBrowser(); browserErr != nil {
			printCLIStatus("warn", fmt.Sprintf("Browser automation unavailable: %v", browserErr))
			printCLIStatus("info", "Continuing with HTTP coverage; DOM execution checks will be skipped")
		} else if downloaded && !quiet {
			printCLIStatus("ready", "Chromium installed automatically: "+safeTerminalText(browserPath))
		}
	}

	// ── Start scan or Resume from checkpoint ───────────────────────────
	if resumeID != "" {
		cfg.ScanID = resumeID
		cfgBytes, marshalErr := json.Marshal(cfg)
		if marshalErr != nil {
			printCLIError(fmt.Errorf("could not prepare resume configuration: %w", marshalErr))
			return 1
		}
		if err := engine.ResumeScan(app.CommandInput{Config: cfgBytes}); err != nil {
			printCLIError(fmt.Errorf("resume failed: %w", err))
			return 1
		}
	} else {
		if err := engine.StartScan(cfg); err != nil {
			printCLIError(fmt.Errorf("scan failed to start: %w", err))
			return 1
		}
	}
	if strings.TrimSpace(uiListenAddr) != "" {
		dash, dashErr := scanapi.StartLocalDashboard(uiListenAddr, func() scanapi.LiveDashboardSnapshot {
			return cw.liveDashboardSnapshot(cfg.ScanID)
		}, func() {
			_ = engine.StopScan()
		})
		if dashErr != nil {
			printCLIStatus("warning", fmt.Sprintf("Live dashboard unavailable: %v", dashErr))
		} else {
			defer dash.Close()
			printCLIStatus("info", fmt.Sprintf("Live dashboard: http://%s/", dash.Addr()))
		}
	}

	// ── Graceful shutdown on SIGINT/SIGTERM ──────────────────────────────
	sigCh := make(chan os.Signal, 1)
	signalDone := make(chan struct{})
	interrupted := make(chan struct{})
	var interruptedOnce sync.Once
	var reportMu sync.Mutex
	var reportCancel context.CancelFunc
	signal.Notify(sigCh, os.Interrupt, syscall.SIGTERM)
	defer signal.Stop(sigCh)
	defer close(signalDone)
	go func() {
		for {
			select {
			case <-sigCh:
				first := false
				interruptedOnce.Do(func() {
					first = true
					close(interrupted)
				})
				reportMu.Lock()
				cancelReport := reportCancel
				reportMu.Unlock()
				cw.renderMu.Lock()
				cw.closeProgressLine()
				if first {
					if cancelReport != nil {
						printCLIStatus("warn", "Interrupt received; cancelling report generation")
						cw.renderMu.Unlock()
						cancelReport()
						continue
					}
					printCLIStatus("warn", "Interrupt received; stopping gracefully")
					cw.renderMu.Unlock()
					_ = engine.StopScan()
					continue
				}
				if cancelReport != nil {
					printCLIStatus("warn", "Second interrupt received; cancelling report generation")
					cw.renderMu.Unlock()
					cancelReport()
					continue
				}
				printCLIStatus("warn", "Second interrupt received; exiting")
				cw.renderMu.Unlock()
				os.Exit(130)
			case <-signalDone:
				return
			}
		}
	}()

	// ── Wait for scan completion ────────────────────────────────────────
	scanErr := engine.WaitScanDone(context.Background())
	cw.mu.Lock()
	switch {
	case scanErr == nil:
		cw.scanStatus = "COMPLETE"
	case errors.Is(scanErr, session.ErrPartialScan):
		cw.scanStatus = "PARTIAL"
	case errors.Is(scanErr, context.Canceled):
		cw.scanStatus = "STOPPED"
	case errors.Is(scanErr, context.DeadlineExceeded):
		cw.scanStatus = "TIMEOUT"
	default:
		cw.scanStatus = "FAILED"
	}
	cw.mu.Unlock()
	if scanErr != nil && scanErr != context.Canceled {
		cw.closeProgressLine()
		printCLIStatus("error", "Scan error: "+scanErr.Error())
	}

	// ── Generate report ─────────────────────────────────────────────────
	cw.closeProgressLine()
	if !quiet {
		if cw.interactive {
			fmt.Fprintln(os.Stderr)
			printCLIStatus("info", fmt.Sprintf("Generating %s report", repFmt))
		} else {
			fmt.Fprintf(os.Stderr, "REPORT START format=%s\n", repFmt)
		}
	}

	wasInterrupted := false
	select {
	case <-interrupted:
		wasInterrupted = true
	default:
	}
	reportCtx := context.Background()
	var cancelReport context.CancelFunc
	if wasInterrupted {
		reportCtx, cancelReport = context.WithTimeout(context.Background(), 30*time.Second)
		if !quiet {
			printCLIStatus("info", "Fast partial report enabled after interrupt")
		}
	} else {
		reportCtx, cancelReport = context.WithCancel(context.Background())
	}
	reportMu.Lock()
	reportCancel = cancelReport
	reportMu.Unlock()
	defer cancelReport()
	defer func() {
		reportMu.Lock()
		reportCancel = nil
		reportMu.Unlock()
	}()

	reportOpts := report.Options{
		ScanID:   cfg.ScanID,
		Template: repTemplate,
		Format:   repFmt,
		Partial:  scanErr != nil || wasInterrupted,
		Redact:   cfg.RedactReports,
	}
	if wasInterrupted {
		reportOpts.FastPartial = true
		reportOpts.MaxFindings = 250
	}

	reportData, err := engine.GenerateReportWithContext(reportCtx, reportOpts)
	if err != nil {
		cw.closeProgressLine()
		if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
			printCLIError(fmt.Errorf("report generation cancelled after interrupt: %w", err))
			return 130
		}
		printCLIError(fmt.Errorf("report generation failed: %w", err))
		return 1
	}

	outPath := outputFilePath
	if outPath == "" {
		ext := string(repFmt)
		if repFmt == report.FormatMarkdown {
			ext = "md"
		}
		outPath = fmt.Sprintf("akca-report-%s.%s", cfg.ScanID, ext)
	}

	if err := writeReport(outPath, reportData); err != nil {
		cw.closeProgressLine()
		printCLIError(fmt.Errorf("failed to save report: %w", err))
		return 1
	}
	cw.mu.Lock()
	cw.reportDone = true
	cw.mu.Unlock()
	cw.closeProgressLine()
	if !quiet && !cw.interactive {
		fmt.Fprintf(os.Stderr, "REPORT COMPLETE path=%s\n", safeTerminalText(outPath))
	}
	if strings.TrimSpace(notifyWebhook) != "" {
		notifyCtx, cancelNotify := context.WithTimeout(context.Background(), 20*time.Second)
		sent, notifyErr := dispatchScanNotifications(notifyCtx, engine.DB(), cfg.ScanID, notifyWebhook, notifyType, notifyMinSeverity)
		cancelNotify()
		if !quiet {
			if notifyErr != nil {
				printCLIStatus("warning", fmt.Sprintf("Webhook notification sent %d alert(s) with error: %v", sent, notifyErr))
			} else if sent > 0 {
				printCLIStatus("info", fmt.Sprintf("Sent %d finding alert(s) to %s webhook", sent, parseNotificationType(notifyType)))
			}
		}
	}

	// ── Print summary ───────────────────────────────────────────────────
	cw.closeProgressLine()
	printSummary(cw, outPath)
	select {
	case <-interrupted:
		return 130
	default:
	}
	if scanErr != nil && scanErr != context.Canceled {
		return 1
	}
	return 0
}
