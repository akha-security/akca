package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/akha-security/akca/engine/internal/app"
	"github.com/akha-security/akca/engine/internal/atomicfile"
	"github.com/akha-security/akca/engine/internal/benchmark"
	"github.com/akha-security/akca/engine/internal/report"
	"github.com/akha-security/akca/engine/internal/storage"
)

// ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
//  SLICE FLAG — Repeatable -H headers
// ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━

type sliceFlag []string

func flagWasSet(fs *flag.FlagSet, name string) bool {
	wasSet := false
	fs.Visit(func(f *flag.Flag) {
		if f.Name == name {
			wasSet = true
		}
	})
	return wasSet
}

func (s *sliceFlag) String() string { return strings.Join(*s, ", ") }
func (s *sliceFlag) Set(val string) error {
	*s = append(*s, val)
	return nil
}

// ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
//  HELPER FUNCTIONS
// ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━

func parseCookies(raw string) map[string]string {
	out := map[string]string{}
	for _, part := range strings.Split(raw, ";") {
		kv := strings.SplitN(strings.TrimSpace(part), "=", 2)
		if len(kv) == 2 && kv[0] != "" {
			out[kv[0]] = kv[1]
		}
	}
	return out
}

func parseHeaders(raw []string) (map[string]string, error) {
	out := map[string]string{}
	for i, h := range raw {
		kv := strings.SplitN(h, ":", 2)
		if len(kv) != 2 || strings.TrimSpace(kv[0]) == "" {
			return nil, fmt.Errorf("invalid --header value at position %d; expected Name: Value", i+1)
		}
		out[strings.TrimSpace(kv[0])] = strings.TrimSpace(kv[1])
	}
	return out, nil
}

func normalizeFormat(fmtStr string) (report.Format, error) {
	switch strings.ToLower(strings.TrimSpace(fmtStr)) {
	case "html":
		return report.FormatHTML, nil
	case "json":
		return report.FormatJSON, nil
	case "csv":
		return report.FormatCSV, nil
	case "markdown", "md":
		return report.FormatMarkdown, nil
	case "sarif":
		return report.FormatSARIF, nil
	default:
		return "", fmt.Errorf("unsupported format: %q", fmtStr)
	}
}

func normalizeTemplate(raw string) (report.TemplateKind, error) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "", "internal":
		return report.TemplateInternal, nil
	case "hackerone", "h1":
		return report.TemplateHackerOne, nil
	case "bugcrowd", "bc":
		return report.TemplateBugcrowd, nil
	case "executive", "exec":
		return report.TemplateExecutive, nil
	case "appendix":
		return report.TemplateAppendix, nil
	default:
		return "", fmt.Errorf("unsupported template: %q (use internal, hackerone, bugcrowd, executive, or appendix)", raw)
	}
}

func writeReport(path string, data []byte) error {
	path = strings.TrimSpace(path)
	if path == "-" {
		_, err := os.Stdout.Write(data)
		return err
	}
	if path == "" {
		return fmt.Errorf("report path is empty")
	}
	cleanPath := filepath.Clean(path)
	dir := filepath.Dir(cleanPath)
	if dir != "." {
		if err := os.MkdirAll(dir, 0o750); err != nil {
			return fmt.Errorf("create report directory: %w", err)
		}
	}
	return atomicfile.Write(cleanPath, func(w io.Writer) error {
		_, err := w.Write(data)
		return err
	})
}

func printCLIError(err error) {
	if err == nil {
		return
	}
	fmt.Fprintf(os.Stderr, "\n%sERROR%s  %s%s%s\n", bRose, rst, cSilver, safeTerminalText(err.Error()), rst)
	fmt.Fprintf(os.Stderr, "%s       Run 'akca --help' for command usage.%s\n\n", cSlate, rst)
}

func printCLIStatus(level, message string) {
	label, color := "INFO", cIce
	switch strings.ToLower(strings.TrimSpace(level)) {
	case "success", "ok", "ready":
		label, color = "READY", cMint
	case "warning", "warn":
		label, color = "WARN", cAmber
	case "error", "failed":
		label, color = "ERROR", cRose
	}
	fmt.Fprintf(os.Stderr, "%s%-5s%s  %s%s%s\n", color, label, rst, cSilver, safeTerminalText(message), rst)
}

func formatVulnType(vulnClass, signal string) string {
	if signal == "" {
		return strings.ToUpper(vulnClass)
	}

	prettySignals := map[string]string{
		"reflected":                   "Reflected",
		"reflected_browser_execution": "Reflected",
		"reflected_html":              "Reflected HTML",
		"reflected_attribute":         "Reflected Attribute",
		"reflected_javascript":        "Reflected JavaScript",
		"dom_xss":                     "DOM-Based",
		"dom_execution":               "DOM-Based",
		"blind_xss":                   "Blind",
		"time_blind":                  "Time-Based Blind",
		"boolean_blind":               "Boolean-Based Blind",
		"error_based":                 "Error-Based",
		"dns_callback":                "DNS Callback",
		"http_callback":               "HTTP Callback",
		"dns":                         "DNS Callback",
		"http":                        "HTTP Callback",
		"origin_reflection":           "Origin Reflection",
		"wildcard_credentials":        "Wildcard With Credentials",
		"null_origin":                 "Null Origin Reflection",
		"path_fuzz":                   "Path Manipulation",
		"header_fuzz":                 "HTTP Headers Manipulation",
		"method_override":             "HTTP Method Override",
	}

	if pretty, ok := prettySignals[strings.ToLower(signal)]; ok {
		return fmt.Sprintf("%s (%s)", strings.ToUpper(vulnClass), pretty)
	}

	// Fallback to Title Cased signal
	words := strings.Split(strings.ReplaceAll(signal, "_", " "), " ")
	for i, w := range words {
		if len(w) > 0 {
			words[i] = strings.ToUpper(w[:1]) + w[1:]
		}
	}
	return fmt.Sprintf("%s (%s)", strings.ToUpper(vulnClass), strings.Join(words, " "))
}

func runReportCommand(args []string) int {
	fs := flag.NewFlagSet("akca report", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	var scanID string
	var outputFormat string
	var outputTemplate string
	var outputFilePath string
	var redactReport bool
	var noRedactReport bool
	var integrationKind string
	var help bool
	fs.StringVar(&scanID, "scan-id", "", "")
	fs.StringVar(&outputFormat, "format", "html", "")
	fs.StringVar(&outputFormat, "f", "html", "")
	fs.StringVar(&outputTemplate, "template", "internal", "")
	fs.StringVar(&outputTemplate, "t", "internal", "")
	fs.StringVar(&outputFilePath, "output", "", "")
	fs.StringVar(&outputFilePath, "o", "", "")
	fs.StringVar(&integrationKind, "integration", "", "")
	fs.BoolVar(&redactReport, "redact", false, "")
	fs.BoolVar(&noRedactReport, "no-redact", false, "")
	fs.BoolVar(&help, "help", false, "")
	fs.BoolVar(&help, "h", false, "")
	if err := fs.Parse(args); err != nil {
		printCLIError(fmt.Errorf("report: %w", err))
		return 2
	}
	if help {
		fmt.Fprintln(os.Stderr, "Usage: akca report [--scan-id <id>] [-o <output>] [-f <format>] [-t internal|hackerone|bugcrowd|executive|appendix] [--integration jira|github_issues|defectdojo|slack|teams|waf]")
		fmt.Fprintln(os.Stderr, "Exports full unmasked local evidence by default, or a redacted integration payload with --integration.")
		return 0
	}
	if flagWasSet(fs, "redact") && flagWasSet(fs, "no-redact") {
		printCLIError(fmt.Errorf("--redact and --no-redact cannot be used together"))
		return 2
	}
	if _, err := storage.BootstrapDataDir(); err != nil {
		printCLIError(fmt.Errorf("report data directory: %w", err))
		return 1
	}
	engine, err := app.New(NewConsoleWriterMode("quiet"))
	if err != nil {
		printCLIError(fmt.Errorf("report initialization: %w", err))
		return 1
	}
	defer engine.Close()

	scanID = strings.TrimSpace(scanID)
	if scanID == "" {
		latest, err := engine.DB().LatestScanID()
		if err != nil || latest == "" {
			printCLIError(fmt.Errorf("no scans found in database; specify --scan-id"))
			return 1
		}
		scanID = latest
	}
	if strings.TrimSpace(integrationKind) != "" {
		kind, err := parseIntegrationKind(integrationKind)
		if err != nil {
			printCLIError(err)
			return 2
		}
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
		defer cancel()
		data, err := exportIntegrationPayload(ctx, engine.DB(), scanID, kind)
		if err != nil {
			printCLIError(fmt.Errorf("failed to export %s integration payload: %w", kind, err))
			return 1
		}
		outPath := outputFilePath
		if outPath == "" {
			outPath = fmt.Sprintf("akca-%s-%s.json", kind, scanID)
		}
		if err := writeReport(outPath, data); err != nil {
			printCLIError(fmt.Errorf("failed to save integration payload: %w", err))
			return 1
		}
		fmt.Fprintf(os.Stderr, "Integration export (%s) written to %s\n", kind, outPath)
		return 0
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
	redact := false
	_ = redactReport
	_ = noRedactReport

	reportOpts := report.Options{
		ScanID:   scanID,
		Template: repTemplate,
		Format:   repFmt,
		Redact:   redact,
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	data, err := engine.GenerateReportWithContext(ctx, reportOpts)
	if err != nil {
		printCLIError(fmt.Errorf("failed to generate report: %w", err))
		return 1
	}
	outPath := outputFilePath
	if outPath == "" {
		ext := string(repFmt)
		if repFmt == report.FormatMarkdown {
			ext = "md"
		}
		outPath = fmt.Sprintf("akca-report-%s.%s", scanID, ext)
	}
	if err := writeReport(outPath, data); err != nil {
		printCLIError(fmt.Errorf("failed to save report: %w", err))
		return 1
	}
	fmt.Fprintf(os.Stderr, "Report written to %s\n", outPath)
	return 0
}

func runReplayCommand(args []string) int {
	fs := flag.NewFlagSet("akca replay", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	var findingID int64
	var verbose bool
	var help bool
	fs.Int64Var(&findingID, "finding", 0, "")
	fs.BoolVar(&verbose, "verbose", false, "")
	fs.BoolVar(&verbose, "v", false, "")
	fs.BoolVar(&help, "help", false, "")
	fs.BoolVar(&help, "h", false, "")
	if err := fs.Parse(args); err != nil {
		printCLIError(fmt.Errorf("replay: %w", err))
		return 2
	}
	if help {
		fmt.Fprintln(os.Stderr, "Usage: akca replay --finding <id> [--verbose]")
		fmt.Fprintln(os.Stderr, "Replays stored request evidence and returns the verification result as JSON.")
		return 0
	}
	if findingID <= 0 || fs.NArg() > 0 {
		printCLIError(fmt.Errorf("replay requires --finding with a positive stored finding ID"))
		return 2
	}
	if _, err := storage.BootstrapDataDir(); err != nil {
		printCLIError(fmt.Errorf("replay data directory: %w", err))
		return 1
	}
	replayCWMode := "normal"
	if verbose {
		replayCWMode = "verbose"
	}
	engine, err := app.New(NewConsoleWriterMode(replayCWMode))
	if err != nil {
		printCLIError(fmt.Errorf("replay initialization: %w", err))
		return 1
	}
	defer engine.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 35*time.Second)
	defer cancel()
	result, err := engine.ReplayFinding(ctx, findingID)
	if err != nil {
		printCLIError(fmt.Errorf("replay failed: %w", err))
		return 1
	}
	encoded, err := json.MarshalIndent(result, "", "  ")
	if err != nil {
		printCLIError(fmt.Errorf("replay result encoding failed: %w", err))
		return 1
	}
	fmt.Println(string(encoded))
	if result.Status == "inconclusive" {
		return 3
	}
	return 0
}

func runBenchmarkCommand(args []string) int {
	fs := flag.NewFlagSet("akca benchmark", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	var dbPath string
	var outputPath string
	var strict bool
	var completeCorpus bool
	var help bool
	fs.StringVar(&dbPath, "db", "", "")
	fs.StringVar(&outputPath, "output", "", "")
	fs.BoolVar(&strict, "strict", false, "")
	fs.BoolVar(&completeCorpus, "complete-corpus", false, "")
	fs.BoolVar(&help, "help", false, "")
	fs.BoolVar(&help, "h", false, "")
	if err := fs.Parse(args); err != nil || fs.NArg() > 0 {
		if err != nil {
			printCLIError(fmt.Errorf("benchmark: %w", err))
		}
		fmt.Fprintln(os.Stderr, "Usage: akca benchmark [--db <path>] [--output <json>] [--strict] [--complete-corpus]")
		return 2
	}
	if help {
		fmt.Fprintln(os.Stderr, "Usage: akca benchmark [--db <path>] [--output <json>] [--strict] [--complete-corpus]")
		fmt.Fprintln(os.Stderr, "Runs observed scanner quality gates; --complete-corpus requires positive and negative fixtures for every runnable module and no capability skips.")
		return 0
	}
	if dbPath == "" {
		if _, err := storage.BootstrapDataDir(); err != nil {
			fmt.Fprintf(os.Stderr, "akca benchmark: %v\n", err)
			return 1
		}
		var err error
		dbPath, err = storage.DefaultDBPath()
		if err != nil {
			fmt.Fprintf(os.Stderr, "akca benchmark: %v\n", err)
			return 1
		}
	}
	db, err := storage.Open(dbPath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "akca benchmark: %v\n", err)
		return 1
	}
	defer db.Close()
	if err := db.Migrate(); err != nil {
		fmt.Fprintf(os.Stderr, "akca benchmark: %v\n", err)
		return 1
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	results, err := benchmark.NewLab(db).RunObserved(ctx)
	if err != nil {
		fmt.Fprintf(os.Stderr, "akca benchmark: %v\n", err)
		return 1
	}
	gateConfig := benchmark.StrictGateConfig()
	if completeCorpus {
		gateConfig = benchmark.CompleteCorpusGateConfig()
		strict = true
	}
	gate := benchmark.EvaluateQualityGate(benchmark.DefaultScenarios(), results, gateConfig)
	payload := map[string]interface{}{"results": results, "quality_gate": gate}
	encoded, err := json.MarshalIndent(payload, "", "  ")
	if err != nil {
		fmt.Fprintf(os.Stderr, "akca benchmark: %v\n", err)
		return 1
	}
	if outputPath == "" {
		fmt.Println(string(encoded))
	} else if err := os.WriteFile(outputPath, encoded, 0o644); err != nil {
		fmt.Fprintf(os.Stderr, "akca benchmark: %v\n", err)
		return 1
	}
	if strict && !gate.Passed {
		if len(gate.Violations) > 0 {
			fmt.Fprintf(os.Stderr, "akca benchmark: quality gate failed: %s\n", strings.Join(gate.Violations, "; "))
		}
		return 3
	}
	return 0
}
