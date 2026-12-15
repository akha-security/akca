package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"github.com/akha-security/akca/engine/internal/app"
	"github.com/akha-security/akca/engine/internal/comparison"
	"github.com/akha-security/akca/engine/internal/evidencestore"
	"github.com/akha-security/akca/engine/internal/integrations"
	"github.com/akha-security/akca/engine/internal/notifications"
	"github.com/akha-security/akca/engine/internal/report"
	"github.com/akha-security/akca/engine/internal/storage"
)

func runDiffCommand(args []string) int {
	fs := flag.NewFlagSet("akca diff", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	var format string
	var outputPath string
	var help bool
	fs.StringVar(&format, "format", "text", "")
	fs.StringVar(&format, "f", "text", "")
	fs.StringVar(&outputPath, "output", "", "")
	fs.StringVar(&outputPath, "o", "", "")
	fs.BoolVar(&help, "help", false, "")
	fs.BoolVar(&help, "h", false, "")
	if err := fs.Parse(args); err != nil {
		printCLIError(fmt.Errorf("diff: %w", err))
		return 2
	}
	if help {
		fmt.Fprintln(os.Stderr, "Usage: akca diff <previous-scan-id> <current-scan-id> [-f text|json] [-o <file>]")
		fmt.Fprintln(os.Stderr, "Compares two recorded scans and prints new, resolved, and changed findings.")
		return 0
	}
	pos := fs.Args()
	if len(pos) != 2 {
		printCLIError(fmt.Errorf("diff requires two scan IDs: akca diff <previous-scan-id> <current-scan-id>"))
		return 2
	}
	if _, err := storage.BootstrapDataDir(); err != nil {
		printCLIError(fmt.Errorf("diff data directory: %w", err))
		return 1
	}
	engine, err := app.New(NewConsoleWriterMode("quiet"))
	if err != nil {
		printCLIError(fmt.Errorf("diff initialization: %w", err))
		return 1
	}
	defer engine.Close()

	diff, err := comparison.NewEngine(engine.DB()).Compare(strings.TrimSpace(pos[0]), strings.TrimSpace(pos[1]))
	if err != nil {
		printCLIError(fmt.Errorf("diff failed: %w", err))
		return 1
	}

	var rendered []byte
	switch strings.ToLower(strings.TrimSpace(format)) {
	case "json":
		rendered, err = json.MarshalIndent(diff, "", "  ")
		if err != nil {
			printCLIError(fmt.Errorf("marshal diff: %w", err))
			return 1
		}
		rendered = append(rendered, '\n')
	case "text", "md", "markdown":
		rendered = []byte(formatDiffText(diff))
	default:
		printCLIError(fmt.Errorf("unsupported diff format %q (expected text or json)", format))
		return 2
	}

	if strings.TrimSpace(outputPath) != "" {
		if err := writeReport(outputPath, rendered); err != nil {
			printCLIError(fmt.Errorf("write diff: %w", err))
			return 1
		}
		fmt.Fprintf(os.Stderr, "Diff written to %s\n", outputPath)
		return 0
	}
	_, _ = os.Stdout.Write(rendered)
	return 0
}

func formatDiffText(diff comparison.Diff) string {
	var b strings.Builder
	fmt.Fprintf(&b, "Scan Comparison: %s -> %s\n", diff.PreviousScanID, diff.CurrentScanID)
	fmt.Fprintf(&b, "New findings:      %d\n", len(diff.NewFindings))
	fmt.Fprintf(&b, "Resolved findings: %d\n", len(diff.ResolvedFindings))
	fmt.Fprintf(&b, "Changed findings:  %d\n", len(diff.ChangedFindings))
	if len(diff.NewFindings) > 0 {
		b.WriteString("\n[+] New Findings:\n")
		for _, item := range diff.NewFindings {
			fmt.Fprintf(&b, "  - %s\n", item)
		}
	}
	if len(diff.ResolvedFindings) > 0 {
		b.WriteString("\n[-] Resolved Findings:\n")
		for _, item := range diff.ResolvedFindings {
			fmt.Fprintf(&b, "  - %s\n", item)
		}
	}
	if len(diff.ChangedFindings) > 0 {
		b.WriteString("\n[~] Changed Findings:\n")
		for _, item := range diff.ChangedFindings {
			fmt.Fprintf(&b, "  - %s\n", item)
		}
	}
	return b.String()
}

func runHistoryCommand(args []string) int {
	fs := flag.NewFlagSet("akca history", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	var limit int
	var asJSON bool
	var help bool
	fs.IntVar(&limit, "limit", 20, "")
	fs.IntVar(&limit, "n", 20, "")
	fs.BoolVar(&asJSON, "json", false, "")
	fs.BoolVar(&help, "help", false, "")
	fs.BoolVar(&help, "h", false, "")
	if err := fs.Parse(args); err != nil {
		printCLIError(fmt.Errorf("history: %w", err))
		return 2
	}
	if help {
		fmt.Fprintln(os.Stderr, "Usage: akca history [--limit <n>] [--json]")
		fmt.Fprintln(os.Stderr, "Lists recent scans stored in the local AKCA SQLite database.")
		return 0
	}
	if _, err := storage.BootstrapDataDir(); err != nil {
		printCLIError(fmt.Errorf("history data directory: %w", err))
		return 1
	}
	engine, err := app.New(NewConsoleWriterMode("quiet"))
	if err != nil {
		printCLIError(fmt.Errorf("history initialization: %w", err))
		return 1
	}
	defer engine.Close()

	scans, err := engine.DB().ListScans(limit)
	if err != nil {
		printCLIError(fmt.Errorf("list scans: %w", err))
		return 1
	}
	if asJSON {
		data, err := json.MarshalIndent(scans, "", "  ")
		if err != nil {
			printCLIError(fmt.Errorf("marshal history: %w", err))
			return 1
		}
		_, _ = os.Stdout.Write(append(data, '\n'))
		return 0
	}
	if len(scans) == 0 {
		fmt.Fprintln(os.Stdout, "No scans recorded yet.")
		return 0
	}
	fmt.Fprintf(os.Stdout, "%-36s  %-10s  %-8s  %-8s  %s\n", "SCAN ID", "STATUS", "FINDINGS", "REQUESTS", "STARTED AT")
	for _, s := range scans {
		fmt.Fprintf(os.Stdout, "%-36s  %-10s  %-8d  %-8d  %s\n",
			s.ID, s.Status, s.Findings, s.RequestsSent, s.StartedAt)
	}
	return 0
}

func runInitCommand(args []string) int {
	fs := flag.NewFlagSet("akca init", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	var outPath string
	var force bool
	var help bool
	fs.StringVar(&outPath, "output", "akca.yaml", "")
	fs.StringVar(&outPath, "o", "akca.yaml", "")
	fs.BoolVar(&force, "force", false, "")
	fs.BoolVar(&help, "help", false, "")
	fs.BoolVar(&help, "h", false, "")
	if err := fs.Parse(args); err != nil {
		printCLIError(fmt.Errorf("init: %w", err))
		return 2
	}
	if help {
		fmt.Fprintln(os.Stderr, "Usage: akca init [-o akca.yaml] [--force]")
		fmt.Fprintln(os.Stderr, "Creates a starter AKCA scan configuration template.")
		return 0
	}
	if !force {
		if _, err := os.Stat(outPath); err == nil {
			printCLIError(fmt.Errorf("%s already exists (use --force to overwrite)", outPath))
			return 1
		}
	}
	const starterConfig = `# AKCA Advanced Web Security Scanner — Starter Configuration
# Use only on targets you own or are explicitly authorized to test.
targets:
  - https://staging.example.com

# Scan profile: full, sql, xss, rce, api, graphql, ssrf, auth, passive, fuzz, php2shell
smart_scan_profile: full

# Request pacing & budgets
rate_limit: 20
per_host_rate_limit: 10
max_concurrency: 10
per_host_concurrency: 6
max_crawl_depth: 4
max_crawl_pages: 500
request_budget: 15000

# WAF payload adaptation: auto, on, off
waf_payload_mode: auto
enable_oast: true
enable_fuzzing: true
enable_js_analysis: true
enable_headless_crawler: true
`
	if err := writeReport(outPath, []byte(starterConfig)); err != nil {
		printCLIError(fmt.Errorf("write config template: %w", err))
		return 1
	}
	fmt.Fprintf(os.Stderr, "Starter configuration written to %s\n", outPath)
	return 0
}

func runCompletionCommand(args []string) int {
	if len(args) == 0 || args[0] == "-h" || args[0] == "--help" {
		fmt.Fprintln(os.Stderr, "Usage: akca completion <bash|zsh|powershell>")
		fmt.Fprintln(os.Stderr, "Outputs a shell completion script to stdout.")
		if len(args) == 0 {
			return 2
		}
		return 0
	}
	switch strings.ToLower(strings.TrimSpace(args[0])) {
	case "bash":
		_, _ = io.WriteString(os.Stdout, bashCompletionScript)
		return 0
	case "zsh":
		_, _ = io.WriteString(os.Stdout, zshCompletionScript)
		return 0
	case "powershell", "pwsh":
		_, _ = io.WriteString(os.Stdout, powershellCompletionScript)
		return 0
	default:
		printCLIError(fmt.Errorf("unsupported shell %q (expected bash, zsh, or powershell)", args[0]))
		return 2
	}
}

const bashCompletionScript = `_akca_completions() {
  local cur="${COMP_WORDS[COMP_CWORD]}"
  local cmds="scan report diff history list replay benchmark init completion help version"
  local flags="-u --url -m --mode -f --format -o --output -c --cookie -H --header -p --proxy --api-spec --notify-webhook --notify-type --integration --scan-id --verbose --quiet --help --version"
  if [[ ${COMP_CWORD} -eq 1 ]]; then
    COMPREPLY=( $(compgen -W "${cmds} ${flags}" -- "${cur}") )
  else
    COMPREPLY=( $(compgen -W "${flags}" -- "${cur}") )
  fi
}
complete -F _akca_completions akca
`

const zshCompletionScript = `#compdef akca
_akca() {
  local -a commands
  commands=(
    'scan:Run a security scan'
    'report:Export a scan report or integration payload'
    'diff:Compare findings between two scans'
    'history:List recent scans from SQLite'
    'replay:Replay stored evidence requests'
    'benchmark:Run operational benchmark suite'
    'init:Create starter akca.yaml configuration'
    'completion:Generate shell completion scripts'
    'help:Show detailed CLI help'
    'version:Print version and build identity'
  )
  _describe 'command' commands
}
compdef _akca akca
`

const powershellCompletionScript = `Register-ArgumentCompleter -Native -CommandName akca,akca.exe -ScriptBlock {
    param($wordToComplete, $commandAst, $cursorPosition)
    $items = @('scan','report','diff','history','list','replay','benchmark','init','completion','help','version',
               '-u','--url','-m','--mode','-f','--format','-o','--output','-c','--cookie','-H','--header','-p','--proxy',
               '--api-spec','--notify-webhook','--notify-type','--integration','--scan-id','--verbose','--quiet','--help','--version')
    $items | Where-Object { $_ -like "$wordToComplete*" } | ForEach-Object {
        [System.Management.Automation.CompletionResult]::new($_, $_, 'ParameterValue', $_)
    }
}
`

func parseIntegrationKind(raw string) (integrations.Kind, error) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "jira":
		return integrations.Jira, nil
	case "github", "github_issues", "github-issues":
		return integrations.GitHubIssues, nil
	case "slack":
		return integrations.Slack, nil
	case "teams":
		return integrations.Teams, nil
	case "defectdojo":
		return integrations.DefectDojo, nil
	case "waf":
		return integrations.WAF, nil
	default:
		return "", fmt.Errorf("unsupported --integration %q (expected jira, github_issues, defectdojo, slack, teams, or waf)", raw)
	}
}

func exportIntegrationPayload(_ context.Context, db *storage.DB, scanID string, kind integrations.Kind) ([]byte, error) {
	store := evidencestore.New(db)
	builder := report.NewBuilder(store, db)
	opts := report.Options{
		ScanID:   scanID,
		Template: report.TemplateInternal,
		Format:   report.FormatJSON,
		Redact:   true,
	}
	records, err := db.ListFindings(scanID, 1000, 0)
	if err != nil {
		return nil, err
	}
	entries := make([]report.FindingEntry, 0, len(records))
	for _, rec := range records {
		if entry, ok := builder.ReportFinding(rec, opts); ok {
			entries = append(entries, entry)
		}
	}
	return integrations.Export(kind, entries)
}

func parseNotificationType(raw string) notifications.WebhookType {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "slack":
		return notifications.WebhookSlack
	case "discord":
		return notifications.WebhookDiscord
	case "telegram":
		return notifications.WebhookTelegram
	default:
		return notifications.WebhookGeneric
	}
}

func dispatchScanNotifications(ctx context.Context, db *storage.DB, scanID, webhookURL, webhookType, minSeverity string) (int, error) {
	if strings.TrimSpace(webhookURL) == "" || db == nil {
		return 0, nil
	}
	findings, err := db.ListFindings(scanID, 200, 0)
	if err != nil {
		return 0, err
	}
	minRank := severityRankCLI(minSeverity)
	notifier := notifications.NewNotifier()
	wType := parseNotificationType(webhookType)
	sent := 0
	var lastErr error
	for _, f := range findings {
		if severityRankCLI(f.Severity) < minRank {
			continue
		}
		if !strings.EqualFold(f.Confidence, "Confirmed") && !strings.EqualFold(f.Confidence, "High") {
			continue
		}
		alert := notifications.FindingAlert{
			ScanID:      scanID,
			FindingID:   f.ID,
			Title:       f.Title,
			Severity:    f.Severity,
			VulnClass:   f.VulnClass,
			Endpoint:    f.EndpointURL,
			Parameter:   f.Parameter,
			Confidence:  f.Confidence,
			Description: f.Description,
			Timestamp:   time.Now().UTC(),
		}
		if err := notifier.SendAlert(ctx, webhookURL, wType, alert); err != nil {
			lastErr = err
			continue
		}
		sent++
		if sent >= 25 {
			break
		}
	}
	return sent, lastErr
}

func severityRankCLI(sev string) int {
	switch strings.ToLower(strings.TrimSpace(sev)) {
	case "critical":
		return 4
	case "high":
		return 3
	case "medium":
		return 2
	case "low":
		return 1
	default:
		return 0
	}
}
