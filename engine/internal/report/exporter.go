package report

import (
	"context"
	"encoding/csv"
	"encoding/json"
	"errors"
	"fmt"
	"html/template"
	"io"
	"strings"
	"time"

	"github.com/akha-security/akca/engine/internal/storage"
)

type Exporter struct {
	builder  *Builder
	progress ProgressFunc
}

func NewExporter(builder *Builder, progress ProgressFunc) *Exporter {
	if progress == nil {
		progress = func(Progress) {}
	}
	return &Exporter{builder: builder, progress: progress}
}

func (e *Exporter) Export(w io.Writer, opts Options) error {
	return e.ExportContext(context.Background(), w, opts)
}

func (e *Exporter) ExportContext(ctx context.Context, w io.Writer, opts Options) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	switch opts.Format {
	case FormatHTML:
		return e.ExportHTMLContext(ctx, w, opts)
	case FormatJSON:
		return e.ExportJSONContext(ctx, w, opts)
	case FormatCSV:
		return e.ExportCSVContext(ctx, w, opts)
	case FormatMarkdown:
		return e.ExportMarkdownContext(ctx, w, opts)
	case FormatSARIF:
		return e.ExportSARIFContext(ctx, w, opts)
	default:
		return fmt.Errorf("unsupported format: %s", opts.Format)
	}
}

func (e *Exporter) ExportSARIF(w io.Writer, opts Options) error {
	return e.ExportSARIFContext(context.Background(), w, opts)
}

func (e *Exporter) ExportSARIFContext(ctx context.Context, w io.Writer, opts Options) error {
	type sarifMessage struct {
		Text string `json:"text"`
	}
	type sarifArtifact struct {
		URI string `json:"uri"`
	}
	type sarifLocation struct {
		PhysicalLocation struct {
			ArtifactLocation sarifArtifact `json:"artifactLocation"`
		} `json:"physicalLocation"`
	}
	type sarifResult struct {
		RuleID     string                 `json:"ruleId"`
		Level      string                 `json:"level"`
		Message    sarifMessage           `json:"message"`
		Locations  []sarifLocation        `json:"locations,omitempty"`
		Properties map[string]interface{} `json:"properties,omitempty"`
	}
	type sarifRule struct {
		ID               string       `json:"id"`
		Name             string       `json:"name"`
		ShortDescription sarifMessage `json:"shortDescription"`
	}
	type sarifDriver struct {
		Name           string      `json:"name"`
		InformationURI string      `json:"informationUri"`
		Rules          []sarifRule `json:"rules"`
	}
	type sarifRun struct {
		Tool struct {
			Driver sarifDriver `json:"driver"`
		} `json:"tool"`
		Results []sarifResult `json:"results"`
	}
	document := struct {
		Version string     `json:"version"`
		Schema  string     `json:"$schema"`
		Runs    []sarifRun `json:"runs"`
	}{
		Version: "2.1.0",
		Schema:  "https://json.schemastore.org/sarif-2.1.0.json",
		Runs:    []sarifRun{{}},
	}
	run := &document.Runs[0]
	run.Tool.Driver = sarifDriver{Name: ProductName, InformationURI: "https://github.com/"}
	ruleSeen := map[string]struct{}{}
	filter := e.builder.Filter(opts)
	e.builder.preloadRootCauseLookup(opts.ScanID)
	err := e.builder.db.IterateFindingsFiltered(filter, func(rec storage.FindingRecord) error {
		if err := ctx.Err(); err != nil {
			return err
		}
		entry, ok := e.builder.ReportFinding(rec, opts)
		if !ok {
			return nil
		}
		if _, exists := ruleSeen[entry.VulnClass]; !exists {
			ruleSeen[entry.VulnClass] = struct{}{}
			run.Tool.Driver.Rules = append(run.Tool.Driver.Rules, sarifRule{
				ID: entry.VulnClass, Name: entry.Title,
				ShortDescription: sarifMessage{Text: entry.Summary},
			})
		}
		result := sarifResult{
			RuleID: entry.VulnClass, Level: sarifLevel(entry.Severity),
			Message: sarifMessage{Text: entry.Description},
			Properties: map[string]interface{}{
				"confidence": entry.Confidence, "confidenceScore": entry.ConfidenceScore,
				"proofType": entry.HTTPEvidence.ProofType, "proofPolicy": entry.HTTPEvidence.ProofPolicy,
				"replayCommand": entry.ReplayCommand, "cwe": entry.CWE, "owaspTop10_2025": entry.OWASPTop102025,
			},
		}
		if entry.EndpointURL != "" {
			location := sarifLocation{}
			location.PhysicalLocation.ArtifactLocation.URI = entry.EndpointURL
			result.Locations = []sarifLocation{location}
		}
		run.Results = append(run.Results, result)
		return nil
	})
	if err != nil {
		return err
	}
	encoder := json.NewEncoder(w)
	encoder.SetIndent("", "  ")
	return encoder.Encode(document)
}

func sarifLevel(severity string) string {
	switch strings.ToLower(severity) {
	case "critical", "high":
		return "error"
	case "medium":
		return "warning"
	default:
		return "note"
	}
}

func (e *Exporter) ExportHTML(w io.Writer, opts Options) error {
	return e.ExportHTMLContext(context.Background(), w, opts)
}

func (e *Exporter) ExportHTMLContext(ctx context.Context, w io.Writer, opts Options) error {
	start := time.Now()
	e.emit(opts, "header", 5, 0)
	if err := ctx.Err(); err != nil {
		return err
	}

	meta, err := e.builder.BuildMeta(opts)
	if err != nil {
		return err
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if _, err := io.WriteString(w, htmlDocStart(meta)); err != nil {
		return err
	}
	if opts.Template == TemplateExecutive {
		e.emit(opts, "executive_findings", 40, 0)
		if err := e.streamExecutiveFindingsHTML(ctx, w, opts); err != nil {
			return err
		}
	} else {
		e.emit(opts, "findings", 35, 0)
		if err := e.streamFindingsHTML(ctx, w, opts, meta.Template); err != nil {
			return err
		}
	}
	e.emit(opts, "scope", 81, 0)
	if err := renderHTMLSection(w, "scope", "Scope", scopeHTML(meta.Scope)); err != nil {
		return err
	}
	if err := renderHTMLSection(w, "metrics", "Scan metrics", metricsHTML(meta.Metrics)); err != nil {
		return err
	}
	if meta.ScanDiff != nil {
		if err := renderHTMLSection(w, "scan-diff", "Scan-over-Scan Comparison", scanDiffHTML(meta.ScanDiff)); err != nil {
			return err
		}
	}
	if len(meta.Coverage) > 0 && opts.Template != TemplateExecutive {
		if err := renderHTMLSection(w, "coverage", "Coverage diagnostics", coverageDiagnosticsHTML(meta.Coverage)); err != nil {
			return err
		}
	}
	if len(meta.ModuleAssessments) > 0 {
		if err := renderHTMLSection(w, "module-assessments", "Module assessments", moduleAssessmentsHTML(meta.ModuleAssessments)); err != nil {
			return err
		}
	}
	if len(meta.APIKeyValidations) > 0 && (opts.Template != TemplateExecutive || opts.shareable()) {
		e.emit(opts, "api_keys", 83, 0)
		if err := renderHTMLSection(w, "api_keys", "API Keys / Tokens", apiKeysHTML(meta.APIKeyValidations)); err != nil {
			return err
		}
	}
	if hasAttackChains(meta.RootCauseGroups) && opts.Template != TemplateExecutive {
		e.emit(opts, "attack_chains", 84, 0)
		if err := renderHTMLSection(w, "attack-chains", "Attack Chains", attackChainsHTML(meta.RootCauseGroups)); err != nil {
			return err
		}
	}
	if nonChains := nonChainRootCauseGroups(meta.RootCauseGroups); len(nonChains) > 0 && opts.Template != TemplateExecutive {
		e.emit(opts, "root_cause", 85, 0)
		if err := renderHTMLSection(w, "root_cause", "Root Cause Grouping", rootCauseHTML(nonChains)); err != nil {
			return err
		}
	}
	if len(meta.ManualLeads) > 0 && opts.Template != TemplateExecutive {
		if err := renderHTMLSection(w, "manual-leads", "Passive & Manual Findings", manualLeadsHTML(meta.ManualLeads, meta.Template)); err != nil {
			return err
		}
	}
	if len(meta.TrafficEvidence) > 0 && opts.Template != TemplateExecutive {
		if err := renderHTMLSection(w, "traffic", "Crawling HTTP Traffic", trafficHTML(meta.TrafficEvidence)); err != nil {
			return err
		}
	}
	if len(meta.PathDiscoveries) > 0 && opts.Template != TemplateExecutive {
		if err := renderHTMLSection(w, "path-discovery", "Directory & Path Discovery", pathDiscoveryHTML(meta.PathDiscoveries)); err != nil {
			return err
		}
	}
	if opts.Template == TemplateAppendix {
		e.emit(opts, "appendix", 90, 0)
		if _, err := io.WriteString(w, `<section class="report-section"><h2>Appendix</h2><div class="card"><p>`+template.HTMLEscapeString(meta.AppendixNotes)+`</p></div></section>`); err != nil {
			return err
		}
	}
	e.emit(opts, "footer", 100, 0)
	_, err = io.WriteString(w, htmlDocEnd()+"<!-- generated in "+time.Since(start).String()+" -->")
	return err
}

var errFindingLimitReached = errors.New("report finding limit reached")

func reportFindingLimit(opts Options) int {
	if opts.MaxFindings > 0 {
		return opts.MaxFindings
	}
	return 0
}

func (e *Exporter) streamFindingsHTML(ctx context.Context, w io.Writer, opts Options, kind TemplateKind) error {
	filter := e.builder.Filter(opts)
	limit := reportFindingLimit(opts)
	total := e.builder.CountReportableFindings(opts)
	displayTotal := total
	if limit > 0 && displayTotal > limit {
		displayTotal = limit
	}
	if total == 0 {
		_, err := io.WriteString(w, `<section id="findings" class="report-section"><h2>Findings</h2><div class="card"><p class="meta-line">No findings matched the selected filters.</p></div></section>`)
		return err
	}
	statusText := fmt.Sprintf("%d findings shown", total)
	if limit > 0 && total > limit {
		statusText = fmt.Sprintf("Showing first %d of %d findings", limit, total)
	}
	if err := e.streamFindingsSummaryTableHTML(ctx, w, opts, filter, limit); err != nil {
		return err
	}
	if _, err := io.WriteString(w, `<section id="findings" class="report-section"><span class="section-kicker">03 // TECHNICAL FINDINGS</span><h2>Findings</h2>`+findingFilterControlsHTML(statusText)+`<div class="findings-list">`); err != nil {
		return err
	}
	written := 0
	err := e.builder.db.IterateFindingsFiltered(filter, func(rec storage.FindingRecord) error {
		if err := ctx.Err(); err != nil {
			return err
		}
		if limit > 0 && written >= limit {
			return errFindingLimitReached
		}
		entry, ok := e.builder.ReportFinding(rec, opts)
		if !ok {
			return nil
		}
		block := findingHTML(entry, kind)
		if _, err := io.WriteString(w, block); err != nil {
			return err
		}
		written++
		pct := 35 + (written*45)/max(displayTotal, 1)
		e.emit(opts, "findings", pct, written)
		return nil
	})
	if err != nil && !errors.Is(err, errFindingLimitReached) {
		return err
	}
	if limit > 0 && total > limit {
		if _, err := io.WriteString(w, `<div class="card"><p class="meta-line">Partial report: additional findings were preserved in the local database and omitted from this fast interrupt report.</p></div>`); err != nil {
			return err
		}
	}
	_, err = io.WriteString(w, `</div></section>`)
	return err
}

func (e *Exporter) streamFindingsSummaryTableHTML(ctx context.Context, w io.Writer, opts Options, filter storage.FindingsFilter, limit int) error {
	if _, err := io.WriteString(w, `<section id="summary-table" class="report-section"><span class="section-kicker">02 // FINDINGS MATRIX</span><h2>Executive Findings Summary</h2><div class="summary-table-card"><div class="table-scroll"><table class="summary-table"><thead><tr><th>#</th><th>Severity</th><th>Finding</th><th>Endpoint &amp; Parameter</th><th>Confidence</th><th>CWE</th></tr></thead><tbody>`); err != nil {
		return err
	}
	written := 0
	err := e.builder.db.IterateFindingsFiltered(filter, func(rec storage.FindingRecord) error {
		if err := ctx.Err(); err != nil {
			return err
		}
		if limit > 0 && written >= limit {
			return errFindingLimitReached
		}
		entry, ok := e.builder.ReportFinding(rec, opts)
		if !ok {
			return nil
		}
		sevKey := strings.ToLower(strings.TrimSpace(entry.Severity))
		if sevKey == "" {
			sevKey = "info"
		}
		endpoint, _ := endpointPresentation(entry.EndpointURL)
		paramHTML := ""
		if entry.Parameter != "" {
			paramHTML = `<span class="summary-param">` + template.HTMLEscapeString(entry.Parameter) + `</span>`
		}
		cweText := "—"
		if len(entry.CWE) > 0 {
			cweText = strings.Join(entry.CWE, ", ")
		}
		row := fmt.Sprintf(
			`<tr><td class="summary-id">#%d</td><td><span class="badge badge-%s">%s</span></td><td><a class="summary-link" href="#finding-%d">%s</a></td><td><span class="summary-endpoint">%s</span>%s</td><td><span class="badge %s">%s</span></td><td class="summary-id">%s</td></tr>`,
			entry.ID,
			template.HTMLEscapeString(sevKey),
			template.HTMLEscapeString(entry.Severity),
			entry.ID,
			template.HTMLEscapeString(entry.Title),
			template.HTMLEscapeString(endpoint),
			paramHTML,
			template.HTMLEscapeString(confidenceBadgeClass(entry.Confidence)),
			template.HTMLEscapeString(entry.Confidence),
			template.HTMLEscapeString(cweText),
		)
		if _, err := io.WriteString(w, row); err != nil {
			return err
		}
		written++
		return nil
	})
	if err != nil && !errors.Is(err, errFindingLimitReached) {
		return err
	}
	_, err = io.WriteString(w, `</tbody></table></div></div></section>`)
	return err
}

func findingFilterControlsHTML(statusText string) string {
	return `<div class="filter-controls">
		<input type="search" id="vulnSearch" aria-label="Search findings" placeholder="Search title, endpoint or parameter" oninput="applyFilters()">
		<span id="filterStatus" class="filter-status">` + template.HTMLEscapeString(statusText) + `</span>
		<div class="filter-buttons">
			<button class="filter-btn active" data-sev="all" aria-pressed="true" onclick="setSeverityFilter('all', this)">All</button>
			<button class="filter-btn" data-sev="critical" onclick="setSeverityFilter('critical', this)">Critical</button>
			<button class="filter-btn" data-sev="high" onclick="setSeverityFilter('high', this)">High</button>
			<button class="filter-btn" data-sev="medium" onclick="setSeverityFilter('medium', this)">Medium</button>
			<button class="filter-btn" data-sev="low" onclick="setSeverityFilter('low', this)">Low</button>
			<button class="filter-btn" data-sev="info" onclick="setSeverityFilter('info', this)">Info</button>
			<button class="filter-btn" onclick="resetFilters()">Reset</button>
			<button class="filter-btn" onclick="toggleAllDetails(true)">Expand details</button>
			<button class="filter-btn" onclick="toggleAllDetails(false)">Collapse details</button>
		</div>
	</div>`
}

func (e *Exporter) streamExecutiveFindingsHTML(ctx context.Context, w io.Writer, opts Options) error {
	filter := e.builder.Filter(opts)
	limit := reportFindingLimit(opts)
	written := 0
	if _, err := io.WriteString(w, `<section id="findings" class="report-section"><h2>Findings overview</h2><div class="card"><div class="table-scroll"><table class="data"><thead><tr><th>Severity</th><th>Title</th><th>Endpoint</th></tr></thead><tbody>`); err != nil {
		return err
	}
	err := e.builder.db.IterateFindingsFiltered(filter, func(rec storage.FindingRecord) error {
		if err := ctx.Err(); err != nil {
			return err
		}
		if limit > 0 && written >= limit {
			return errFindingLimitReached
		}
		entry, ok := e.builder.ReportFinding(rec, opts)
		if !ok {
			return nil
		}
		row := fmt.Sprintf("<tr><td>%s</td><td>%s</td><td>%s</td></tr>",
			template.HTMLEscapeString(entry.Severity),
			template.HTMLEscapeString(entry.Title),
			template.HTMLEscapeString(entry.EndpointURL))
		if _, err := io.WriteString(w, row); err != nil {
			return err
		}
		written++
		return nil
	})
	if err != nil && !errors.Is(err, errFindingLimitReached) {
		return err
	}
	_, err = io.WriteString(w, `</tbody></table></div></div></section>`)
	return err
}

func (e *Exporter) ExportJSON(w io.Writer, opts Options) error {
	return e.ExportJSONContext(context.Background(), w, opts)
}

func (e *Exporter) ExportJSONContext(ctx context.Context, w io.Writer, opts Options) error {
	meta, err := e.builder.BuildMeta(opts)
	if err != nil {
		return err
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	e.emit(opts, "header", 10, 0)

	type headerDoc struct {
		SchemaVersion     string                     `json:"schema_version"`
		EngineVersion     string                     `json:"engine_version"`
		EngineCommit      string                     `json:"engine_commit,omitempty"`
		EngineBuildDate   string                     `json:"engine_build_date,omitempty"`
		GeneratedAt       interface{}                `json:"generated_at"`
		Template          TemplateKind               `json:"template"`
		Format            Format                     `json:"format"`
		Partial           bool                       `json:"partial"`
		Title             string                     `json:"title"`
		Summary           string                     `json:"summary"`
		Scope             ScopeSection               `json:"scope"`
		Metrics           interface{}                `json:"metrics"`
		RootCauseGroups   interface{}                `json:"root_cause_groups,omitempty"`
		APIKeyValidations []APIKeySection            `json:"api_key_validations,omitempty"`
		TrafficEvidence   []TrafficEntry             `json:"traffic_evidence,omitempty"`
		PathDiscoveries   []PathDiscoveryEntry       `json:"path_discoveries,omitempty"`
		Coverage          []CoverageEntry            `json:"coverage,omitempty"`
		ModuleAssessments []storage.ModuleAssessment `json:"module_assessments,omitempty"`
		ScanDiff          *storage.ScanRegression    `json:"scan_diff,omitempty"`
		ManualLeads       []ManualLeadEntry          `json:"manual_leads,omitempty"`
		Warnings          []string                   `json:"warnings,omitempty"`
		AppendixNotes     string                     `json:"appendix_notes,omitempty"`
	}
	hdr := headerDoc{
		SchemaVersion: meta.SchemaVersion,
		EngineVersion: meta.EngineVersion, EngineCommit: meta.EngineCommit, EngineBuildDate: meta.EngineBuildDate,
		GeneratedAt: meta.GeneratedAt, Template: meta.Template, Format: meta.Format,
		Partial: meta.Partial, Title: meta.Title, Summary: meta.Summary, Scope: meta.Scope,
		Metrics: meta.Metrics, RootCauseGroups: meta.RootCauseGroups,
		APIKeyValidations: meta.APIKeyValidations, AppendixNotes: meta.AppendixNotes,
		TrafficEvidence:   meta.TrafficEvidence,
		PathDiscoveries:   meta.PathDiscoveries,
		Coverage:          meta.Coverage,
		ModuleAssessments: meta.ModuleAssessments,
		ScanDiff:          meta.ScanDiff,
		ManualLeads:       meta.ManualLeads,
		Warnings:          meta.Warnings,
	}
	hdrBytes, err := json.Marshal(hdr)
	if err != nil {
		return err
	}
	if _, err := io.WriteString(w, string(hdrBytes[:len(hdrBytes)-1])+`, "findings": [`); err != nil {
		return err
	}

	filter := e.builder.Filter(opts)
	e.builder.preloadRootCauseLookup(opts.ScanID)
	total, _ := e.builder.db.CountFindingsFiltered(filter)
	limit := reportFindingLimit(opts)
	displayTotal := total
	if limit > 0 && displayTotal > limit {
		displayTotal = limit
	}
	written := 0
	first := true
	err = e.builder.db.IterateFindingsFiltered(filter, func(rec storage.FindingRecord) error {
		if err := ctx.Err(); err != nil {
			return err
		}
		if limit > 0 && written >= limit {
			return errFindingLimitReached
		}
		entry, ok := e.builder.ReportFinding(rec, opts)
		if !ok {
			return nil
		}
		if !first {
			if _, err := io.WriteString(w, ","); err != nil {
				return err
			}
		}
		first = false
		line, err := json.Marshal(entry)
		if err != nil {
			return err
		}
		if _, err := w.Write(line); err != nil {
			return err
		}
		written++
		pct := 10 + (written*85)/max(displayTotal, 1)
		e.emit(opts, "findings", pct, written)
		return nil
	})
	if err != nil && !errors.Is(err, errFindingLimitReached) {
		return err
	}
	e.emit(opts, "footer", 100, written)
	_, err = io.WriteString(w, "]}\n")
	return err
}

func (e *Exporter) ExportCSV(w io.Writer, opts Options) error {
	return e.ExportCSVContext(context.Background(), w, opts)
}

func (e *Exporter) ExportCSVContext(ctx context.Context, w io.Writer, opts Options) error {
	cols := opts.CSVColumns
	if len(cols) == 0 {
		cols = []string{"id", "title", "severity", "confidence", "vuln_class", "cwe", "owasp_top_10_2025", "endpoint_url", "parameter", "description"}
	}
	cw := csv.NewWriter(w)
	if err := cw.Write(cols); err != nil {
		return err
	}
	e.emit(opts, "header", 5, 0)

	filter := e.builder.Filter(opts)
	e.builder.preloadRootCauseLookup(opts.ScanID)
	total, _ := e.builder.db.CountFindingsFiltered(filter)
	limit := reportFindingLimit(opts)
	displayTotal := total
	if limit > 0 && displayTotal > limit {
		displayTotal = limit
	}
	written := 0
	err := e.builder.db.IterateFindingsFiltered(filter, func(rec storage.FindingRecord) error {
		if err := ctx.Err(); err != nil {
			return err
		}
		if limit > 0 && written >= limit {
			return errFindingLimitReached
		}
		entry, ok := e.builder.ReportFinding(rec, opts)
		if !ok {
			return nil
		}
		row := csvRow(entry, cols)
		if err := cw.Write(row); err != nil {
			return err
		}
		written++
		if written%100 == 0 {
			cw.Flush()
			if err := cw.Error(); err != nil {
				return err
			}
			pct := 5 + (written*90)/max(displayTotal, 1)
			e.emit(opts, "rows", pct, written)
		}
		return nil
	})
	if err != nil && !errors.Is(err, errFindingLimitReached) {
		return err
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	cw.Flush()
	if err := cw.Error(); err != nil {
		return err
	}
	e.emit(opts, "footer", 100, written)
	return nil
}

func (e *Exporter) ExportMarkdown(w io.Writer, opts Options) error {
	return e.ExportMarkdownContext(context.Background(), w, opts)
}

func (e *Exporter) ExportMarkdownContext(ctx context.Context, w io.Writer, opts Options) error {
	meta, err := e.builder.BuildMeta(opts)
	if err != nil {
		return err
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	e.emit(opts, "header", 10, 0)
	if _, err := fmt.Fprintf(w, "# %s\n\n%s\n\n", meta.Title, meta.Summary); err != nil {
		return err
	}
	startedStr := meta.Metrics.StartedAt
	if startedStr == "" {
		startedStr = meta.GeneratedAt.Format("2006-01-02 15:04:05 UTC")
	}
	finishedStr := meta.Metrics.FinishedAt
	if finishedStr == "" {
		finishedStr = meta.GeneratedAt.Format("2006-01-02 15:04:05 UTC")
	}
	durationStr := meta.Metrics.Duration
	if durationStr == "" {
		durationStr = "< 1s"
	}

	if _, err := fmt.Fprintf(w, "## Scan Information\n\n- **Scan ID:** `%s`\n- **Started At:** %s\n- **Finished At:** %s\n- **Duration:** %s\n- **Total Requests / Probes Sent:** %d\n- **Report Generated:** %s\n\n",
		meta.Scope.ScanID, startedStr, finishedStr, durationStr, meta.Metrics.TotalRequests, meta.GeneratedAt.Format("2006-01-02 15:04 UTC")); err != nil {
		return err
	}
	if _, err := fmt.Fprintf(w, "## Scope\n\n"); err != nil {
		return err
	}
	for _, t := range meta.Scope.Targets {
		if _, err := fmt.Fprintf(w, "- %s\n", t); err != nil {
			return err
		}
	}
	if meta.ScanDiff != nil {
		if _, err := io.WriteString(w, scanDiffMarkdown(meta.ScanDiff)); err != nil {
			return err
		}
	}
	if hasAttackChains(meta.RootCauseGroups) {
		if _, err := io.WriteString(w, attackChainsMarkdown(meta.RootCauseGroups)); err != nil {
			return err
		}
	}
	if len(meta.Coverage) > 0 {
		if _, err := io.WriteString(w, "\n## Coverage Diagnostics\n\n"); err != nil {
			return err
		}
		for _, item := range meta.Coverage {
			detail := item.Reason
			if detail == "" && len(item.Reasons) > 0 {
				detail = strings.Join(item.Reasons, ", ")
			}
			if detail != "" {
				detail = " — " + detail
			}
			if _, err := fmt.Fprintf(w, "- **%s**: %s%s\n", item.EventType, item.Summary, detail); err != nil {
				return err
			}
		}
	}
	if len(meta.ModuleAssessments) > 0 {
		if _, err := io.WriteString(w, "\n## Module assessments\n\n"+moduleAssessmentNote+"\n\n"); err != nil {
			return err
		}
		for _, row := range meta.ModuleAssessments {
			if _, err := fmt.Fprintf(w, "- **%s**: %s. Tested / received: %s. Eligible: %s. Skipped: %s. Recorded findings: %d.\n",
				moduleAssessmentName(row.Module), moduleAssessmentState(row), moduleAssessmentFraction(row),
				moduleAssessmentCount(row, row.InputsEligible), moduleAssessmentCount(row, row.InputsSkipped), row.RecordedFindings); err != nil {
				return err
			}
			for _, item := range row.SkipReasons {
				if _, err := fmt.Fprintf(w, "  - %s: %d\n", moduleAssessmentReason(item.Reason), item.Count); err != nil {
					return err
				}
			}
		}
	}
	if len(meta.APIKeyValidations) > 0 {
		e.emit(opts, "api_keys", 20, 0)
		if _, err := io.WriteString(w, "\n## API Key / Token Validation\n\n"); err != nil {
			return err
		}
		for _, k := range meta.APIKeyValidations {
			if _, err := fmt.Fprintf(w, "### %s (%s)\n- Risk: %s\n- Remediation: %s\n\n", k.Service, credentialStatusLabel(k.Status), k.Risk, k.Remediation); err != nil {
				return err
			}
			if k.MaskedKey != "" {
				if _, err := fmt.Fprintf(w, "- Masked key: %s\n", k.MaskedKey); err != nil {
					return err
				}
				if k.Line > 0 {
					if _, err := fmt.Fprintf(w, "- Line: %d\n", k.Line); err != nil {
						return err
					}
				}
				if k.SourceFile != "" {
					if _, err := io.WriteString(w, "\nSource file:\n\n"+markdownCodeBlock("text", k.SourceFile)); err != nil {
						return err
					}
				} else if _, err := io.WriteString(w, "\n"); err != nil {
					return err
				}
			}
			if k.Details != "" {
				// Indent every line as code so a token cannot terminate a fence
				// and inject Markdown/HTML into the report.
				if _, err := fmt.Fprintf(w, "    %s\n\n", strings.ReplaceAll(k.Details, "\n", "\n    ")); err != nil {
					return err
				}
			}
		}
	}
	filter := e.builder.Filter(opts)
	e.builder.preloadRootCauseLookup(opts.ScanID)
	total, _ := e.builder.db.CountFindingsFiltered(filter)
	limit := reportFindingLimit(opts)
	displayTotal := total
	if limit > 0 && displayTotal > limit {
		displayTotal = limit
	}
	written := 0
	if _, err := io.WriteString(w, "\n## Findings\n\n"); err != nil {
		return err
	}
	err = e.builder.db.IterateFindingsFiltered(filter, func(rec storage.FindingRecord) error {
		if err := ctx.Err(); err != nil {
			return err
		}
		if limit > 0 && written >= limit {
			return errFindingLimitReached
		}
		entry, ok := e.builder.ReportFinding(rec, opts)
		if !ok {
			return nil
		}
		if _, err := io.WriteString(w, findingMarkdownForTemplate(entry, opts.Template)); err != nil {
			return err
		}
		written++
		pct := 25 + (written*70)/max(displayTotal, 1)
		e.emit(opts, "findings", pct, written)
		return nil
	})
	if errors.Is(err, errFindingLimitReached) {
		err = nil
	}
	if err == nil && len(meta.ManualLeads) > 0 {
		if _, writeErr := io.WriteString(w, "\n## Manual Leads\n\n> These leads were not automatically proven and are not bug-bounty submission ready.\n\n"); writeErr != nil {
			return writeErr
		}
		for _, lead := range meta.ManualLeads {
			if _, writeErr := io.WriteString(w, findingMarkdown(lead.Finding)); writeErr != nil {
				return writeErr
			}
		}
	}
	if err == nil && len(meta.PathDiscoveries) > 0 {
		if _, writeErr := io.WriteString(w, "\n## Directory & Path Discovery\n\n"); writeErr != nil {
			return writeErr
		}
		for _, entry := range meta.PathDiscoveries {
			if _, writeErr := fmt.Fprintf(w, "- `%s %s` -> HTTP %d (%s)\n", entry.Method, entry.URL, entry.StatusCode, entry.Signal); writeErr != nil {
				return writeErr
			}
		}
	}
	e.emit(opts, "footer", 100, written)
	return err
}

func csvRow(entry FindingEntry, cols []string) []string {
	row := make([]string, len(cols))
	for i, c := range cols {
		switch c {
		case "id":
			row[i] = fmt.Sprintf("%d", entry.ID)
		case "title":
			row[i] = entry.Title
		case "severity":
			row[i] = entry.Severity
		case "confidence":
			row[i] = entry.Confidence
		case "vuln_class":
			row[i] = entry.VulnClass
		case "cwe":
			row[i] = strings.Join(entry.CWE, "; ")
		case "owasp_top_10_2025":
			row[i] = strings.Join(entry.OWASPTop102025, "; ")
		case "endpoint_url":
			row[i] = entry.EndpointURL
		case "parameter":
			row[i] = entry.Parameter
		case "description":
			row[i] = entry.Description
		case "impact":
			row[i] = entry.Impact
		case "remediation":
			row[i] = entry.Remediation
		default:
			row[i] = ""
		}
	}
	return row
}

func (e *Exporter) emit(opts Options, section string, pct, rows int) {
	eta := ""
	if pct > 0 && pct < 100 {
		eta = fmt.Sprintf("~%ds remaining", (100-pct)/5)
	}
	e.progress(Progress{
		Format:      opts.Format,
		Section:     section,
		Percent:     pct,
		ETA:         eta,
		RowsWritten: rows,
		Template:    opts.Template,
	})
}

func max(a, b int) int {
	if a > b {
		return a
	}
	return b
}
