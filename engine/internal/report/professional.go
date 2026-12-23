package report

import (
	_ "embed"
	"fmt"
	"html/template"
	"math"
	"net/url"
	"strings"
)

//go:embed professional.css
var professionalReportCSS string

func computeRiskPosture(bySeverity map[string]int, partial bool, total int) (int, string, string) {
	if partial && total == 0 {
		return 0, "Inconclusive", "risk-medium"
	}
	if total == 0 {
		return 0, "Clean", "risk-ok"
	}
	raw := bySeverity["critical"]*35 + bySeverity["high"]*20 + bySeverity["medium"]*10 + bySeverity["low"]*4 + bySeverity["info"]
	if raw > 100 {
		raw = 100
	}
	switch {
	case bySeverity["critical"] > 0 || raw >= 75:
		return raw, "Critical Risk", "risk-critical"
	case bySeverity["high"] > 0 || raw >= 50:
		return raw, "High Risk", "risk-high"
	case bySeverity["medium"] > 0 || raw >= 25:
		return raw, "Moderate Risk", "risk-medium"
	case bySeverity["low"] > 0:
		return raw, "Low Risk", "risk-low"
	default:
		return raw, "Informational", "risk-low"
	}
}

func severityDonutSVG(bySeverity map[string]int, total int) string {
	const (
		cx, cy = 90.0, 90.0
		r      = 66.0
		stroke = 20.0
	)
	circ := 2 * math.Pi * r
	var b strings.Builder
	fmt.Fprintf(&b, `<svg class="donut-svg" viewBox="0 0 180 180" role="img" aria-label="Findings severity distribution">`)
	fmt.Fprintf(&b, `<circle cx="%.0f" cy="%.0f" r="%.0f" fill="none" stroke="#e2e8f0" stroke-width="%.0f"/>`, cx, cy, r, stroke)
	if total > 0 {
		specs := []struct {
			key   string
			color string
		}{
			{"critical", "#dc2626"},
			{"high", "#ea580c"},
			{"medium", "#d97706"},
			{"low", "#2563eb"},
			{"info", "#64748b"},
		}
		offset := 0.0
		for _, s := range specs {
			count := bySeverity[s.key]
			if count <= 0 {
				continue
			}
			arcLen := (float64(count) / float64(total)) * circ
			fmt.Fprintf(&b, `<circle cx="%.0f" cy="%.0f" r="%.0f" fill="none" stroke="%s" stroke-width="%.0f" stroke-dasharray="%.2f %.2f" stroke-dashoffset="%.2f" transform="rotate(-90 %.0f %.0f)"/>`,
				cx, cy, r, s.color, stroke, arcLen, circ, -offset, cx, cy)
			offset += arcLen
		}
	}
	fmt.Fprintf(&b, `<text x="%.0f" y="88" text-anchor="middle" class="donut-center-num">%d</text>`, cx, total)
	fmt.Fprintf(&b, `<text x="%.0f" y="108" text-anchor="middle" class="donut-center-lbl">FINDINGS</text></svg>`, cx)
	return b.String()
}

func severityBarsHTML(bySeverity map[string]int, total int) string {
	specs := []struct {
		key, label string
	}{
		{"critical", "Critical"},
		{"high", "High"},
		{"medium", "Medium"},
		{"low", "Low"},
		{"info", "Info"},
	}
	var b strings.Builder
	b.WriteString(`<div class="sev-bars">`)
	for _, s := range specs {
		count := bySeverity[s.key]
		pct := 0.0
		if total > 0 && count > 0 {
			pct = float64(count) / float64(total) * 100
		}
		fmt.Fprintf(&b, `<div class="sev-bar-row"><span class="sev-bar-name">%s</span><div class="sev-bar-track"><div class="sev-bar-fill sev-%s" style="width:%.1f%%"></div></div><span class="sev-bar-val">%d (%.0f%%)</span></div>`,
			s.label, s.key, pct, count, pct)
	}
	b.WriteString(`</div>`)
	return b.String()
}

func executiveBriefHTML(meta Document, riskLabel string) string {
	total := meta.Metrics.TotalFindings
	crit := meta.Metrics.BySeverity["critical"]
	high := meta.Metrics.BySeverity["high"]
	med := meta.Metrics.BySeverity["medium"]
	low := meta.Metrics.BySeverity["low"]
	var narrative string
	switch {
	case meta.Partial && total == 0:
		narrative = fmt.Sprintf("This assessment was partially completed across %d discovered endpoint(s) with no reportable findings confirmed so far. Review coverage diagnostics before drawing conclusions.", meta.Metrics.EndpointCount)
	case total == 0:
		narrative = fmt.Sprintf("Automated assessment covered %d discovered endpoint(s) with zero reportable vulnerabilities identified. Continue periodic testing and code review as the application evolves.", meta.Metrics.EndpointCount)
	case crit > 0 || high > 0:
		narrative = fmt.Sprintf("Assessment posture is rated <strong>%s</strong> with <strong>%d reportable finding(s)</strong> across %d discovered endpoint(s) (%d critical, %d high, %d medium, %d low). Prioritize immediate remediation for critical and high-severity issues before proceeding to lower tiers.",
			template.HTMLEscapeString(riskLabel), total, meta.Metrics.EndpointCount, crit, high, med, low)
	default:
		narrative = fmt.Sprintf("Assessment posture is rated <strong>%s</strong> with <strong>%d reportable finding(s)</strong> across %d discovered endpoint(s) (%d medium, %d low). Address findings according to the recommended remediation timeline below.",
			template.HTMLEscapeString(riskLabel), total, meta.Metrics.EndpointCount, med, low)
	}
	return `<div class="exec-brief"><div><h3 class="exec-brief-title">Executive Risk Summary</h3><p>` + narrative + `</p></div>` +
		`<div><h3 class="exec-brief-title">Recommended Remediation SLA</h3><div class="sla-strip">` +
		`<div class="sla-pill sla-critical"><strong>Critical</strong><span>24–48h</span></div>` +
		`<div class="sla-pill sla-high"><strong>High</strong><span>7 days</span></div>` +
		`<div class="sla-pill sla-medium"><strong>Medium</strong><span>30 days</span></div>` +
		`<div class="sla-pill sla-low"><strong>Low</strong><span>90 days</span></div>` +
		`</div></div></div>`
}

func professionalDocStart(meta Document) string {
	esc := template.HTMLEscapeString
	target := "Assessment scope"
	if len(meta.Scope.Targets) > 0 {
		target = meta.Scope.Targets[0]
		if u, err := url.Parse(target); err == nil && u.Host != "" {
			target = u.Host
		}
		if len(meta.Scope.Targets) > 1 {
			target += fmt.Sprintf(" + %d other targets", len(meta.Scope.Targets)-1)
		}
	}
	status := "Completed"
	if meta.Partial {
		status = "Partial scan"
	}
	highest, riskClass := "None identified", "info"
	for _, severity := range []string{"critical", "high", "medium", "low", "info"} {
		if meta.Metrics.BySeverity[severity] > 0 {
			highest = map[string]string{"critical": "Critical", "high": "High", "medium": "Medium", "low": "Low", "info": "Informational"}[severity]
			riskClass = severity
			break
		}
	}
	if meta.Partial && meta.Metrics.TotalFindings == 0 {
		highest = "Inconclusive"
	}
	riskScore, riskLabel, riskPillClass := computeRiskPosture(meta.Metrics.BySeverity, meta.Partial, meta.Metrics.TotalFindings)
	title := meta.Title
	if title == "" || title == ProductName {
		title = "Application security assessment"
	}
	var b strings.Builder
	b.WriteString(`<!DOCTYPE html><html lang="en" data-theme="light"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><meta name="application-name" content="` + esc(ProductName) + `"><title>` + esc(title) + `</title><style>` + professionalReportCSS + `</style></head><body><div class="wrap">`)
	b.WriteString(`<div class="report-toolbar"><span class="toolbar-label"><strong>AKCA</strong><span>SECURITY REPORT</span><span class="toolbar-conf">CONFIDENTIAL</span></span><div class="toolbar-actions"><button type="button" id="themeToggle" class="btn-action btn-action-ghost" onclick="toggleTheme()" aria-label="Toggle dark mode">Dark mode</button><button type="button" class="btn-action btn-action-ghost" onclick="toggleAllDetails(true)">Expand all</button><button type="button" class="btn-action btn-action-ghost" onclick="toggleAllDetails(false)">Collapse all</button><button type="button" class="btn-action" onclick="window.print()">Print / PDF</button></div></div>`)
	b.WriteString(`<header class="report-header"><div class="cover-top"><div class="cover-logo-box"><img class="report-logo" src="` + reportLogoURL + `" alt="AKCA logo" width="68" height="68"></div><div class="cover-heading"><p class="eyebrow">SECURITY ASSESSMENT REPORT</p><h1>` + esc(title) + `</h1><p class="report-brand-name">AKCA Advanced Web Security Scanner</p></div></div><div class="report-cover-rule"></div><div class="report-cover-meta"><div><span>TARGET</span><strong class="report-target">` + esc(target) + `</strong></div><div class="report-date"><span>REPORT GENERATED</span><strong>` + esc(meta.GeneratedAt.Format("02 Jan 2006")) + `</strong></div><div><span>SCAN STATUS</span><strong>` + esc(status) + `</strong></div><div><span>RISK POSTURE</span><strong class="cover-pill ` + esc(riskPillClass) + `">` + esc(riskLabel) + `</strong></div></div></header>`)
	if meta.Summary != "" {
		b.WriteString(`<p class="report-intro">` + esc(meta.Summary) + `</p>`)
	}
	b.WriteString(`<nav class="report-nav" aria-label="Report sections"><a href="#overview">Overview</a>`)
	if meta.Template != TemplateExecutive && meta.Metrics.TotalFindings > 0 {
		b.WriteString(`<a href="#summary-table">Executive Summary</a>`)
	}
	b.WriteString(`<a href="#findings">Findings</a><a href="#scope">Scope</a>`)
	if meta.ScanDiff != nil {
		b.WriteString(`<a href="#scan-diff">Comparison</a>`)
	}
	if len(nonChainRootCauseGroups(meta.RootCauseGroups)) > 0 && meta.Template != TemplateExecutive {
		b.WriteString(`<a href="#root_cause">Root Causes</a>`)
	}
	if len(meta.ManualLeads) > 0 && meta.Template != TemplateExecutive {
		b.WriteString(`<a href="#manual-leads">Review leads</a>`)
	}
	if hasAttackChains(meta.RootCauseGroups) && meta.Template != TemplateExecutive {
		b.WriteString(`<a href="#attack-chains">Attack Chains</a>`)
	}
	if len(meta.Coverage) > 0 && meta.Template != TemplateExecutive {
		b.WriteString(`<a href="#coverage">Coverage</a>`)
	}
	if len(meta.ModuleAssessments) > 0 {
		b.WriteString(`<a href="#module-assessments">Module assessments</a>`)
	}
	if len(meta.TrafficEvidence) > 0 && meta.Template != TemplateExecutive {
		b.WriteString(`<a href="#traffic">HTTP evidence</a>`)
	}
	b.WriteString(`</nav>`)
	if meta.Partial {
		b.WriteString(`<div class="coverage-warning"><strong>Partial scan</strong><span>Some checks could not complete. Review coverage limitations before interpreting the results.</span></div>`)
	}
	b.WriteString(`<section id="overview" class="overview-section"><div class="section-heading"><div><span class="section-kicker">01 // EXECUTIVE OVERVIEW</span><h2>Assessment overview</h2></div><span class="scan-status`)
	if meta.Partial {
		b.WriteString(` partial`)
	}
	b.WriteString(`">` + esc(status) + `</span></div><div class="summary-grid">`)
	b.WriteString(fmt.Sprintf(`<div class="summary-stat"><span>Reportable findings</span><strong>%d</strong></div><div class="summary-stat"><span>Highest severity</span><strong class="severity-text severity-%s">%s</strong></div><div class="summary-stat"><span>Requests sent</span><strong>%d</strong></div><div class="summary-stat"><span>Discovered endpoints</span><strong>%d</strong></div>`, meta.Metrics.TotalFindings, esc(riskClass), esc(highest), meta.Metrics.TotalRequests, meta.Metrics.EndpointCount))
	b.WriteString(`</div>` + executiveBriefHTML(meta, riskLabel))

	b.WriteString(`<div class="analytics-grid"><div class="chart-card"><h3 class="analytics-title">Severity Distribution</h3><div class="donut-layout"><div class="donut-wrap">` + severityDonutSVG(meta.Metrics.BySeverity, meta.Metrics.TotalFindings) + `</div><div class="severity-summary" aria-label="Findings by severity">`)
	for _, severity := range []string{"critical", "high", "medium", "low", "info"} {
		label := map[string]string{"critical": "Critical", "high": "High", "medium": "Medium", "low": "Low", "info": "Info"}[severity]
		b.WriteString(fmt.Sprintf(`<span><span class="sev-legend-label"><i class="severity-dot severity-%s"></i>%s</span><strong>%d</strong></span>`, severity, label, meta.Metrics.BySeverity[severity]))
	}
	b.WriteString(fmt.Sprintf(`</div></div><div class="risk-meter"><div class="risk-meter-head"><span>Risk Posture Score</span><strong>%d / 100 · %s</strong></div><div class="risk-track"><div class="risk-fill" style="width:%d%%"></div></div></div></div>`, riskScore, esc(riskLabel), riskScore))

	b.WriteString(`<div class="bars-card"><h3 class="analytics-title">Risk Breakdown</h3>` + severityBarsHTML(meta.Metrics.BySeverity, meta.Metrics.TotalFindings))
	if meta.Template != TemplateExecutive {
		b.WriteString(vulnerabilityOverviewHTML(meta.Metrics))
	}
	b.WriteString(`</div></div>`)

	// Table of Contents strip
	type tocEntry struct {
		href, label string
	}
	toc := []tocEntry{{"#overview", "Overview"}}
	if meta.Template != TemplateExecutive && meta.Metrics.TotalFindings > 0 {
		toc = append(toc, tocEntry{"#summary-table", "Executive Summary"})
	}
	toc = append(toc, tocEntry{"#findings", "Detailed Findings"}, tocEntry{"#scope", "Scope & Metrics"})
	if meta.ScanDiff != nil {
		toc = append(toc, tocEntry{"#scan-diff", "Comparison"})
	}
	if len(nonChainRootCauseGroups(meta.RootCauseGroups)) > 0 && meta.Template != TemplateExecutive {
		toc = append(toc, tocEntry{"#root_cause", "Root Causes"})
	}
	if hasAttackChains(meta.RootCauseGroups) && meta.Template != TemplateExecutive {
		toc = append(toc, tocEntry{"#attack-chains", "Attack Chains"})
	}
	if len(meta.Coverage) > 0 && meta.Template != TemplateExecutive {
		toc = append(toc, tocEntry{"#coverage", "Coverage"})
	}
	if len(meta.ModuleAssessments) > 0 {
		toc = append(toc, tocEntry{"#module-assessments", "Modules"})
	}
	if len(meta.TrafficEvidence) > 0 && meta.Template != TemplateExecutive {
		toc = append(toc, tocEntry{"#traffic", "HTTP Traffic"})
	}
	b.WriteString(`<div class="toc-card" aria-label="Table of contents"><span class="toc-label">Contents</span>`)
	for i, item := range toc {
		fmt.Fprintf(&b, `<a class="toc-link" href="%s"><span class="toc-num">%02d</span>%s</a>`, item.href, i+1, esc(item.label))
	}
	b.WriteString(`</div>`)

	b.WriteString(`<details class="assessment-details"><summary>Assessment details</summary><dl class="kv"><dt>Scan ID</dt><dd><code>` + esc(meta.Scope.ScanID) + `</code></dd><dt>Report type</dt><dd>` + esc(string(meta.Template)) + `</dd>`)
	for _, detail := range []struct{ label, value string }{{"Started", meta.Metrics.StartedAt}, {"Finished", meta.Metrics.FinishedAt}, {"Duration", meta.Metrics.Duration}, {"Scanner version", meta.EngineVersion}} {
		if detail.value != "" && detail.value != "unknown" {
			b.WriteString(`<dt>` + detail.label + `</dt><dd>` + esc(detail.value) + `</dd>`)
		}
	}
	b.WriteString(`</dl></details></section>`)
	return b.String()
}

func endpointPresentation(raw string) (string, bool) {
	if len(raw) <= 160 {
		return raw, false
	}
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" {
		return raw, true
	}
	u.RawQuery, u.Fragment = "", ""
	return u.String(), true
}
