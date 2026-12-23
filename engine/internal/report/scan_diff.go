package report

import (
	"fmt"
	"html/template"
	"strings"

	"github.com/akha-security/akca/engine/internal/storage"
)

func scanDiffHTML(diff *storage.ScanRegression) string {
	if diff == nil {
		return ""
	}
	var b strings.Builder
	b.WriteString(`<div class="card">`)
	fmt.Fprintf(&b, `<p>Compared against previous scan <code>%s</code>: <strong>%d new</strong> · <strong>%d resolved</strong> · <strong>%d persisting</strong> · <strong>%d changed</strong>.</p>`,
		template.HTMLEscapeString(diff.PreviousScanID),
		diff.NewCount, diff.ResolvedCount, diff.PersistingCount, diff.ChangedCount)
	fmt.Fprintf(&b, `<div class="scan-diff-kpis">`+
		`<div class="scan-diff-kpi diff-new"><strong>%d</strong><span>New</span></div>`+
		`<div class="scan-diff-kpi diff-resolved"><strong>%d</strong><span>Resolved</span></div>`+
		`<div class="scan-diff-kpi diff-changed"><strong>%d</strong><span>Changed</span></div>`+
		`<div class="scan-diff-kpi diff-persisting"><strong>%d</strong><span>Persisting</span></div>`+
		`</div>`,
		diff.NewCount, diff.ResolvedCount, diff.ChangedCount, diff.PersistingCount)

	writeBucket := func(label string, items []storage.RegressionFindingRef, collapsible bool) {
		if len(items) == 0 {
			return
		}
		if collapsible {
			fmt.Fprintf(&b, `<details class="technical-details"><summary>%s (%d)</summary>`, template.HTMLEscapeString(label), len(items))
		} else {
			fmt.Fprintf(&b, `<h4>%s (%d)</h4>`, template.HTMLEscapeString(label), len(items))
		}
		b.WriteString(`<div class="table-scroll"><table class="data"><thead><tr><th>Severity</th><th>Title</th><th>Endpoint</th><th>Parameter</th></tr></thead><tbody>`)
		limit := len(items)
		if limit > 50 {
			limit = 50
		}
		for _, item := range items[:limit] {
			sevKey := strings.ToLower(strings.TrimSpace(item.Severity))
			sev := item.Severity
			if item.PreviousSeverity != "" && !strings.EqualFold(item.PreviousSeverity, item.Severity) {
				sev = item.PreviousSeverity + " -> " + item.Severity
			}
			fmt.Fprintf(&b, `<tr><td><span class="badge badge-%s">%s</span></td><td>%s</td><td>%s</td><td>%s</td></tr>`,
				template.HTMLEscapeString(sevKey),
				template.HTMLEscapeString(sev),
				template.HTMLEscapeString(item.Title),
				template.HTMLEscapeString(item.EndpointURL),
				template.HTMLEscapeString(item.Parameter))
		}
		b.WriteString(`</tbody></table></div>`)
		if collapsible {
			b.WriteString(`</details>`)
		}
	}
	writeBucket("New findings", diff.NewFindings, false)
	writeBucket("Changed findings", diff.ChangedFindings, false)
	writeBucket("Resolved findings", diff.ResolvedFindings, false)
	writeBucket("Persisting findings", diff.PersistingFindings, true)
	b.WriteString(`</div>`)
	return b.String()
}

func scanDiffMarkdown(diff *storage.ScanRegression) string {
	if diff == nil {
		return ""
	}
	var b strings.Builder
	fmt.Fprintf(&b, "\n## Scan-over-Scan Comparison\n\n- **Previous Scan:** `%s`\n- **New:** %d | **Resolved:** %d | **Persisting:** %d | **Changed:** %d\n\n",
		diff.PreviousScanID, diff.NewCount, diff.ResolvedCount, diff.PersistingCount, diff.ChangedCount)
	writeList := func(label string, items []storage.RegressionFindingRef) {
		if len(items) == 0 {
			return
		}
		fmt.Fprintf(&b, "### %s (%d)\n\n", label, len(items))
		limit := len(items)
		if limit > 25 {
			limit = 25
		}
		for _, item := range items[:limit] {
			fmt.Fprintf(&b, "- **[%s]** %s — `%s`", strings.ToUpper(item.Severity), item.Title, item.EndpointURL)
			if item.Parameter != "" {
				fmt.Fprintf(&b, " (`%s`)", item.Parameter)
			}
			b.WriteString("\n")
		}
		b.WriteString("\n")
	}
	writeList("New Findings", diff.NewFindings)
	writeList("Changed Findings", diff.ChangedFindings)
	writeList("Resolved Findings", diff.ResolvedFindings)
	return b.String()
}
