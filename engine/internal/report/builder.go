package report

import (
	"encoding/json"
	"fmt"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/akha-security/akca/engine/internal/branding"
	"github.com/akha-security/akca/engine/internal/evidencestore"
	"github.com/akha-security/akca/engine/internal/findingtext"
	"github.com/akha-security/akca/engine/internal/storage"
)

type rootCauseLookupEntry struct {
	rootCause string
	endpoints []string
}

type Builder struct {
	store           *evidencestore.Store
	db              *storage.DB
	rootCauseMu     sync.Mutex
	rootCauseByScan map[string]map[int64]rootCauseLookupEntry
}

func NewBuilder(store *evidencestore.Store, db *storage.DB) *Builder {
	return &Builder{store: store, db: db}
}

func (b *Builder) BuildMeta(opts Options) (Document, error) {
	opts.Redact = false
	doc := Document{
		SchemaVersion:   ReportSchemaVersion,
		EngineVersion:   branding.VersionLabel,
		EngineCommit:    branding.CommitSHA,
		EngineBuildDate: branding.BuildDate,
		GeneratedAt:     time.Now().UTC(),
		Template:        opts.Template,
		Format:          opts.Format,
		Partial:         opts.Partial,
		Title:           templateTitle(opts.Template),
		Summary:         templateSummary(opts.Template),
	}
	if opts.FastPartial {
		doc.Partial = true
		if opts.MaxFindings > 0 {
			doc.Warnings = append(doc.Warnings, fmt.Sprintf("Fast interrupt report: rendered at most %d findings. Additional records remain in the local database.", opts.MaxFindings))
		} else {
			doc.Warnings = append(doc.Warnings, "Fast interrupt report: secondary report sections were shortened so Ctrl+C can return promptly.")
		}
	}
	scopeSec, err := b.buildScope(opts.ScanID)
	if err != nil {
		doc.Partial = true
		doc.Warnings = append(doc.Warnings, fmt.Sprintf("scope retrieval warning: %v", err))
	}
	doc.Scope = scopeSec
	if opts.Redact {
		for i := range doc.Scope.Targets {
			doc.Scope.Targets[i] = RedactString(doc.Scope.Targets[i])
		}
		for i := range doc.Scope.InScope {
			doc.Scope.InScope[i] = RedactString(doc.Scope.InScope[i])
		}
		for i := range doc.Scope.OutOfScope {
			doc.Scope.OutOfScope[i] = RedactString(doc.Scope.OutOfScope[i])
		}
	}

	metrics, err := b.db.DashboardMetrics(opts.ScanID)
	if err != nil {
		return doc, err
	}
	b.preloadRootCauseLookup(opts.ScanID)
	if opts.FastPartial {
		doc.Metrics = metrics
	} else {
		repMetrics, err := b.reportMetrics(opts, metrics)
		if err != nil {
			doc.Partial = true
			doc.Warnings = append(doc.Warnings, fmt.Sprintf("metrics calculation warning: %v", err))
		}
		doc.Metrics = repMetrics
	}

	groups, err := b.db.ListFindingGroups(opts.ScanID, 100)
	if err != nil {
		return doc, err
	}
	doc.RootCauseGroups = groups
	if opts.Redact {
		for i := range doc.RootCauseGroups {
			doc.RootCauseGroups[i].RootCause = RedactString(doc.RootCauseGroups[i].RootCause)
			doc.RootCauseGroups[i].GroupJSON = RedactString(doc.RootCauseGroups[i].GroupJSON)
		}
	}

	var apiErr error
	if opts.Redact {
		doc.APIKeyValidations, apiErr = b.sharedCredentials(opts)
	} else {
		doc.APIKeyValidations, apiErr = b.buildAPIKeySection(opts.ScanID, false)
	}
	if apiErr != nil {
		doc.Partial = true
		doc.Warnings = append(doc.Warnings, "API key section could not load all stored records.")
	}

	traffic, err := b.buildTrafficSection(opts.ScanID, opts.Redact)
	if err != nil {
		doc.Partial = true
		doc.Warnings = append(doc.Warnings, fmt.Sprintf("traffic section warning: %v", err))
	}
	doc.TrafficEvidence = traffic

	paths, err := b.buildPathDiscoverySection(opts.ScanID, opts.Redact)
	if err != nil {
		doc.Partial = true
		doc.Warnings = append(doc.Warnings, fmt.Sprintf("path discovery section warning: %v", err))
	}
	doc.PathDiscoveries = paths

	coverage, coverageIncomplete, err := b.buildCoverageSection(opts.ScanID, opts.Redact)
	if err != nil {
		doc.Partial = true
		doc.Warnings = append(doc.Warnings, fmt.Sprintf("coverage section warning: %v", err))
	}
	doc.Coverage = coverage
	if coverageIncomplete {
		doc.Partial = true
		doc.Warnings = append(doc.Warnings, "Scan coverage contains explicit gaps; review the coverage section before treating absence of findings as assurance.")
	}

	if opts.Template == TemplateInternal || opts.Template == TemplateAppendix {
		if !opts.FastPartial {
			assessments, err := b.db.ListModuleAssessments(opts.ScanID)
			if err != nil {
				doc.Warnings = append(doc.Warnings, "Module assessment counts could not be loaded.")
			} else {
				doc.ModuleAssessments = assessments
			}
		}
		leads, err := b.buildManualLeads(opts)
		if err != nil {
			doc.Partial = true
			doc.Warnings = append(doc.Warnings, fmt.Sprintf("manual leads warning: %v", err))
		}
		doc.ManualLeads = leads
	}
	if opts.Template == TemplateAppendix {
		doc.AppendixNotes = "Technical evidence appendix - raw request/response excerpts are preserved."
	}
	if !opts.FastPartial && b.db != nil {
		if reg, rErr := b.db.ComputeScanRegression(opts.ScanID); rErr == nil && reg != nil {
			doc.ScanDiff = reg
		}
	}
	return doc, nil
}

func (b *Builder) buildCoverageSection(scanID string, redact bool) ([]CoverageEntry, bool, error) {
	const displayLimit = 5000
	counts, err := b.db.CoverageEventCounts(scanID)
	if err != nil {
		return nil, false, err
	}
	incomplete := counts.Gaps > 0
	rows, err := b.db.ListCoverageDiagnostics(scanID, displayLimit)
	if err != nil {
		return nil, incomplete, err
	}
	// Routine skips have their own quota, so they cannot displace gaps.
	skips, err := b.db.ListTimelineUI(scanID, "plugin_skipped", displayLimit)
	if err != nil {
		return nil, incomplete, err
	}
	omitted := max(0, counts.Diagnostics-len(rows)) + max(0, counts.RoutineSkips-len(skips))
	rows = append(rows, skips...)
	sort.Slice(rows, func(i, j int) bool { return rows[i].ID < rows[j].ID })
	out := make([]CoverageEntry, 0, len(rows))
	for _, row := range rows {
		var payload struct {
			Module     string   `json:"module"`
			Phase      string   `json:"phase"`
			Endpoint   string   `json:"endpoint"`
			Reason     string   `json:"reason"`
			Reasons    []string `json:"reasons"`
			ProofType  string   `json:"proof_type"`
			Confidence string   `json:"confidence"`
			Score      float64  `json:"score"`
			Configured *bool    `json:"configured"`
		}
		_ = json.Unmarshal([]byte(row.EventJSON), &payload)
		entry := CoverageEntry{
			EventType: row.EventType, Summary: row.Summary, Module: payload.Module,
			Phase: payload.Phase, Endpoint: payload.Endpoint, Reason: payload.Reason,
			Reasons: payload.Reasons, ProofType: payload.ProofType, Confidence: payload.Confidence,
			Score: payload.Score, Configured: payload.Configured,
		}
		if redact {
			entry.Summary = RedactString(entry.Summary)
			entry.Endpoint = RedactString(entry.Endpoint)
			entry.Reason = RedactString(entry.Reason)
			for i := range entry.Reasons {
				entry.Reasons[i] = RedactString(entry.Reasons[i])
			}
		}
		out = append(out, entry)
	}
	if omitted > 0 {
		out = append(out, CoverageEntry{
			EventType: "coverage_display_truncated",
			Summary:   fmt.Sprintf("%d diagnostic events were omitted from this view; completeness uses all persisted events.", omitted),
		})
	}
	return out, incomplete, nil
}

func (b *Builder) buildManualLeads(opts Options) ([]ManualLeadEntry, error) {
	confidences := opts.Confidences
	if len(confidences) == 0 {
		confidences = []string{"Confirmed", "HighConfidence", "Potential", "NeedsManualReview"}
	}
	filter := storage.FindingsFilter{
		ScanID: opts.ScanID, Confidences: confidences,
		Severities: opts.Severities, VulnClasses: opts.VulnClasses,
		FindingIDs: opts.FindingIDs, SearchQuery: opts.SearchQuery,
	}
	var out []ManualLeadEntry
	appendLead := func(rec storage.FindingRecord) error {
		if opts.Redact && !opts.FastPartial {
			if _, credential := findingCredential(rec); credential {
				return nil // displayed in the masked credential section
			}
		}
		entry := FindingFromRecord(b.recordForOutput(rec, opts.Redact), opts.Redact)
		b.enrichFindingRootCause(opts.ScanID, &entry)
		if reportableFinding(entry, opts.Template) {
			return nil
		}
		out = append(out, ManualLeadEntry{
			Finding: entry,
			Warning: "This lead was not automatically proven and must not be submitted as a bug-bounty finding.",
		})
		return nil
	}
	if opts.FastPartial {
		// Interrupt reports remain bounded, but must retain the same candidate
		// records the CLI already showed during this scan.
		filter.Limit = opts.MaxFindings
		rows, err := b.db.ListFindingsFiltered(filter)
		if err != nil {
			return nil, err
		}
		for _, rec := range rows {
			if err := appendLead(rec); err != nil {
				return nil, err
			}
		}
		return out, nil
	}
	return out, b.db.IterateFindingsFiltered(filter, appendLead)
}

func (b *Builder) buildTrafficSection(scanID string, redact bool) ([]TrafficEntry, error) {
	records, err := b.db.ListRequestResponses(scanID, 100)
	if err != nil {
		return nil, err
	}
	out := make([]TrafficEntry, 0, len(records))
	for _, rec := range records {
		rawRequest, rawResponse := storage.RawHTTPFromRecord(rec)
		if redact {
			rawRequest = RedactString(rawRequest)
			rawResponse = RedactString(rawResponse)
			rec.URL = RedactString(rec.URL)
		}
		rawRequest, _ = compactReportString(rawRequest, reportRequestEvidenceLimit)
		rawResponse, _ = compactReportString(rawResponse, reportResponseEvidenceLimit)
		out = append(out, TrafficEntry{Method: rec.Method, URL: rec.URL, StatusCode: rec.StatusCode, DurationMs: rec.DurationMs, RawRequest: rawRequest, RawResponse: rawResponse})
	}
	return out, nil
}

func (b *Builder) buildPathDiscoverySection(scanID string, redact bool) ([]PathDiscoveryEntry, error) {
	records, err := b.db.ListFuzzResultRecords(scanID, 500)
	if err != nil {
		return nil, err
	}
	seen := map[string]struct{}{}
	out := make([]PathDiscoveryEntry, 0, len(records))
	for _, rec := range records {
		var result struct {
			Signal     string `json:"signal"`
			BodyLength int    `json:"body_length"`
			IsSoft404  bool   `json:"is_soft_404"`
			IsArchive  bool   `json:"is_archive"`
		}
		if err := json.Unmarshal([]byte(rec.ResultJSON), &result); err != nil {
			continue
		}
		if result.IsSoft404 || rec.StatusCode == 404 || rec.StatusCode == 410 || rec.StatusCode <= 0 {
			continue
		}
		method := strings.ToUpper(strings.TrimSpace(rec.Method))
		if method == "" {
			method = "GET"
		}
		urlValue := rec.URL
		if redact {
			urlValue = RedactString(urlValue)
		}
		key := method + " " + urlValue
		if _, ok := seen[key]; ok {
			continue
		}
		seen[key] = struct{}{}
		out = append(out, PathDiscoveryEntry{
			Method: method, URL: urlValue, StatusCode: rec.StatusCode,
			Category: rec.Category, Signal: result.Signal, BodyLength: result.BodyLength,
			IsArchive: result.IsArchive,
		})
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].IsArchive != out[j].IsArchive {
			return out[i].IsArchive
		}
		if out[i].StatusCode != out[j].StatusCode {
			return out[i].StatusCode < out[j].StatusCode
		}
		return out[i].URL < out[j].URL
	})
	return out, nil
}

func (b *Builder) buildScope(scanID string) (ScopeSection, error) {
	sec := ScopeSection{ScanID: scanID}
	cfg, err := b.db.GetScanConfig(scanID)
	if err != nil {
		return sec, err
	}
	var parsed struct {
		Targets []string `json:"targets"`
	}
	if err := json.Unmarshal([]byte(cfg), &parsed); err != nil {
		return sec, err
	}
	sec.Targets = parsed.Targets
	return sec, nil
}

func (b *Builder) buildAPIKeySection(scanID string, redact bool) ([]APIKeySection, error) {
	recs, err := b.db.ListAPIKeyValidationRecords(scanID, 200)
	if err != nil {
		return nil, err
	}
	out := make([]APIKeySection, 0, len(recs))
	for _, rec := range recs {
		details := localAPIKeyDetails(rec.ResultJSON)
		out = append(out, APIKeySection{
			Service:     rec.Service,
			Status:      rec.Status,
			Risk:        APIKeyRisk(rec.Status, rec.Service),
			Remediation: APIKeyRemediation(rec.Status, rec.Service),
			Details:     details,
		})
	}
	return out, nil
}

func FindingFromRecord(rec storage.FindingRecord, redact bool) FindingEntry {
	desc := stripEmbeddedEvidence(rec.Description)
	if desc == "" {
		desc = rec.Summary
	}
	httpEv := httpEvidenceFromRecord(rec)
	httpEv.ProofSatisfied = storedProofEligible(rec.VulnClass, httpEv)
	cwe, owasp := taxonomyFor(rec.VulnClass, httpEv.Signal)
	entry := FindingEntry{
		ID:                rec.ID,
		Title:             findingtext.DisplayTitle(rec.VulnClass, rec.Title),
		Summary:           rec.Summary,
		Description:       desc,
		Severity:          rec.Severity,
		Confidence:        rec.Confidence,
		ConfidenceScore:   rec.ConfidenceScore,
		ConfidenceExplain: confidenceExplanation(rec.Confidence),
		VulnClass:         rec.VulnClass,
		CWE:               cwe,
		OWASPTop102025:    owasp,
		EndpointURL:       rec.EndpointURL,
		Parameter:         rec.Parameter,
		ReproductionSteps: defaultReproduction(rec),
		Impact:            defaultImpact(rec),
		Remediation:       defaultRemediation(rec),
		HTTPEvidence:      httpEv,
		ReplayCommand:     replayCommandForRecord(rec),
	}
	if httpEv.ProofType != "" {
		entry.EvidenceSummary = fmt.Sprintf("%s proof under policy %s (%d observations)",
			httpEv.ProofType, httpEv.ProofPolicy, len(httpEv.Observations))
	}
	if !httpEv.ProofSatisfied {
		entry.ConfidenceExplain = "Stored confidence label is not backed by a satisfied proof policy; this record is quarantined for manual review."
	}
	if rec.Parameter == "" && httpEv.Parameter != "" {
		entry.Parameter = httpEv.Parameter
	}
	if rec.EndpointURL != "" {
		entry.AffectedInstances = []string{rec.EndpointURL}
	}
	entry.VerificationTrace = buildVerificationTrace(entry)
	return entry
}

func (b *Builder) preloadRootCauseLookup(scanID string) {
	if b == nil || b.db == nil || scanID == "" {
		return
	}
	lookup := make(map[int64]rootCauseLookupEntry)
	if groups, err := b.db.ListFindingGroups(scanID, 500); err == nil {
		for _, rec := range groups {
			var g struct {
				FindingIDs []int64  `json:"finding_ids"`
				Endpoints  []string `json:"endpoints"`
				ChainType  string   `json:"chain_type"`
			}
			if json.Unmarshal([]byte(rec.GroupJSON), &g) != nil || g.ChainType != "" {
				continue
			}
			for _, fid := range g.FindingIDs {
				if _, exists := lookup[fid]; !exists {
					lookup[fid] = rootCauseLookupEntry{
						rootCause: rec.RootCause,
						endpoints: append([]string(nil), g.Endpoints...),
					}
				}
			}
		}
	}
	b.rootCauseMu.Lock()
	if b.rootCauseByScan == nil {
		b.rootCauseByScan = make(map[string]map[int64]rootCauseLookupEntry)
	}
	b.rootCauseByScan[scanID] = lookup
	b.rootCauseMu.Unlock()
}

func (b *Builder) enrichFindingRootCause(scanID string, entry *FindingEntry) {
	if b == nil || entry == nil || entry.ID <= 0 || scanID == "" {
		return
	}
	b.rootCauseMu.Lock()
	lookup := b.rootCauseByScan[scanID]
	b.rootCauseMu.Unlock()

	if info, ok := lookup[entry.ID]; ok {
		entry.RootCause = info.rootCause
		if len(info.endpoints) > len(entry.AffectedInstances) {
			entry.AffectedInstances = append([]string(nil), info.endpoints...)
		}
		entry.VerificationTrace = buildVerificationTrace(*entry)
	}
}

// ReportFinding is the single submission gate used by every output format.
// Confidence labels are presentation metadata, not proof: a finding can only
// enter the primary report when its stored evidence satisfies the proof policy.
func (b *Builder) ReportFinding(rec storage.FindingRecord, opts Options) (FindingEntry, bool) {
	redact := false
	entry := FindingFromRecord(b.recordForOutput(rec, redact), redact)
	b.enrichFindingRootCause(opts.ScanID, &entry)
	return entry, reportableFinding(entry, opts.Template)
}

func reportableFinding(entry FindingEntry, template TemplateKind) bool {
	if !entry.HTTPEvidence.ProofSatisfied {
		return false
	}
	if template == TemplateHackerOne || template == TemplateBugcrowd {
		return strings.EqualFold(entry.Confidence, "Confirmed")
	}
	return strings.EqualFold(entry.Confidence, "Confirmed") ||
		strings.EqualFold(entry.Confidence, "HighConfidence")
}

func (b *Builder) CountReportableFindings(opts Options) int {
	count := 0
	_ = b.db.IterateFindingsFiltered(b.Filter(opts), func(rec storage.FindingRecord) error {
		if _, ok := b.ReportFinding(rec, opts); ok {
			count++
		}
		return nil
	})
	return count
}

func (b *Builder) reportMetrics(opts Options, base storage.DashboardMetrics) (storage.DashboardMetrics, error) {
	base.TotalFindings = 0
	base.BySeverity = map[string]int{}
	base.ByConfidence = map[string]int{}
	base.ByVulnClass = map[string]int{}
	err := b.db.IterateFindingsFiltered(b.Filter(opts), func(rec storage.FindingRecord) error {
		entry, ok := b.ReportFinding(rec, opts)
		if !ok {
			return nil
		}
		base.TotalFindings++
		base.BySeverity[entry.Severity]++
		base.ByConfidence[entry.Confidence]++
		base.ByVulnClass[entry.VulnClass]++
		return nil
	})
	return base, err
}

func (b *Builder) Filter(opts Options) storage.FindingsFilter {
	confidences := opts.Confidences
	if len(confidences) == 0 {
		// Bug-bounty output is proof-only by default. Developer/internal
		// reports may also include the strong but not exploit-confirmed tier.
		if opts.Template == TemplateHackerOne || opts.Template == TemplateBugcrowd {
			confidences = []string{"Confirmed"}
		} else {
			confidences = []string{"Confirmed", "HighConfidence"}
		}
	}
	return storage.FindingsFilter{
		ScanID:      opts.ScanID,
		Severities:  opts.Severities,
		Confidences: confidences,
		VulnClasses: opts.VulnClasses,
		FindingIDs:  opts.FindingIDs,
		SearchQuery: opts.SearchQuery,
	}
}

func templateTitle(t TemplateKind) string {
	return ProductName
}

func templateSummary(t TemplateKind) string {
	switch t {
	case TemplateExecutive:
		return "High-level overview of identified security issues, business impact, and prioritized remediation."
	case TemplateAppendix:
		return "Detailed technical evidence supporting findings from the automated scan."
	default:
		return "Assessment findings, supporting evidence, and remediation guidance for the scanned scope."
	}
}

func confidenceExplanation(label string) string {
	switch label {
	case "Confirmed":
		return "Verified with deterministic evidence (e.g., callback, error-based proof, or replay confirmation)."
	case "HighConfidence":
		return "Strong indicators with multiple corroborating signals; manual validation recommended."
	case "Potential":
		return "Heuristic or behavioral match; requires manual confirmation before submission."
	default:
		return "Insufficient automated verification; treat as lead until manually validated."
	}
}

func defaultReproduction(rec storage.FindingRecord) []string {
	steps := []string{
		"Open a browser or HTTP client scoped to the authorized target.",
	}
	if rec.EndpointURL != "" {
		steps = append(steps, fmt.Sprintf("Navigate to %s", rec.EndpointURL))
	}
	if rec.Parameter != "" {
		steps = append(steps, fmt.Sprintf("Modify parameter %q with the payload described in evidence.", rec.Parameter))
	} else {
		steps = append(steps, "Replay the request shown in the evidence section.")
	}
	steps = append(steps, "Observe the response for the vulnerability indicator described in the finding.")
	return steps
}

func defaultImpact(rec storage.FindingRecord) string {
	switch strings.ToLower(rec.Severity) {
	case "critical":
		return "Critical impact — may lead to full compromise, data exfiltration, or unauthorized administrative access."
	case "high":
		return "High impact — significant confidentiality, integrity, or availability risk to the application or users."
	case "medium":
		return "Medium impact — limited exploitation scope but meaningful security weakness."
	case "low":
		return "Low impact — defense-in-depth issue or limited exploitability."
	default:
		return "Impact depends on deployment context; review evidence and business logic."
	}
}

func defaultRemediation(rec storage.FindingRecord) string {
	switch strings.ToLower(rec.VulnClass) {
	case "xss", "cross_site_scripting":
		return "Encode output contextually, enforce CSP, and validate/sanitize user input."
	case "sqli", "sql_injection":
		return "Use parameterized queries/ORM bindings; deny list-based input concatenation."
	case "ssrf":
		return "Restrict outbound requests, block metadata IPs, and validate URL schemes/hosts."
	case "idor", "bfla":
		return "Enforce object-level authorization on every sensitive action."
	default:
		return "Apply vendor security guidance and fix the root cause identified in evidence."
	}
}
