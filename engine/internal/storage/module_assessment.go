package storage

import (
	"encoding/json"
	"sort"
	"strings"
)

type AssessmentReasonCount struct {
	Reason string `json:"reason"`
	Count  int64  `json:"count"`
}

// ModuleAssessment is a read-only summary of stored events. Input counts refer to
// module work records, not unique endpoints or proof of an absence of vulnerabilities.
type ModuleAssessment struct {
	Module           string                  `json:"module"`
	State            string                  `json:"state"`
	SummaryRuns      int64                   `json:"summary_runs"`
	InputsTotal      int64                   `json:"inputs_total"`
	InputsEligible   int64                   `json:"inputs_eligible"`
	InputsTested     int64                   `json:"inputs_tested"`
	InputsSkipped    int64                   `json:"inputs_skipped"`
	RecordedFindings int64                   `json:"recorded_findings"`
	SkipReasons      []AssessmentReasonCount `json:"skip_reasons"`
}

func (db *DB) ListModuleAssessments(scanID string) ([]ModuleAssessment, error) {
	result := []ModuleAssessment{
		{Module: "ssrf", State: "no_record", SkipReasons: []AssessmentReasonCount{}},
		{Module: "graphql", State: "no_record", SkipReasons: []AssessmentReasonCount{}},
	}
	reasons := [2]map[string]int64{{}, {}}
	err := db.collectModuleAssessmentEvents(scanID, result, reasons)
	if err != nil {
		return nil, err
	}
	for i := range result {
		row := &result[i]
		if row.SummaryRuns > 0 {
			row.State = "not_tested"
			if row.InputsTested > 0 {
				row.State = "tested"
			}
		}
		for code, count := range reasons[i] {
			row.SkipReasons = append(row.SkipReasons, AssessmentReasonCount{Reason: code, Count: count})
		}
		sort.Slice(row.SkipReasons, func(a, b int) bool {
			left, right := row.SkipReasons[a], row.SkipReasons[b]
			if left.Count != right.Count {
				return left.Count > right.Count
			}
			return left.Reason < right.Reason
		})
	}
	err = db.conn.QueryRow(`
WITH classified AS (
  SELECT lower(coalesce(vuln_class, '')) AS class,
         CASE WHEN json_valid(evidence_json) THEN lower(json_extract(evidence_json, '$.module')) END AS module
  FROM findings WHERE scan_id = ?
)
SELECT
  count(CASE WHEN module IN ('ssrf','blind_ssrf') OR class IN ('ssrf','blind_ssrf') OR class GLOB 'ssrf[_-]*' THEN 1 END),
  count(CASE WHEN module = 'graphql' OR class = 'graphql' OR class GLOB 'graphql[_-]*' THEN 1 END)
FROM classified`, scanID).Scan(&result[0].RecordedFindings, &result[1].RecordedFindings)
	if err != nil {
		return nil, err
	}
	return result, nil
}

func (db *DB) collectModuleAssessmentEvents(scanID string, result []ModuleAssessment, reasons [2]map[string]int64) error {
	rows, err := db.conn.Query(`
SELECT event_type, event_json FROM timeline_events
WHERE scan_id = ?
  AND event_type IN ('vuln_module_finished','module_target_finished','module_budget_planned','plugin_skipped')
  AND (CASE WHEN json_valid(event_json) THEN lower(json_extract(event_json,'$.module')) END) IN ('ssrf','graphql')`, scanID)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var kind, payload string
		if err := rows.Scan(&kind, &payload); err != nil {
			return err
		}
		var event struct {
			Module   string `json:"module"`
			Status   string `json:"status"`
			Reason   string `json:"reason"`
			Total    *int64 `json:"targets_total"`
			Eligible int64  `json:"targets_eligible"`
			Tested   *int64 `json:"targets_tested"`
			Skipped  int64  `json:"targets_skipped"`
		}
		if json.Unmarshal([]byte(payload), &event) != nil {
			continue
		}
		i := 0
		if strings.EqualFold(event.Module, "graphql") {
			i = 1
		}
		row := &result[i]
		row.State = "activity_only"
		if kind == "module_target_finished" && event.Status == "skipped" {
			reasons[i][assessmentReason(event.Reason)]++
		}
		if kind == "vuln_module_finished" && event.Total != nil && event.Tested != nil &&
			*event.Total >= 0 && *event.Tested >= 0 && *event.Tested <= *event.Total {
			row.SummaryRuns++
			row.InputsTotal += *event.Total
			row.InputsEligible += min(*event.Total, max(0, event.Eligible))
			row.InputsTested += *event.Tested
			row.InputsSkipped += min(*event.Total, max(0, event.Skipped))
		}
	}
	return rows.Err()
}

func assessmentReason(raw string) string {
	reason := strings.ToLower(strings.TrimSpace(raw))
	switch {
	case reason == "no parameter":
		return "no_parameter"
	case strings.Contains(reason, "no applicable") || strings.Contains(reason, "not applicable"):
		return "not_applicable"
	case strings.Contains(reason, "budget"):
		return "budget"
	default:
		return "other"
	}
}
