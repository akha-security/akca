package storage

import (
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"
)

func TestModuleAssessmentAggregatesHistoryWithoutLeakingInputs(t *testing.T) {
	db, err := Open(filepath.Join(t.TempDir(), "module-assessment.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if err := db.Migrate(); err != nil {
		t.Fatal(err)
	}
	const scan = "module-fixture"
	for _, id := range []string{scan, "other-scan"} {
		if err := db.EnsureScan(id); err != nil {
			t.Fatal(err)
		}
	}
	for _, item := range []struct{ scan, kind, payload string }{
		{scan, "vuln_module_finished", `{"module":"ssrf","targets_total":455,"targets_eligible":204,"targets_tested":204,"targets_skipped":251}`},
		{scan, "vuln_module_finished", `{"module":"ssrf","targets_total":18,"targets_eligible":1,"targets_tested":1,"targets_skipped":17}`},
		{scan, "vuln_module_finished", `{"module":"graphql","targets_total":473,"targets_eligible":5,"targets_tested":3,"targets_skipped":470}`},
		{scan, "module_target_finished", `{"module":"ssrf","status":"skipped","reason":"no parameter"}`},
		{scan, "module_target_finished", `{"module":"ssrf","status":"skipped","reason":"https://fixture.example.test/private?token=fixture-secret"}`},
		{scan, "vuln_module_finished", `{"module":"other","targets_total":80,"targets_tested":1}`},
		{scan, "vuln_module_finished", `{bad json`},
		{"other-scan", "vuln_module_finished", `{"module":"graphql","targets_total":99,"targets_tested":11}`},
	} {
		if err := db.SaveTimelineEvent(item.scan, item.kind, "fixture", item.payload); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := db.SaveFinding(scan, "Synthetic record", "info", "graphql_review", "fixture", "", "", .5, ""); err != nil {
		t.Fatal(err)
	}
	rows, err := db.ListModuleAssessments(scan)
	if err != nil {
		t.Fatal(err)
	}
	ssrf, gql := rows[0], rows[1]
	if ssrf.InputsTotal != 473 || ssrf.InputsTested != 205 || ssrf.InputsSkipped != 268 || ssrf.SummaryRuns != 2 || ssrf.RecordedFindings != 0 || ssrf.State != "tested" {
		t.Fatalf("bad SSRF assessment: %+v", ssrf)
	}
	if gql.InputsTotal != 473 || gql.InputsEligible != 5 || gql.InputsTested != 3 || gql.InputsSkipped != 470 || gql.RecordedFindings != 1 {
		t.Fatalf("bad GraphQL assessment: %+v", gql)
	}
	got, _ := json.Marshal(rows)
	if !strings.Contains(string(got), "no_parameter") || strings.Contains(string(got), "fixture-secret") {
		t.Fatalf("unexpected exported skip reasons: %s", got)
	}
	t.Logf("SSRF tested=%d/%d; GraphQL tested=%d/%d; no raw reason or URL exported", ssrf.InputsTested, ssrf.InputsTotal, gql.InputsTested, gql.InputsTotal)
}

func TestModuleAssessmentDistinguishesMissingActivityAndNoTest(t *testing.T) {
	db, err := Open(filepath.Join(t.TempDir(), "module-states.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if err := db.Migrate(); err != nil {
		t.Fatal(err)
	}
	const scan = "module-states"
	if err := db.EnsureScan(scan); err != nil {
		t.Fatal(err)
	}
	if err := db.SaveTimelineEvent(scan, "module_budget_planned", "", `{"module":"ssrf"}`); err != nil {
		t.Fatal(err)
	}
	rows, err := db.ListModuleAssessments(scan)
	if err != nil || rows[0].State != "activity_only" || rows[1].State != "no_record" {
		t.Fatalf("expected activity and no record: %+v, %v", rows, err)
	}
	if err := db.SaveTimelineEvent(scan, "vuln_module_finished", "", `{"module":"graphql","targets_total":1,"targets_tested":0,"targets_skipped":1}`); err != nil {
		t.Fatal(err)
	}
	rows, err = db.ListModuleAssessments(scan)
	if err != nil || rows[1].State != "not_tested" || rows[1].SummaryRuns != 1 {
		t.Fatalf("expected a summary with no test: %+v, %v", rows, err)
	}
}
