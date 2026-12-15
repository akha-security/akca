package main

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"

	"github.com/akha-security/akca/engine/internal/events"
)

const (
	diagnosticExampleModule = "security_headers"
	diagnosticExamplePhase  = "vuln_module_security_headers"
	diagnosticExampleSave   = "finding could not be persisted: finding proof observation already belongs to another finding"
	diagnosticExampleRun    = "module security_headers completed with execution or persistence errors"
)

func TestConsoleGroupsRepeatedModuleErrors(t *testing.T) {
	for _, tc := range []struct {
		name, mode  string
		interactive bool
		batched     bool
	}{
		{"terminal", "normal", true, false},
		{"redirected", "normal", false, true},
		{"quiet", "quiet", true, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var live bytes.Buffer
			cw := NewConsoleWriterMode(tc.mode)
			cw.out, cw.interactive = &live, tc.interactive
			writeDiagnosticTestEvents(t, cw, tc.batched)
			_, summary := captureCLIOutput(t, func() { printSummary(cw, "fixture.html") })
			if got := live.String(); strings.Contains(got, diagnosticExampleSave) || strings.Contains(got, diagnosticExampleRun) {
				t.Errorf("duplicate raw diagnostics rendered live: %q", got)
			}
			if tc.mode != "quiet" && !strings.Contains(live.String(), "FAILED") {
				t.Errorf("failed phase label missing: %q", live.String())
			}
			if tc.interactive && tc.mode != "quiet" {
				for _, label := range []string{"Diagnostics", "Findings not saved: 1", "Module failures: 1", "--verbose"} {
					if !strings.Contains(summary, label) {
						t.Errorf("missing summary label %q", label)
					}
				}
			} else if !strings.Contains(summary, "unsaved_findings=1 module_failures=1") {
				t.Errorf("missing concise result counters: %q", summary)
			}
			if cw.scanStatus != "PARTIAL" {
				t.Errorf("scan state changed: %q", cw.scanStatus)
			}
		})
	}
}

func TestConsolePreservesVerboseAndUnexpectedErrors(t *testing.T) {
	var out bytes.Buffer
	cw := NewConsoleWriterMode("verbose")
	cw.out, cw.interactive = &out, false
	writeDiagnosticTestEvents(t, cw, false)
	if !strings.Contains(out.String(), diagnosticExampleSave) || !strings.Contains(out.String(), diagnosticExampleRun) {
		t.Fatalf("verbose lost original diagnostics: %q", out.String())
	}

	const diskFailure = "finding could not be persisted: disk is full"
	out.Reset()
	cw = NewConsoleWriter()
	cw.out, cw.interactive = &out, false
	if err := cw.WriteEvent(events.Event{Type: "scan_error", Message: diskFailure, Payload: map[string]interface{}{
		"module": diagnosticExampleModule, "vuln_class": "security_headers",
	}}); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), diskFailure) {
		t.Fatalf("unexpected storage failure should remain visible: %q", out.String())
	}
}

func writeDiagnosticTestEvents(t *testing.T, cw *ConsoleWriter, grouped bool) {
	t.Helper()
	sequence := []events.Event{
		{Type: "phase_started", Payload: map[string]interface{}{"phase": diagnosticExamplePhase, "module": diagnosticExampleModule}},
		{Type: "scan_error", Message: diagnosticExampleSave, Payload: map[string]interface{}{"module": diagnosticExampleModule, "vuln_class": "security_headers"}},
		{Type: "scan_error", Message: diagnosticExampleRun, Payload: map[string]interface{}{"phase": diagnosticExamplePhase, "module": diagnosticExampleModule}},
		{Type: "phase_finished", Payload: map[string]interface{}{"phase": diagnosticExamplePhase, "module": diagnosticExampleModule, "status": "failed"}},
		{Type: "scan_finished", Payload: map[string]interface{}{"status": "partial"}},
	}
	if grouped {
		batch, err := json.Marshal(sequence)
		if err != nil {
			t.Fatal(err)
		}
		sequence = []events.Event{{Type: "event_batch", Payload: map[string]interface{}{"events": json.RawMessage(batch)}}}
	}
	for _, e := range sequence {
		if err := cw.WriteEvent(e); err != nil {
			t.Fatal(err)
		}
	}
}
