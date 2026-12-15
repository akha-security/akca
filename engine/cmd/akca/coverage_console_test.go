package main

import (
	"bytes"
	"strings"
	"testing"

	"github.com/akha-security/akca/engine/internal/events"
)

func TestModulePartialConsoleDiagnostics(t *testing.T) {
	const reason = "module coverage incomplete: Module cookie_security tested 26 target(s); 1 target(s) were blocked"
	for _, mode := range []string{"normal", "verbose"} {
		for _, interactive := range []bool{false, true} {
			t.Run(mode+map[bool]string{false: "/redirected", true: "/interactive"}[interactive], func(t *testing.T) {
				var output bytes.Buffer
				cw := NewConsoleWriterMode(mode)
				cw.out, cw.interactive = &output, interactive
				payload := map[string]interface{}{"phase": "vuln_module_cookie_security", "module": "cookie_security", "status": "partial", "reason": reason}
				if err := cw.WriteEvent(events.Event{Type: "phase_finished", Payload: payload}); err != nil {
					t.Fatal(err)
				}
				if !strings.Contains(output.String(), "PARTIAL") {
					t.Fatalf("partial status lost: %q", output.String())
				}
				if strings.Contains(output.String(), reason) != (mode == "verbose") {
					t.Fatalf("unexpected diagnostic visibility: %q", output.String())
				}
				if payload["reason"] != reason || payload["status"] != "partial" {
					t.Fatal("event mutated")
				}
			})
		}
	}
}

func TestCoverageConsolePreservesAccountingAndRealErrors(t *testing.T) {
	for _, mode := range []string{"normal", "quiet", "verbose"} {
		t.Run(mode, func(t *testing.T) {
			var output bytes.Buffer
			cw := NewConsoleWriterMode(mode)
			cw.out = &output
			if err := cw.WriteEvent(events.Event{Type: "scan_error", Message: "connection refused"}); err != nil {
				t.Fatal(err)
			}
			if !strings.Contains(output.String(), "connection refused") {
				t.Fatal("real error hidden")
			}
		})
	}
	var output bytes.Buffer
	cw := NewConsoleWriterMode("normal")
	cw.out = &output
	if err := cw.WriteEvent(events.Event{Type: "coverage_gap", Message: "module coverage incomplete"}); err != nil {
		t.Fatal(err)
	}
	if cw.coverageGaps != 1 || output.Len() != 0 {
		t.Fatalf("count=%d output=%q", cw.coverageGaps, output.String())
	}
}
