package main

import (
	"bytes"
	"strings"
	"testing"

	"github.com/akha-security/akca/engine/internal/events"
)

func TestPreliminaryConsoleRowsArePresentationOnly(t *testing.T) {
	modules := []string{"security_headers", "cookie_security", "sensitive_data", "secret_exposure", "vulnerable_components", "script_source", "client_ssti"}
	for _, module := range modules {
		for _, status := range []string{"failed", "partial", "skipped", "completed"} {
			for _, interactive := range []bool{false, true} {
				t.Run(module+"/"+status+map[bool]string{false: "/redirected", true: "/interactive"}[interactive], func(t *testing.T) {
					var b bytes.Buffer
					cw := NewConsoleWriterMode("normal")
					cw.out, cw.interactive = &b, interactive
					payload := map[string]interface{}{"phase": "vuln_module_" + module, "stage": "priority", "status": status, "module_index": 1, "module_total": 7}
					for _, kind := range []string{"phase_started", "phase_finished"} {
						e := events.Event{Type: kind, Payload: payload}
						if cw.eventNeedsProgressClose(e) {
							t.Fatal("hidden row interrupts live progress")
						}
						if err := cw.WriteEvent(e); err != nil {
							t.Fatal(err)
						}
					}
					if b.Len() != 0 {
						t.Fatalf("preliminary rows leaked: %q", b.String())
					}
					if cw.moduleCompleted != 1 || cw.moduleTotal != 7 || cw.phaseIndex != 0 {
						t.Fatal("accounting changed or hidden row consumed visible number")
					}
					if payload["status"] != status || payload["stage"] != "priority" {
						t.Fatal("event modified")
					}
				})
			}
		}
	}
}

func TestPriorityConsoleKeepsLaterPassVerboseAndErrors(t *testing.T) {
	for _, tc := range []struct{ mode, stage, module string }{{"normal", "followup", "security_headers"}, {"normal", "all", "security_headers"}, {"normal", "", "security_headers"}, {"verbose", "priority", "security_headers"}, {"normal", "priority", "ssrf"}} {
		t.Run(tc.mode+"/"+tc.stage+"/"+tc.module, func(t *testing.T) {
			var b bytes.Buffer
			cw := NewConsoleWriterMode(tc.mode)
			cw.out = &b
			cw.interactive = false
			payload := map[string]interface{}{"phase": "vuln_module_" + tc.module, "stage": tc.stage, "status": "partial"}
			for _, kind := range []string{"phase_started", "phase_finished"} {
				if err := cw.WriteEvent(events.Event{Type: kind, Payload: payload}); err != nil {
					t.Fatal(err)
				}
			}
			if !strings.Contains(b.String(), "PHASE START") || !strings.Contains(b.String(), "PHASE PARTIAL") {
				t.Fatalf("required lifecycle missing: %q", b.String())
			}
		})
	}
	var b bytes.Buffer
	cw := NewConsoleWriterMode("normal")
	cw.out = &b
	if err := cw.WriteEvent(events.Event{Type: "scan_error", Message: "actual failure", Payload: map[string]interface{}{"stage": "priority", "phase": "vuln_module_security_headers"}}); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(b.String(), "actual failure") {
		t.Fatal("real error hidden")
	}
}
