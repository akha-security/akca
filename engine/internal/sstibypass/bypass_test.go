package sstibypass

import (
	"strings"
	"testing"

	"github.com/akha-security/akca/engine/internal/payloadgen"
)

func TestEsotericPayloadsPython(t *testing.T) {
	out := EsotericPayloads(payloadgen.TechHints{Framework: "Flask"})
	if len(out) < 2 {
		t.Fatalf("expected python bypass payloads, got %d", len(out))
	}
}

func TestSafePayloadsAreNonDestructive(t *testing.T) {
	if out := SafePayloads(payloadgen.TechHints{}); len(out) != 0 {
		t.Fatalf("unfingerprinted targets must not receive stack-specific SSTI probes: %+v", out)
	}
	for _, tech := range []payloadgen.TechHints{
		{Framework: "Flask"},
		{Framework: "Mako"},
		{Framework: "Tornado"},
		{Framework: "Twig"},
		{Framework: "Rails"},
		{Framework: "Freemarker"},
		{Framework: "Velocity"},
		{Framework: "Spring"},
		{Framework: "Smarty"},
		{Framework: "Express"},
	} {
		out := SafePayloads(tech)
		if len(out) == 0 {
			t.Fatalf("expected non-empty safe SSTI probes for %+v", tech)
		}
		for _, p := range out {
			lower := strings.ToLower(p.Value)
			for _, dangerous := range []string{"popen", "system", "exec", "subclasses", "runtime", "execute"} {
				if strings.Contains(lower, dangerous) {
					t.Fatalf("safe payload for %+v contains execution primitive %q: %q", tech, dangerous, p.Value)
				}
			}
		}
	}
}

func TestAnalyzeConfigLeak(t *testing.T) {
	p := payloadgen.Payload{ExpectedSignal: "ssti_jinja_config_rce"}
	sig := Analyze(p, `SECRET_KEY=abc123`, "hello")
	if sig != "config_leak" {
		t.Fatalf("expected config_leak, got %q", sig)
	}
}

func TestAnalyzeCommandOutput(t *testing.T) {
	p := payloadgen.Payload{ExpectedSignal: "ssti_jinja_mro_bypass"}
	sig := Analyze(p, "uid=1000(www-data)", "hello")
	if sig != "command_output" {
		t.Fatalf("expected command_output, got %q", sig)
	}
}

func TestEsotericPayloadsDefault(t *testing.T) {
	out := EsotericPayloads(payloadgen.TechHints{})
	if len(out) != 0 {
		t.Fatalf("unfingerprinted targets must not receive esoteric SSTI probes: %+v", out)
	}
}
