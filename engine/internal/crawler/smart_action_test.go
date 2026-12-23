package crawler

import (
	"strings"
	"testing"
)

func TestGenerateSmartActionScript(t *testing.T) {
	cfg := DefaultSmartActionConfig()
	script := GenerateSmartActionScript(cfg)

	if !strings.Contains(script, "shadowRoot") {
		t.Fatal("script should support Shadow DOM traversal")
	}
	if strings.Contains(script, ".value =") || strings.Contains(script, ".submit(") {
		t.Fatal("discovery must not fill or submit forms")
	}
	if !strings.Contains(script, "aria-controls") || !strings.Contains(script, "closest('form')") {
		t.Fatal("interactive discovery must restrict actions to non-form navigation controls")
	}
}

func TestSmartActionSupportsModernSPAControlsAndMultiWaveTransitions(t *testing.T) {
	script := GenerateSmartActionScript(DefaultSmartActionConfig())
	for _, want := range []string{
		"data-state", "data-bs-toggle", "role === 'menuitem'", "SUMMARY", "routerlink",
		"wave < 2", "WeakSet", "spa_routes", "transitions", "dom_changed", "new_links",
		"destructiveRe", "revoke", "deactivate", "checkout",
	} {
		if !strings.Contains(script, want) {
			t.Fatalf("smart action script missing %q", want)
		}
	}
}

func TestSafeFilterProbeScriptRespectsReadOnlyConstraints(t *testing.T) {
	script := GenerateSafeFilterProbeScript(4)
	if strings.Contains(script, ".value =") || strings.Contains(script, ".submit(") {
		t.Fatal("safe filter probe must not directly assign .value or submit forms")
	}
	for _, want := range []string{"searchbox", "HTMLInputElement.prototype", "dispatchEvent", "m === 'post'"} {
		if !strings.Contains(script, want) {
			t.Fatalf("safe filter probe missing %q", want)
		}
	}
}
