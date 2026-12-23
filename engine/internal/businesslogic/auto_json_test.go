package businesslogic

import (
	"encoding/json"
	"testing"
)

func TestSynthesizeJSONMutationProbes(t *testing.T) {
	body := `{"email":"user@example.test","price":49.99,"qty":2,"coupon":"SAVE10","verified":false}`
	probes := SynthesizeJSONMutationProbes(body, 24)
	if len(probes) == 0 {
		t.Fatal("expected synthesized JSON mutation probes")
	}
	var sawFinancial, sawQty, sawMassAssign, sawTypeArray, sawTypeBool bool
	for _, p := range probes {
		var parsed map[string]any
		if err := json.Unmarshal([]byte(p.MutatedBody), &parsed); err != nil {
			t.Fatalf("probe %s produced invalid JSON: %v", p.Name, err)
		}
		switch p.Category {
		case "financial":
			sawFinancial = true
		case "quantity":
			sawQty = true
		case "mass_assignment":
			if p.Field == "role" || p.Field == "is_admin" {
				sawMassAssign = true
			}
		case "type_confusion":
			if p.Name == "coupon_array_wrap" {
				sawTypeArray = true
			}
			if p.Name == "verified_bool_to_str" {
				sawTypeBool = true
			}
		}
	}
	if !sawFinancial || !sawQty || !sawMassAssign || !sawTypeArray || !sawTypeBool {
		t.Fatalf("missing probe category: fin=%v qty=%v mass=%v arr=%v bool=%v",
			sawFinancial, sawQty, sawMassAssign, sawTypeArray, sawTypeBool)
	}

	// Malformed and non-object inputs must return nil safely.
	for _, bad := range []string{"", "not json", "[1,2,3]", `{"broken":`} {
		if got := SynthesizeJSONMutationProbes(bad, 10); len(got) != 0 {
			t.Fatalf("expected no probes for %q, got %d", bad, len(got))
		}
	}

	// Max cap enforcement.
	capped := SynthesizeJSONMutationProbes(body, 3)
	if len(capped) != 3 {
		t.Fatalf("expected cap of 3 probes, got %d", len(capped))
	}
}
