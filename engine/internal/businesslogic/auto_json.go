package businesslogic

import (
	"encoding/json"
	"sort"
	"strings"
)

// JSONMutationProbe describes a single deterministic mutation derived from a
// captured POST/PUT/PATCH JSON request body without requiring YAML rules.
type JSONMutationProbe struct {
	Name        string `json:"name"`
	Category    string `json:"category"` // financial, quantity, mass_assignment, type_confusion
	Field       string `json:"field"`
	MutatedBody string `json:"mutated_body"`
	Signal      string `json:"signal"`
	Description string `json:"description"`
}

func isFinancialKey(lower string) bool {
	for _, tok := range []string{"price", "amount", "total", "cost", "subtotal", "discount", "fee", "balance", "credit"} {
		if strings.Contains(lower, tok) {
			return true
		}
	}
	return false
}

func isQuantityKey(lower string) bool {
	for _, tok := range []string{"qty", "quantity", "count", "units", "limit"} {
		if strings.Contains(lower, tok) {
			return true
		}
	}
	return false
}

func isTypeConfusionKey(lower string) bool {
	switch lower {
	case "id", "user_id", "account_id", "email", "coupon", "code", "status", "verified":
		return true
	}
	return strings.HasSuffix(lower, "_id") || strings.HasSuffix(lower, "_code")
}

func looksLikeProfileOrAccountObject(keys map[string]struct{}) bool {
	for _, marker := range []string{"email", "username", "name", "first_name", "last_name", "profile", "plan", "user_id", "account_id", "org_id"} {
		if _, ok := keys[marker]; ok {
			return true
		}
	}
	return false
}

func hasPrivilegeKey(keys map[string]struct{}) bool {
	for _, priv := range []string{"role", "roles", "is_admin", "admin", "permissions", "account_tier", "tier"} {
		if _, ok := keys[priv]; ok {
			return true
		}
	}
	return false
}

func cloneJSONMap(in map[string]any) map[string]any {
	out := make(map[string]any, len(in)+1)
	for k, v := range in {
		out[k] = v
	}
	return out
}

// SynthesizeJSONMutationProbes analyzes a captured JSON object body and emits
// deterministic business-logic, mass-assignment, and type-confusion mutation probes.
func SynthesizeJSONMutationProbes(rawJSON string, maxProbes int) []JSONMutationProbe {
	if maxProbes <= 0 {
		maxProbes = 24
	}
	trimmed := strings.TrimSpace(rawJSON)
	if trimmed == "" || !strings.HasPrefix(trimmed, "{") {
		return nil
	}
	var obj map[string]any
	if err := json.Unmarshal([]byte(trimmed), &obj); err != nil || len(obj) == 0 {
		return nil
	}

	keys := make([]string, 0, len(obj))
	lowerSet := make(map[string]struct{}, len(obj))
	for k := range obj {
		keys = append(keys, k)
		lowerSet[strings.ToLower(k)] = struct{}{}
	}
	sort.Strings(keys)

	var probes []JSONMutationProbe
	emit := func(name, category, field, signal, desc string, mutated map[string]any) {
		if len(probes) >= maxProbes {
			return
		}
		b, err := json.Marshal(mutated)
		if err != nil {
			return
		}
		probes = append(probes, JSONMutationProbe{
			Name:        name,
			Category:    category,
			Field:       field,
			MutatedBody: string(b),
			Signal:      signal,
			Description: desc,
		})
	}

	// 1. Financial and quantity edge-case mutations.
	for _, k := range keys {
		lower := strings.ToLower(k)
		v := obj[k]
		_, isNum := v.(float64)
		_, isStr := v.(string)
		if !isNum && !isStr {
			continue
		}
		if isFinancialKey(lower) {
			for _, spec := range []struct {
				suffix string
				val    any
				sig    string
			}{
				{"zero", 0, "zero_price_accepted"},
				{"negative", -0.01, "negative_price_accepted"},
				{"overflow", 999999999, "financial_overflow_anomaly"},
			} {
				m := cloneJSONMap(obj)
				m[k] = spec.val
				emit(k+"_"+spec.suffix, "financial", k, spec.sig, "Tests whether server accepts boundary financial value for "+k, m)
			}
		} else if isQuantityKey(lower) {
			for _, spec := range []struct {
				suffix string
				val    any
				sig    string
			}{
				{"zero", 0, "zero_quantity_accepted"},
				{"negative", -1, "negative_quantity_accepted"},
				{"overflow", 999999999, "integer_overflow_anomaly"},
			} {
				m := cloneJSONMap(obj)
				m[k] = spec.val
				emit(k+"_"+spec.suffix, "quantity", k, spec.sig, "Tests whether server accepts boundary quantity value for "+k, m)
			}
		}
		if len(probes) >= maxProbes {
			return probes
		}
	}

	// 2. Non-destructive mass-assignment canary probes on account/profile bodies.
	if looksLikeProfileOrAccountObject(lowerSet) && !hasPrivilegeKey(lowerSet) {
		for _, spec := range []struct {
			field string
			val   any
		}{
			{"role", "admin"},
			{"is_admin", true},
			{"account_tier", "enterprise"},
		} {
			m := cloneJSONMap(obj)
			m[spec.field] = spec.val
			emit("inject_"+spec.field, "mass_assignment", spec.field, "mass_assignment_canary", "Checks whether undeclared privilege field "+spec.field+" is persisted by the endpoint", m)
		}
	}

	// 3. JSON type-confusion probes on identifier/auth/status fields.
	for _, k := range keys {
		lower := strings.ToLower(k)
		if !isTypeConfusionKey(lower) {
			continue
		}
		switch v := obj[k].(type) {
		case string:
			mArr := cloneJSONMap(obj)
			mArr[k] = []string{v}
			emit(k+"_array_wrap", "type_confusion", k, "json_type_confusion_array", "Wraps string field "+k+" in a JSON array to detect loose deserialization", mArr)

			mObj := cloneJSONMap(obj)
			mObj[k] = map[string]string{"$ne": ""}
			emit(k+"_operator_obj", "type_confusion", k, "json_type_confusion_object", "Replaces string field "+k+" with an object operator to detect NoSQL/type confusion", mObj)
		case bool:
			mStr := cloneJSONMap(obj)
			if v {
				mStr[k] = "true"
			} else {
				mStr[k] = "false"
			}
			emit(k+"_bool_to_str", "type_confusion", k, "json_type_confusion_string", "Swaps boolean field "+k+" to a string value", mStr)
		}
		if len(probes) >= maxProbes {
			return probes
		}
	}

	return probes
}
