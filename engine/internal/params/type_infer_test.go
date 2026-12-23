package params

import "testing"

func TestInferParameterType(t *testing.T) {
	// Error feedback priority including enum extraction
	enumProf := InferParameterType("status", "foo", `{"detail":"must be one of [open, closed, pending]"}`)
	if enumProf.Kind != KindEnum || len(enumProf.EnumValues) != 3 || enumProf.Source != "error_feedback" {
		t.Fatalf("expected enum error feedback profile, got %+v", enumProf)
	}

	uuidErr := InferParameterType("id", "abc", `{"error":"value must be a valid uuid"}`)
	if uuidErr.Kind != KindUUID || uuidErr.Source != "error_feedback" {
		t.Fatalf("expected uuid from error feedback, got %+v", uuidErr)
	}

	// Observed values
	cases := []struct {
		name, val string
		want      SemanticParamKind
	}{
		{"x", "550e8400-e29b-41d4-a716-446655440000", KindUUID},
		{"x", "2026-12-21T10:00:00Z", KindDateISO},
		{"x", "true", KindBoolean},
		{"x", "42", KindInteger},
		{"x", "3.14", KindFloat},
		{"x", "user@example.com", KindEmail},
		{"x", "https://example.com/hook", KindURL},
		{"x", `{"a":1}`, KindJSON},
		{"x", "SGVsbG8gV29ybGQgMTIzNDU2", KindBase64},
		{"user_id", "", KindInteger},
		{"is_admin", "", KindBoolean},
		{"redirect_url", "", KindURL},
		{"unknown", "hello", KindString},
	}
	for _, tc := range cases {
		if got := InferParameterType(tc.name, tc.val); got.Kind != tc.want {
			t.Fatalf("InferParameterType(%q, %q) = %s, want %s", tc.name, tc.val, got.Kind, tc.want)
		}
	}
}
