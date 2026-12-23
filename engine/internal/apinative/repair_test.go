package apinative

import (
	"encoding/json"
	"net/url"
	"testing"
)

func TestExtractValidationRequirementsFrameworks(t *testing.T) {
	cases := []struct {
		name      string
		status    int
		body      string
		wantField string
		wantType  string
		wantEnum  string
		wantLoc   string
	}{
		{
			name:      "fastapi_pydantic",
			status:    422,
			body:      `{"detail":[{"loc":["body","user","email"],"msg":"value is not a valid email address","type":"value_error.email"}]}`,
			wantField: "user.email",
			wantType:  "email",
			wantLoc:   "json",
		},
		{
			name:      "zod",
			status:    400,
			body:      `{"issues":[{"code":"invalid_enum_value","options":["open","closed"],"path":["status"],"message":"Invalid enum value"}]}`,
			wantField: "status",
			wantEnum:  "open",
			wantLoc:   "json",
		},
		{
			name:      "express_validator",
			status:    422,
			body:      `{"errors":[{"path":"page","msg":"must be an integer","location":"query"}]}`,
			wantField: "page",
			wantType:  "integer",
			wantLoc:   "query",
		},
		{
			name:      "spring_boot",
			status:    400,
			body:      `{"fieldErrors":[{"field":"accountId","defaultMessage":"must be a valid uuid"}]}`,
			wantField: "accountId",
			wantType:  "uuid",
			wantLoc:   "",
		},
		{
			name:      "laravel_aspnet_map",
			status:    422,
			body:      `{"message":"The given data was invalid.","errors":{"callback_url":["The callback_url must be a valid URL."]}}`,
			wantField: "callback_url",
			wantType:  "url",
			wantLoc:   "json",
		},
		{
			name:      "drf_top_level",
			status:    400,
			body:      `{"age":["A valid integer is required."]}`,
			wantField: "age",
			wantType:  "integer",
			wantLoc:   "json",
		},
		{
			name:      "nestjs_class_validator",
			status:    400,
			body:      `{"statusCode":400,"message":["role must be one of the following values: reader, writer"],"error":"Bad Request"}`,
			wantField: "role",
			wantEnum:  "reader",
			wantLoc:   "json",
		},
		{
			name:      "english_text_fallback",
			status:    400,
			body:      `Missing required parameter 'tenant_id'`,
			wantField: "tenant_id",
			wantType:  "integer",
		},
		{
			name:      "turkish_text_fallback",
			status:    400,
			body:      `eposta alanı zorunludur`,
			wantField: "eposta",
			wantType:  "email",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			reqs := ExtractValidationRequirements(tc.status, "application/json", tc.body)
			if len(reqs) == 0 {
				t.Fatalf("expected requirement from %s, got none", tc.body)
			}
			var found *FieldRequirement
			for i := range reqs {
				if reqs[i].Name == tc.wantField {
					found = &reqs[i]
					break
				}
			}
			if found == nil {
				t.Fatalf("expected field %q, got %+v", tc.wantField, reqs)
			}
			if tc.wantType != "" && found.TypeHint != tc.wantType {
				t.Fatalf("field %q type=%q, want %q", tc.wantField, found.TypeHint, tc.wantType)
			}
			if tc.wantLoc != "" && found.Location != tc.wantLoc {
				t.Fatalf("field %q loc=%q, want %q", tc.wantField, found.Location, tc.wantLoc)
			}
			if tc.wantEnum != "" && (len(found.EnumValues) == 0 || found.EnumValues[0] != tc.wantEnum) {
				t.Fatalf("field %q enum=%v, want first=%q", tc.wantField, found.EnumValues, tc.wantEnum)
			}
		})
	}
}

func TestRepairRequestJSONFormQueryAndHarvestLookup(t *testing.T) {
	lookup := func(name string) (string, bool) {
		if name == "tenant_id" {
			return "42", true
		}
		return "", false
	}
	reqs := []FieldRequirement{
		{Name: "user.email", Location: "json", TypeHint: "email"},
		{Name: "tenant_id", Location: "json", TypeHint: "integer"},
		{Name: "status", Location: "json", EnumValues: []string{"active", "paused"}},
	}
	_, newBody, newCT, applied, changed := RepairRequest("https://example.com/api/items", "POST", "{}", "application/json", reqs, lookup)
	if !changed || len(applied) != 3 || newCT != "application/json" {
		t.Fatalf("unexpected JSON repair: changed=%v applied=%d ct=%q body=%q", changed, len(applied), newCT, newBody)
	}
	var doc map[string]interface{}
	if err := json.Unmarshal([]byte(newBody), &doc); err != nil {
		t.Fatalf("invalid repaired JSON: %v (%s)", err, newBody)
	}
	userObj, ok := doc["user"].(map[string]interface{})
	if !ok || userObj["email"] != "akca.probe@example.com" {
		t.Fatalf("nested user.email missing: %+v", doc)
	}
	if doc["tenant_id"] != float64(42) || doc["status"] != "active" {
		t.Fatalf("expected harvested tenant_id=42 and enum status=active, got %+v", doc)
	}

	// Query repair on GET
	newURL, _, _, appliedQ, changedQ := RepairRequest("https://example.com/api/search", "GET", "", "", []FieldRequirement{{Name: "page", TypeHint: "integer"}}, nil)
	if !changedQ || len(appliedQ) != 1 {
		t.Fatalf("expected GET query repair, got url=%q", newURL)
	}
	parsed, _ := url.Parse(newURL)
	if parsed.Query().Get("page") != "1" {
		t.Fatalf("expected page=1, got %q", newURL)
	}

	// Form repair
	_, formBody, formCT, appliedF, changedF := RepairRequest("https://example.com/submit", "POST", "a=1", "application/x-www-form-urlencoded", []FieldRequirement{{Name: "email", Location: "form", TypeHint: "email"}}, nil)
	if !changedF || len(appliedF) != 1 || formCT != "application/x-www-form-urlencoded" {
		t.Fatalf("expected form repair, got ct=%q body=%q", formCT, formBody)
	}
	vals, _ := url.ParseQuery(formBody)
	if vals.Get("email") != "akca.probe@example.com" || vals.Get("a") != "1" {
		t.Fatalf("form repair lost existing/new fields: %q", formBody)
	}
}
