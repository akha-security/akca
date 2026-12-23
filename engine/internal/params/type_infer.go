package params

import (
	"encoding/base64"
	"encoding/json"
	"regexp"
	"strconv"
	"strings"
)

type SemanticParamKind string

const (
	KindUUID    SemanticParamKind = "uuid"
	KindInteger SemanticParamKind = "integer"
	KindFloat   SemanticParamKind = "float"
	KindBoolean SemanticParamKind = "boolean"
	KindEmail   SemanticParamKind = "email"
	KindDateISO SemanticParamKind = "date_iso"
	KindURL     SemanticParamKind = "url"
	KindEnum    SemanticParamKind = "enum"
	KindBase64  SemanticParamKind = "base64"
	KindJSON    SemanticParamKind = "json"
	KindString  SemanticParamKind = "string"
)

type ParameterTypeProfile struct {
	Kind       SemanticParamKind `json:"kind"`
	Confidence float64           `json:"confidence"`
	EnumValues []string          `json:"enum_values,omitempty"`
	Source     string            `json:"source"`
}

var (
	paramUUIDRE    = regexp.MustCompile(`(?i)^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)
	paramISODateRE = regexp.MustCompile(`^\d{4}-\d{2}-\d{2}(?:[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?)?$`)
	paramEmailRE   = regexp.MustCompile(`^[^@\s]+@[^@\s]+\.[^@\s]+$`)
	paramEnumErrRE = regexp.MustCompile(`(?i)must be one of\s*[:\s]*[\[(]([^\]\)]+)[\])]`)
	paramB64RE     = regexp.MustCompile(`^[A-Za-z0-9+/]+={0,2}$`)
)

// InferParameterType deduces a parameter's semantic type from validation error
// messages, observed sample values, and parameter naming conventions.
func InferParameterType(name, observedValue string, errorBodies ...string) ParameterTypeProfile {
	// Priority 1: explicit validation error feedback
	for _, body := range errorBodies {
		if prof, ok := inferTypeFromError(body); ok {
			return prof
		}
	}
	// Priority 2: observed sample value
	if val := strings.TrimSpace(observedValue); val != "" {
		if prof, ok := inferTypeFromValue(val); ok {
			return prof
		}
	}
	// Priority 3: parameter naming semantics
	if prof, ok := inferTypeFromName(name); ok {
		return prof
	}
	return ParameterTypeProfile{Kind: KindString, Confidence: 0.3, Source: "default"}
}

func inferTypeFromError(body string) (ParameterTypeProfile, bool) {
	if strings.TrimSpace(body) == "" {
		return ParameterTypeProfile{}, false
	}
	if m := paramEnumErrRE.FindStringSubmatch(body); len(m) == 2 {
		parts := strings.Split(m[1], ",")
		var vals []string
		for _, p := range parts {
			v := strings.Trim(strings.TrimSpace(p), `"'`)
			if v != "" && len(vals) < 16 {
				vals = append(vals, v)
			}
		}
		if len(vals) > 0 {
			return ParameterTypeProfile{Kind: KindEnum, Confidence: 0.95, EnumValues: vals, Source: "error_feedback"}, true
		}
	}
	lower := strings.ToLower(body)
	switch {
	case strings.Contains(lower, "must be a valid uuid"), strings.Contains(lower, "invalid uuid"):
		return ParameterTypeProfile{Kind: KindUUID, Confidence: 0.95, Source: "error_feedback"}, true
	case strings.Contains(lower, "expected integer"), strings.Contains(lower, "must be an integer"), strings.Contains(lower, "must be a number"), strings.Contains(lower, "expected number"):
		return ParameterTypeProfile{Kind: KindInteger, Confidence: 0.9, Source: "error_feedback"}, true
	case strings.Contains(lower, "must be a boolean"), strings.Contains(lower, "expected boolean"):
		return ParameterTypeProfile{Kind: KindBoolean, Confidence: 0.9, Source: "error_feedback"}, true
	case strings.Contains(lower, "invalid email"), strings.Contains(lower, "valid email"):
		return ParameterTypeProfile{Kind: KindEmail, Confidence: 0.9, Source: "error_feedback"}, true
	case strings.Contains(lower, "iso 8601"), strings.Contains(lower, "valid date"):
		return ParameterTypeProfile{Kind: KindDateISO, Confidence: 0.9, Source: "error_feedback"}, true
	case strings.Contains(lower, "must be a valid url"), strings.Contains(lower, "invalid url"):
		return ParameterTypeProfile{Kind: KindURL, Confidence: 0.9, Source: "error_feedback"}, true
	}
	return ParameterTypeProfile{}, false
}

func inferTypeFromValue(val string) (ParameterTypeProfile, bool) {
	if paramUUIDRE.MatchString(val) {
		return ParameterTypeProfile{Kind: KindUUID, Confidence: 0.95, Source: "value"}, true
	}
	if paramISODateRE.MatchString(val) {
		return ParameterTypeProfile{Kind: KindDateISO, Confidence: 0.9, Source: "value"}, true
	}
	if strings.EqualFold(val, "true") || strings.EqualFold(val, "false") {
		return ParameterTypeProfile{Kind: KindBoolean, Confidence: 0.85, Source: "value"}, true
	}
	if _, err := strconv.ParseInt(val, 10, 64); err == nil {
		return ParameterTypeProfile{Kind: KindInteger, Confidence: 0.85, Source: "value"}, true
	}
	if _, err := strconv.ParseFloat(val, 64); err == nil && strings.Contains(val, ".") {
		return ParameterTypeProfile{Kind: KindFloat, Confidence: 0.85, Source: "value"}, true
	}
	if paramEmailRE.MatchString(val) {
		return ParameterTypeProfile{Kind: KindEmail, Confidence: 0.9, Source: "value"}, true
	}
	lower := strings.ToLower(val)
	if strings.HasPrefix(lower, "http://") || strings.HasPrefix(lower, "https://") {
		return ParameterTypeProfile{Kind: KindURL, Confidence: 0.9, Source: "value"}, true
	}
	if (strings.HasPrefix(val, "{") && strings.HasSuffix(val, "}")) || (strings.HasPrefix(val, "[") && strings.HasSuffix(val, "]")) {
		var tmp interface{}
		if json.Unmarshal([]byte(val), &tmp) == nil {
			return ParameterTypeProfile{Kind: KindJSON, Confidence: 0.9, Source: "value"}, true
		}
	}
	if len(val) >= 16 && len(val)%4 == 0 && paramB64RE.MatchString(val) {
		if _, err := base64.StdEncoding.DecodeString(val); err == nil {
			return ParameterTypeProfile{Kind: KindBase64, Confidence: 0.75, Source: "value"}, true
		}
	}
	return ParameterTypeProfile{}, false
}

func inferTypeFromName(name string) (ParameterTypeProfile, bool) {
	lower := strings.ToLower(strings.TrimSpace(name))
	if lower == "" {
		return ParameterTypeProfile{}, false
	}
	switch {
	case strings.Contains(lower, "uuid") || strings.Contains(lower, "guid"):
		return ParameterTypeProfile{Kind: KindUUID, Confidence: 0.7, Source: "name"}, true
	case lower == "id" || strings.HasSuffix(lower, "_id") || strings.HasSuffix(lower, "id") ||
		lower == "page" || lower == "limit" || lower == "count" || lower == "offset" || lower == "qty" || lower == "quantity":
		return ParameterTypeProfile{Kind: KindInteger, Confidence: 0.6, Source: "name"}, true
	case strings.Contains(lower, "email"):
		return ParameterTypeProfile{Kind: KindEmail, Confidence: 0.7, Source: "name"}, true
	case strings.HasPrefix(lower, "is_") || strings.HasPrefix(lower, "has_") ||
		lower == "enabled" || lower == "active" || lower == "verified":
		return ParameterTypeProfile{Kind: KindBoolean, Confidence: 0.65, Source: "name"}, true
	case strings.Contains(lower, "url") || strings.Contains(lower, "redirect") ||
		strings.Contains(lower, "callback") || lower == "next" || lower == "return_url":
		return ParameterTypeProfile{Kind: KindURL, Confidence: 0.65, Source: "name"}, true
	case strings.Contains(lower, "date") || lower == "from" || lower == "to" || strings.HasSuffix(lower, "_at"):
		return ParameterTypeProfile{Kind: KindDateISO, Confidence: 0.6, Source: "name"}, true
	}
	return ParameterTypeProfile{}, false
}
