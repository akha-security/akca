package apinative

import (
	"encoding/json"
	"fmt"
	"net/url"
	"regexp"
	"strconv"
	"strings"
)

// FieldRequirement represents a missing or invalid request input extracted
// deterministically from a server validation error response.
type FieldRequirement struct {
	Name       string   `json:"name"`
	Location   string   `json:"location,omitempty"`
	TypeHint   string   `json:"type_hint,omitempty"`
	EnumValues []string `json:"enum_values,omitempty"`
	MinValue   *float64 `json:"min_value,omitempty"`
	MaxValue   *float64 `json:"max_value,omitempty"`
	MinLength  int      `json:"min_length,omitempty"`
}

// ValueLookup optionally resolves a realistic value harvested from earlier
// responses on the same target (e.g. a real UUID, slug, or enum).
type ValueLookup func(fieldName string) (string, bool)

var (
	validFieldNameRe      = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_.\-]{0,63}$`)
	reqEnumBracketRe      = regexp.MustCompile(`(?i)\bmust be one of(?:\s+the following values)?[:\s]*\[?([^\]\n.;]+)\]?`)
	reqEnumOptionsRe      = regexp.MustCompile(`(?i)\b(?:expected|allowed|valid)\s+(?:values?|options?)[:\s]*\[?([^\]\n.;]+)\]?`)
	reqMinLenRe           = regexp.MustCompile(`(?i)\b(?:at least|min(?:imum)?(?: length)?(?: of)?|must contain at least)\s+(\d+)\s*(?:char|character|digit|byte)`)
	reqMinNumRe           = regexp.MustCompile(`(?i)\b(?:greater than or equal to|at least|minimum(?: value)?(?: of)?|>=)\s*(-?\d+(?:\.\d+)?)`)
	reqMissingQuotedRe    = regexp.MustCompile(`(?i)(?:missing|required)\s+(?:required\s+)?(?:query\s+|body\s+|json\s+|form\s+|request\s+)?(?:param(?:eter)?|field|property|attribute|key)\s*[:=]?\s*['"` + "`" + `]([A-Za-z_][A-Za-z0-9_.\-]{0,63})['"` + "`" + `]`)
	reqFieldIsRequiredRe  = regexp.MustCompile(`(?i)(?:field|param(?:eter)?|property|key)\s+['"` + "`" + `]([A-Za-z_][A-Za-z0-9_.\-]{0,63})['"` + "`" + `]\s+(?:is\s+)?(?:required|missing|must not be empty|cannot be blank|cannot be null)`)
	reqQuotedIsRequiredRe = regexp.MustCompile(`(?i)['"` + "`" + `]([A-Za-z_][A-Za-z0-9_.\-]{0,63})['"` + "`" + `]\s+(?:is\s+required|is\s+a\s+required|must\s+be\s+one\s+of|must\s+be\s+a\s+valid)`)
	reqNestJSLineRe       = regexp.MustCompile(`^([A-Za-z_][A-Za-z0-9_.\-]{0,63})\s+(should not be empty|must be (?:an? |one of ).*|is required|should be .*)$`)
	reqTurkishFieldRe     = regexp.MustCompile(`(?i)\b([A-Za-z_][A-Za-z0-9_.\-]{0,63})\s+(?:alanı|alani|parametresi)\s+(?:zorunludur|gerekli|boş bırakılamaz|bos birakilamaz|eksik)`)
	reqTurkishMissingRe   = regexp.MustCompile(`(?i)(?:eksik|zorunlu)\s+(?:parametre|alan)\s*[:=]\s*['"` + "`" + `]?([A-Za-z_][A-Za-z0-9_.\-]{0,63})`)
	reqFieldEnumInlineRe  = regexp.MustCompile(`(?i)['"` + "`" + `]?([A-Za-z_][A-Za-z0-9_.\-]{0,63})['"` + "`" + `]?\s+must be one of\s*\[([^\]]+)\]`)
)

var ignoredValidationMetaKeys = map[string]bool{
	"error": true, "errors": true, "message": true, "messages": true,
	"detail": true, "details": true, "statuscode": true,
	"code": true, "timestamp": true, "path": true, "trace": true,
	"type": true, "title": true, "instance": true, "success": true,
	"ok": true, "non_field_errors": true, "base": true, "root": true,
	"__all__": true, "body": true, "query": true, "header": true,
}

var drfValidationHints = []string{
	"required", "invalid", "valid", "blank", "null", "empty",
	"integer", "number", "string", "boolean", "must", "expected",
	"greater", "less", "choice", "characters", "length", "email", "uuid",
}

// ExtractValidationRequirements inspects an HTTP validation failure response
// and extracts missing/invalid field requirements from common API frameworks
// (FastAPI/Pydantic, Zod, Express-Validator, Spring Boot, Laravel, ASP.NET,
// Django REST Framework, NestJS/class-validator) plus English/Turkish text.
func ExtractValidationRequirements(statusCode int, contentType, body string) []FieldRequirement {
	trimmed := strings.TrimSpace(body)
	if trimmed == "" {
		return nil
	}
	lowerCT := strings.ToLower(contentType)
	isJSON := strings.Contains(lowerCT, "json") || strings.HasPrefix(trimmed, "{")
	if statusCode != 400 && statusCode != 422 {
		if !isJSON || !looksLikeValidationBody(trimmed) {
			return nil
		}
	}
	if len(trimmed) > 64*1024 {
		trimmed = trimmed[:64*1024]
	}

	var out []FieldRequirement
	seen := map[string]int{}
	add := func(req FieldRequirement) {
		req.Name = strings.TrimSpace(strings.TrimPrefix(req.Name, "$."))
		req.Name = strings.Trim(req.Name, `"'`+"` ")
		if !isValidRequirementName(req.Name) {
			return
		}
		if req.TypeHint == "" {
			req.TypeHint = inferFieldTypeFromName(req.Name)
		}
		key := strings.ToLower(req.Location) + "|" + strings.ToLower(req.Name)
		if idx, exists := seen[key]; exists {
			existing := &out[idx]
			if existing.TypeHint == "" || existing.TypeHint == "string" {
				if req.TypeHint != "" && req.TypeHint != "string" {
					existing.TypeHint = req.TypeHint
				}
			}
			if len(existing.EnumValues) == 0 && len(req.EnumValues) > 0 {
				existing.EnumValues = req.EnumValues
			}
			if existing.MinLength == 0 && req.MinLength > 0 {
				existing.MinLength = req.MinLength
			}
			if existing.MinValue == nil && req.MinValue != nil {
				existing.MinValue = req.MinValue
			}
			return
		}
		seen[key] = len(out)
		out = append(out, req)
	}

	if isJSON {
		var doc map[string]interface{}
		if json.Unmarshal([]byte(trimmed), &doc) == nil {
			parseFastAPIDetail(doc, add)
			parseZodIssues(doc, add)
			parseErrorsArray(doc, add)
			parseErrorsMap(doc, add)
			parseNestJSMessageArray(doc, add)
			parseDRFTopLevelMap(doc, add)
			for _, k := range []string{"message", "error", "detail"} {
				if s, ok := doc[k].(string); ok {
					parseValidationText(s, add)
				}
			}
		}
	}
	if len(out) == 0 {
		parseValidationText(trimmed, add)
	}
	return out
}

func looksLikeValidationBody(body string) bool {
	lower := strings.ToLower(body)
	for _, marker := range []string{`"fielderrors"`, `"issues"`, `"validationerror"`, `"missing_field"`, `"is required"`, `"validation failed"`} {
		if strings.Contains(lower, marker) {
			return true
		}
	}
	return false
}

func isValidRequirementName(name string) bool {
	if name == "" || len(name) > 64 {
		return false
	}
	if ignoredValidationMetaKeys[strings.ToLower(name)] {
		return false
	}
	return validFieldNameRe.MatchString(name)
}

func parseFastAPIDetail(doc map[string]interface{}, add func(FieldRequirement)) {
	raw, ok := doc["detail"].([]interface{})
	if !ok {
		return
	}
	for _, item := range raw {
		obj, ok := item.(map[string]interface{})
		if !ok {
			continue
		}
		locSlice, ok := obj["loc"].([]interface{})
		if !ok || len(locSlice) == 0 {
			continue
		}
		location := ""
		var pathParts []string
		for i, part := range locSlice {
			s := strings.TrimSpace(fmt.Sprint(part))
			if s == "" {
				continue
			}
			if i == 0 {
				switch strings.ToLower(s) {
				case "body":
					location = "json"
					continue
				case "query":
					location = "query"
					continue
				case "header":
					location = "header"
					continue
				case "path":
					// Cannot repair URL path segment names directly
					pathParts = nil
					continue
				}
			}
			pathParts = append(pathParts, s)
		}
		if len(pathParts) == 0 {
			continue
		}
		msg := stringValue(obj["msg"])
		typ := stringValue(obj["type"])
		req := FieldRequirement{
			Name:     strings.Join(pathParts, "."),
			Location: location,
		}
		applyMessageHints(&req, msg+" "+typ)
		add(req)
	}
}

func parseZodIssues(doc map[string]interface{}, add func(FieldRequirement)) {
	var issues []interface{}
	if arr, ok := doc["issues"].([]interface{}); ok {
		issues = arr
	} else if errObj, ok := doc["error"].(map[string]interface{}); ok {
		if arr, ok := errObj["issues"].([]interface{}); ok {
			issues = arr
		}
	}
	for _, item := range issues {
		obj, ok := item.(map[string]interface{})
		if !ok {
			continue
		}
		pathArr, ok := obj["path"].([]interface{})
		if !ok || len(pathArr) == 0 {
			continue
		}
		parts := make([]string, 0, len(pathArr))
		for _, p := range pathArr {
			parts = append(parts, strings.TrimSpace(fmt.Sprint(p)))
		}
		req := FieldRequirement{
			Name:     strings.Join(parts, "."),
			Location: "json",
		}
		if exp := strings.ToLower(stringValue(obj["expected"])); exp != "" {
			req.TypeHint = normalizeTypeHint(exp)
		}
		if opts, ok := obj["options"].([]interface{}); ok {
			for _, o := range opts {
				if v := strings.TrimSpace(fmt.Sprint(o)); v != "" {
					req.EnumValues = append(req.EnumValues, v)
				}
			}
		}
		applyMessageHints(&req, stringValue(obj["message"])+" "+stringValue(obj["code"]))
		add(req)
	}
}

func parseErrorsArray(doc map[string]interface{}, add func(FieldRequirement)) {
	for _, key := range []string{"fieldErrors", "errors", "violations"} {
		arr, ok := doc[key].([]interface{})
		if !ok {
			continue
		}
		for _, item := range arr {
			obj, ok := item.(map[string]interface{})
			if !ok {
				if s, ok := item.(string); ok {
					parseValidationText(s, add)
				}
				continue
			}
			name := firstNonEmpty(
				stringValue(obj["field"]),
				stringValue(obj["path"]),
				stringValue(obj["param"]),
				stringValue(obj["property"]),
				stringValue(obj["propertyPath"]),
				stringValue(obj["name"]),
			)
			if name == "" {
				continue
			}
			loc := normalizeReqLocation(stringValue(obj["location"]))
			msg := firstNonEmpty(
				stringValue(obj["msg"]),
				stringValue(obj["defaultMessage"]),
				stringValue(obj["message"]),
				stringValue(obj["error"]),
			)
			req := FieldRequirement{Name: name, Location: loc}
			applyMessageHints(&req, msg)
			add(req)
		}
	}
}

func parseErrorsMap(doc map[string]interface{}, add func(FieldRequirement)) {
	errMap, ok := doc["errors"].(map[string]interface{})
	if !ok {
		return
	}
	for field, rawVal := range errMap {
		if ignoredValidationMetaKeys[strings.ToLower(field)] {
			continue
		}
		msg := flattenValidationValue(rawVal)
		req := FieldRequirement{Name: field, Location: "json"}
		applyMessageHints(&req, msg)
		add(req)
	}
}

func parseNestJSMessageArray(doc map[string]interface{}, add func(FieldRequirement)) {
	arr, ok := doc["message"].([]interface{})
	if !ok {
		return
	}
	for _, item := range arr {
		s, ok := item.(string)
		if !ok {
			continue
		}
		s = strings.TrimSpace(s)
		if m := reqNestJSLineRe.FindStringSubmatch(s); len(m) == 3 {
			req := FieldRequirement{Name: m[1], Location: "json"}
			applyMessageHints(&req, m[2])
			add(req)
			continue
		}
		parseValidationText(s, add)
	}
}

func parseDRFTopLevelMap(doc map[string]interface{}, add func(FieldRequirement)) {
	for field, rawVal := range doc {
		if ignoredValidationMetaKeys[strings.ToLower(field)] {
			continue
		}
		arr, ok := rawVal.([]interface{})
		if !ok || len(arr) == 0 {
			continue
		}
		firstStr, ok := arr[0].(string)
		if !ok {
			continue
		}
		lower := strings.ToLower(firstStr)
		looksLikeMsg := false
		for _, hint := range drfValidationHints {
			if strings.Contains(lower, hint) {
				looksLikeMsg = true
				break
			}
		}
		if !looksLikeMsg {
			continue
		}
		req := FieldRequirement{Name: field, Location: "json"}
		applyMessageHints(&req, firstStr)
		add(req)
	}
}

func parseValidationText(text string, add func(FieldRequirement)) {
	for _, line := range strings.Split(text, "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		if m := reqFieldEnumInlineRe.FindStringSubmatch(line); len(m) == 3 {
			req := FieldRequirement{Name: m[1]}
			req.EnumValues = splitEnumCandidates(m[2])
			add(req)
		}
		for _, re := range []*regexp.Regexp{reqMissingQuotedRe, reqFieldIsRequiredRe, reqQuotedIsRequiredRe, reqTurkishFieldRe, reqTurkishMissingRe} {
			for _, m := range re.FindAllStringSubmatch(line, 6) {
				if len(m) < 2 {
					continue
				}
				req := FieldRequirement{Name: m[1]}
				applyMessageHints(&req, line)
				add(req)
			}
		}
	}
}

func flattenValidationValue(val interface{}) string {
	switch v := val.(type) {
	case string:
		return v
	case []interface{}:
		parts := make([]string, 0, len(v))
		for _, item := range v {
			parts = append(parts, fmt.Sprint(item))
		}
		return strings.Join(parts, "; ")
	default:
		return ""
	}
}

func normalizeReqLocation(loc string) string {
	switch strings.ToLower(strings.TrimSpace(loc)) {
	case "query", "querystring":
		return "query"
	case "body", "json":
		return "json"
	case "form", "formdata":
		return "form"
	case "header", "headers":
		return "header"
	default:
		return ""
	}
}

func normalizeTypeHint(raw string) string {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "int", "integer", "int32", "int64", "long":
		return "integer"
	case "float", "double", "decimal", "number", "numeric":
		return "number"
	case "bool", "boolean":
		return "boolean"
	case "email":
		return "email"
	case "uuid", "guid":
		return "uuid"
	case "url", "uri":
		return "url"
	case "date":
		return "date"
	case "datetime", "date-time", "iso8601":
		return "datetime"
	case "array", "list":
		return "array"
	case "object", "dict", "map":
		return "object"
	default:
		return "string"
	}
}

func applyMessageHints(req *FieldRequirement, msg string) {
	lower := strings.ToLower(msg)
	switch {
	case strings.Contains(lower, "email") || strings.Contains(lower, "e-posta"):
		req.TypeHint = "email"
	case strings.Contains(lower, "uuid") || strings.Contains(lower, "guid"):
		req.TypeHint = "uuid"
	case strings.Contains(lower, "url") || strings.Contains(lower, "uri"):
		req.TypeHint = "url"
	case strings.Contains(lower, "date-time") || strings.Contains(lower, "datetime") || strings.Contains(lower, "iso"):
		req.TypeHint = "datetime"
	case strings.Contains(lower, "date"):
		req.TypeHint = "date"
	case strings.Contains(lower, "phone"):
		req.TypeHint = "phone"
	case strings.Contains(lower, "integer") || strings.Contains(lower, "int_parsing"):
		req.TypeHint = "integer"
	case strings.Contains(lower, "number") || strings.Contains(lower, "float") || strings.Contains(lower, "numeric") || strings.Contains(lower, "decimal"):
		req.TypeHint = "number"
	case strings.Contains(lower, "boolean") || strings.Contains(lower, "bool_parsing"):
		req.TypeHint = "boolean"
	case strings.Contains(lower, "array") || strings.Contains(lower, "list_type"):
		req.TypeHint = "array"
	case strings.Contains(lower, "object") || strings.Contains(lower, "dict_type"):
		req.TypeHint = "object"
	}
	if len(req.EnumValues) == 0 {
		for _, re := range []*regexp.Regexp{reqEnumBracketRe, reqEnumOptionsRe} {
			if m := re.FindStringSubmatch(msg); len(m) == 2 {
				if vals := splitEnumCandidates(m[1]); len(vals) > 0 {
					req.EnumValues = vals
					break
				}
			}
		}
	}
	if req.MinLength == 0 {
		if m := reqMinLenRe.FindStringSubmatch(msg); len(m) == 2 {
			if n, err := strconv.Atoi(m[1]); err == nil && n > 0 && n <= 128 {
				req.MinLength = n
			}
		}
	}
	if req.MinValue == nil && (req.TypeHint == "integer" || req.TypeHint == "number") {
		if m := reqMinNumRe.FindStringSubmatch(msg); len(m) == 2 {
			if v, err := strconv.ParseFloat(m[1], 64); err == nil {
				req.MinValue = &v
			}
		}
	}
}

func splitEnumCandidates(raw string) []string {
	var out []string
	for _, part := range strings.Split(raw, ",") {
		v := strings.Trim(strings.TrimSpace(part), `"'`+"` ")
		if v != "" && len(v) <= 48 {
			out = append(out, v)
		}
	}
	return out
}

func inferFieldTypeFromName(name string) string {
	leaf := name
	if idx := strings.LastIndex(leaf, "."); idx >= 0 {
		leaf = leaf[idx+1:]
	}
	lower := strings.ToLower(leaf)
	switch {
	case strings.Contains(lower, "email") || strings.Contains(lower, "eposta"):
		return "email"
	case strings.Contains(lower, "uuid") || strings.Contains(lower, "guid"):
		return "uuid"
	case strings.Contains(lower, "url") || strings.Contains(lower, "uri") || strings.Contains(lower, "callback") || strings.Contains(lower, "webhook"):
		return "url"
	case strings.Contains(lower, "phone") || strings.Contains(lower, "tel") || strings.Contains(lower, "mobile"):
		return "phone"
	case strings.Contains(lower, "pass"):
		return "password"
	case strings.Contains(lower, "datetime") || strings.HasSuffix(lower, "_at"):
		return "datetime"
	case strings.Contains(lower, "date") || strings.Contains(lower, "dob"):
		return "date"
	case strings.HasPrefix(lower, "is_") || strings.HasPrefix(lower, "has_") || strings.HasPrefix(lower, "allow_") || strings.HasPrefix(lower, "enable_"):
		return "boolean"
	case lower == "id" || strings.HasSuffix(lower, "_id") || strings.HasSuffix(lower, "id") ||
		lower == "age" || lower == "count" || lower == "limit" || lower == "offset" ||
		lower == "page" || lower == "size" || lower == "qty" || lower == "quantity":
		return "integer"
	case lower == "amount" || lower == "price" || lower == "total" || lower == "rate":
		return "number"
	default:
		return "string"
	}
}

// SynthesizeFieldValue selects a schema-valid value using enum constraints,
// harvested values from earlier target responses, and semantic type defaults.
func SynthesizeFieldValue(req FieldRequirement, lookup ValueLookup) interface{} {
	if len(req.EnumValues) > 0 {
		return coerceValueForType(req.EnumValues[0], req.TypeHint)
	}
	if lookup != nil {
		if harvested, ok := lookup(req.Name); ok && strings.TrimSpace(harvested) != "" {
			if req.MinLength == 0 || len(harvested) >= req.MinLength {
				if coerced, ok := tryCoerceValue(harvested, req.TypeHint); ok {
					return coerced
				}
			}
		}
	}
	switch req.TypeHint {
	case "email":
		return "akca.probe@example.com"
	case "uuid":
		return "11111111-1111-4111-8111-111111111111"
	case "url":
		return "https://example.com/"
	case "date":
		return "2026-01-15"
	case "datetime":
		return "2026-01-15T10:30:00Z"
	case "phone":
		return "+15551234567"
	case "password":
		if req.MinLength > 14 {
			return "AkcaPass!2026" + strings.Repeat("x", req.MinLength-13)
		}
		return "AkcaPass!2026"
	case "boolean":
		return true
	case "integer":
		if req.MinValue != nil {
			return int64(*req.MinValue)
		}
		return int64(1)
	case "number":
		if req.MinValue != nil {
			return *req.MinValue
		}
		return float64(1)
	case "array":
		return []interface{}{}
	case "object":
		return map[string]interface{}{}
	default:
		if req.MinLength > len("akca_probe") {
			return "akca_probe" + strings.Repeat("a", req.MinLength-len("akca_probe"))
		}
		return "akca_probe"
	}
}

func coerceValueForType(raw, typeHint string) interface{} {
	if v, ok := tryCoerceValue(raw, typeHint); ok {
		return v
	}
	return raw
}

func tryCoerceValue(raw, typeHint string) (interface{}, bool) {
	switch typeHint {
	case "integer":
		n, err := strconv.ParseInt(strings.TrimSpace(raw), 10, 64)
		return n, err == nil
	case "number":
		f, err := strconv.ParseFloat(strings.TrimSpace(raw), 64)
		return f, err == nil
	case "boolean":
		b, err := strconv.ParseBool(strings.TrimSpace(raw))
		return b, err == nil
	case "email":
		return raw, strings.Contains(raw, "@") && strings.Contains(raw, ".")
	case "url":
		return raw, strings.HasPrefix(raw, "http://") || strings.HasPrefix(raw, "https://")
	case "array", "object":
		return nil, false
	default:
		return raw, true
	}
}

// RepairRequest applies extracted validation requirements into the URL query,
// form body, or JSON body (creating nested objects for dotted field paths).
func RepairRequest(rawURL, method, body, contentType string, reqs []FieldRequirement, lookup ValueLookup) (newURL, newBody, newContentType string, applied []FieldRequirement, changed bool) {
	newURL, newBody, newContentType = rawURL, body, contentType
	if len(reqs) == 0 {
		return newURL, newBody, newContentType, nil, false
	}

	parsedURL, _ := url.Parse(rawURL)
	var queryVals url.Values
	if parsedURL != nil {
		queryVals = parsedURL.Query()
	}
	lowerCT := strings.ToLower(contentType)
	var formVals url.Values
	var jsonDoc map[string]interface{}
	upperMethod := strings.ToUpper(strings.TrimSpace(method))

	queryDirty, formDirty, jsonDirty := false, false, false

	for _, req := range reqs {
		loc := req.Location
		if loc == "" {
			switch {
			case upperMethod == "GET" && strings.TrimSpace(newBody) == "":
				loc = "query"
			case strings.Contains(lowerCT, "x-www-form-urlencoded"):
				loc = "form"
			default:
				loc = "json"
			}
		}
		if loc == "header" {
			continue
		}
		val := SynthesizeFieldValue(req, lookup)
		switch loc {
		case "query":
			if parsedURL == nil {
				continue
			}
			strVal := fmt.Sprint(val)
			if queryVals.Get(req.Name) == strVal {
				continue
			}
			queryVals.Set(req.Name, strVal)
			queryDirty = true
			applied = append(applied, req)
		case "form":
			if formVals == nil {
				formVals, _ = url.ParseQuery(newBody)
				if formVals == nil {
					formVals = url.Values{}
				}
			}
			strVal := fmt.Sprint(val)
			if formVals.Get(req.Name) == strVal {
				continue
			}
			formVals.Set(req.Name, strVal)
			formDirty = true
			applied = append(applied, req)
		default:
			if jsonDoc == nil {
				jsonDoc = map[string]interface{}{}
				trimmed := strings.TrimSpace(newBody)
				if strings.HasPrefix(trimmed, "{") {
					_ = json.Unmarshal([]byte(trimmed), &jsonDoc)
				}
			}
			if setNestedJSONValue(jsonDoc, strings.Split(req.Name, "."), val) {
				jsonDirty = true
				applied = append(applied, req)
			}
		}
	}

	if queryDirty && parsedURL != nil {
		parsedURL.RawQuery = queryVals.Encode()
		newURL = parsedURL.String()
		changed = true
	}
	if formDirty {
		newBody = formVals.Encode()
		newContentType = "application/x-www-form-urlencoded"
		changed = true
	}
	if jsonDirty {
		if encoded, err := json.Marshal(jsonDoc); err == nil {
			newBody = string(encoded)
			newContentType = "application/json"
			changed = true
		}
	}
	return newURL, newBody, newContentType, applied, changed
}

func setNestedJSONValue(doc map[string]interface{}, parts []string, value interface{}) bool {
	if len(parts) == 0 || doc == nil {
		return false
	}
	if len(parts) == 1 {
		key := parts[0]
		if existing, ok := doc[key]; ok {
			if fmt.Sprint(existing) == fmt.Sprint(value) {
				return false
			}
		}
		doc[key] = value
		return true
	}
	nextKey := parts[0]
	next, ok := doc[nextKey].(map[string]interface{})
	if !ok {
		next = map[string]interface{}{}
		doc[nextKey] = next
	}
	return setNestedJSONValue(next, parts[1:], value)
}

func firstNonEmpty(values ...string) string {
	for _, v := range values {
		if s := strings.TrimSpace(v); s != "" {
			return s
		}
	}
	return ""
}
