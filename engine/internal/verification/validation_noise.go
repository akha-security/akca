package verification

import (
	"encoding/json"
	"strings"
)

// realFaultMarkers guard IsTypeValidationError so a real database, template,
// runtime, or file-access error returned with HTTP 400/422 is NEVER suppressed.
var realFaultMarkers = []string{
	"sql syntax", "sqlstate", "ora-", "pg_query", "sqlite", "mysql", "mariadb",
	"postgresql", "syntax error at or near", "unclosed quotation mark",
	"pdoexception", "sqlexception", "psqlexception", "operationalerror",
	"jinja", "twig", "freemarker", "thymeleaf", "velocity", "mako",
	"stack trace", "traceback", "exception in", "/etc/passwd", "root:x:0:0",
	"uid=", "gid=", "win.ini", "[extensions]", "xml", "dtd", "entity",
	"mongo", "bson", "cast error", "ldap", "xpath", "open_basedir",
	"no such file", "permission denied", "syntaxerror", "referenceerror",
	"unserialize", "deserializ",
}

var validatorPatterns = []string{
	"must be a valid uuid", "invalid uuid", "must be an integer", "must be a number",
	"expected number", "expected integer", "expected string", "expected boolean",
	"must be a boolean", "invalid email", "must be one of", "value is not a valid",
	"type_error.", "invalid_type", "methodargumenttypemismatchexception",
	"methodargumentnotvalidexception", "validationerror", "unprocessable entity",
	"bad_user_input", "graphql_validation_failed",
}

var validationEnvelopeKeys = []string{
	"errors", "detail", "violations", "fieldErrors", "validationErrors", "issues", "invalid_params",
}

// IsTypeValidationError reports whether a 400/422 (or GraphQL BAD_USER_INPUT)
// response is strictly a schema/input-type rejection with no real backend fault.
func IsTypeValidationError(status int, contentType, body, paramName string) bool {
	if status != 400 && status != 422 && status != 200 {
		return false
	}
	trimmed := strings.TrimSpace(body)
	if trimmed == "" {
		return false
	}
	lower := strings.ToLower(trimmed)
	for _, fault := range realFaultMarkers {
		if strings.Contains(lower, fault) {
			return false
		}
	}
	if status == 200 {
		return strings.Contains(lower, "bad_user_input") || strings.Contains(lower, "graphql_validation_failed")
	}
	for _, pat := range validatorPatterns {
		if strings.Contains(lower, pat) {
			return true
		}
	}
	isJSON := strings.Contains(strings.ToLower(contentType), "json") || (trimmed[0] == '{')
	if !isJSON {
		return false
	}
	var obj map[string]interface{}
	if err := json.Unmarshal([]byte(trimmed), &obj); err != nil {
		return false
	}
	hasEnvelope := false
	for _, k := range validationEnvelopeKeys {
		if _, ok := obj[k]; ok {
			hasEnvelope = true
			break
		}
	}
	if !hasEnvelope {
		return false
	}
	hasValidationWord := strings.Contains(lower, "invalid") ||
		strings.Contains(lower, "must be") ||
		strings.Contains(lower, "expected") ||
		strings.Contains(lower, "required") ||
		strings.Contains(lower, "not a valid") ||
		strings.Contains(lower, "format") ||
		strings.Contains(lower, "schema") ||
		strings.Contains(lower, "validation")
	if !hasValidationWord {
		return false
	}
	if len(paramName) >= 3 && strings.Contains(lower, strings.ToLower(paramName)) {
		return true
	}
	return strings.Contains(lower, "must be") || strings.Contains(lower, "not a valid") || strings.Contains(lower, "validation")
}
