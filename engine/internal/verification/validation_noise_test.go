package verification

import "testing"

func TestValidationNoiseSuppressionSafety(t *testing.T) {
	// Pydantic / FastAPI 422
	fastapi := `{"detail":[{"loc":["query","id"],"msg":"value is not a valid integer","type":"type_error.integer"}]}`
	if !IsTypeValidationError(422, "application/json", fastapi, "id") {
		t.Fatal("expected FastAPI 422 validation error to be classified as validation noise")
	}

	// GraphQL HTTP 200 BAD_USER_INPUT
	gql := `{"errors":[{"message":"Int cannot represent non-integer value","extensions":{"code":"BAD_USER_INPUT"}}]}`
	if !IsTypeValidationError(200, "application/json", gql, "id") {
		t.Fatal("expected GraphQL BAD_USER_INPUT to be classified as validation noise")
	}

	// Spring Boot 400
	spring := `{"error":"Bad Request","message":"MethodArgumentTypeMismatchException: Failed to convert value"}`
	if !IsTypeValidationError(400, "application/json", spring, "id") {
		t.Fatal("expected Spring type mismatch 400 to be classified as validation noise")
	}

	// CRITICAL: Real SQL error on HTTP 400/500 must NEVER be suppressed
	sqlErr := `{"detail":"SQLSTATE[42601]: syntax error at or near 'invalid'","errors":["bad"]}`
	if IsTypeValidationError(400, "application/json", sqlErr, "id") {
		t.Fatal("real SQL error must NEVER be suppressed as validation noise")
	}

	// Real template error must NEVER be suppressed
	sstiErr := `{"errors":[{"message":"jinja2.exceptions.TemplateSyntaxError"}]}`
	if IsTypeValidationError(422, "application/json", sstiErr, "name") {
		t.Fatal("real template error must NEVER be suppressed as validation noise")
	}

	// Real command output or XML entity error on HTTP 400 with param "id" must NEVER be suppressed
	cmdErr := `{"detail":"invalid id output uid=1000(www-data) gid=1000(www-data)"}`
	if IsTypeValidationError(400, "application/json", cmdErr, "id") {
		t.Fatal("command output marker on HTTP 400 must NEVER be suppressed")
	}
	xmlErr := `{"errors":["invalid XML entity reference in field id"]}`
	if IsTypeValidationError(400, "application/json", xmlErr, "id") {
		t.Fatal("XML entity error on HTTP 400 must NEVER be suppressed")
	}

	// Engine.Verify integration
	res := NewEngine(nil, nil).Verify(Candidate{
		ScanID:    "s1",
		Module:    "sqli",
		VulnClass: "sqli",
		Parameter: "id",
		Baseline:  ResponseSnapshot{StatusCode: 200, Body: `{"id":1}`},
		Probe:     ResponseSnapshot{StatusCode: 422, ContentType: "application/json", Body: fastapi},
	})
	if !res.Suppressed || !hasReason(res, ReasonValidationError) {
		t.Fatalf("expected validation error to be suppressed in Verify, got %+v", res)
	}
}
