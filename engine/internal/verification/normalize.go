package verification

import "regexp"

var (
	volatileTimestampRE = regexp.MustCompile(`\b\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?\b|(?i:(?:timestamp|time|date|created|updated|modified|expires|issued|generated|_at|_on)\s*["':=]\s*)(\d{10,13})\b`)
	volatileUUIDRE      = regexp.MustCompile(`(?i)\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b`)
	volatileTokenRE     = regexp.MustCompile(`(?i)\b(?:csrf|csrf_?token|xsrf|xsrf_?token|token|request_?id|trace_?id|session_?id|sid|nonce|state|authenticity_token|__RequestVerificationToken|_token|anti_?forgery)\b(['"]?\s*[:=]\s*['"]?)[a-zA-Z0-9._~-]{8,}`)
	volatileHiddenRE    = regexp.MustCompile(`(?i)<input[^>]+name=["']?(?:csrf|xsrf|_token|nonce|authenticity_token|token)[^>]+value=["']?([a-zA-Z0-9._~-]+)["']?`)
	// Require a JSON/assignment context or known key prefix so that hex
	// fragments inside SQL error messages, payload reflections and data
	// dumps are preserved for differential comparison.
	volatileHexHashRE    = regexp.MustCompile(`(?i)(?:hash|checksum|etag|signature|digest|csrf|nonce|token)["':=\s]+[0-9a-fA-F]{32,64}\b`)
	volatileNumericSeqRE = regexp.MustCompile(`(?i)\b(?:count|counter|seq|sequence|rand|random|nonce|ticket|timestamp)\b\s*[:=]\s*\d+\b`)
	volatileHTMLNonceRE  = regexp.MustCompile(`(?i)\bnonce=["'][A-Za-z0-9+/=_-]{8,}["']`)
	volatileJWTRE        = regexp.MustCompile(`\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]*\b`)
	volatileHTTPDateRE   = regexp.MustCompile(`\b(?:Mon|Tue|Wed|Thu|Fri|Sat|Sun),\s+\d{1,2}\s+(?:Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec)\s+\d{4}\s+\d{2}:\d{2}:\d{2}\s+GMT\b`)
	volatileTelemetryRE  = regexp.MustCompile(`(?i)("?(?:duration|elapsed|latency|execution_?time|server_?time|request_?id|trace_?id|correlation_?id|span_?id|build_?id)"?\s*:\s*)(?:"[^"]{4,128}"|\d+(?:\.\d+)?)`)
)

// NormalizeVolatileFields removes common per-request values before response
// comparisons. All verification paths use this single normalization policy.
func NormalizeVolatileFields(body string) string {
	body = volatileTimestampRE.ReplaceAllString(body, "__TS__")
	body = volatileHTTPDateRE.ReplaceAllString(body, "__HTTP_DATE__")
	body = volatileUUIDRE.ReplaceAllString(body, "__UUID__")
	body = volatileJWTRE.ReplaceAllString(body, "__JWT__")
	body = volatileHTMLNonceRE.ReplaceAllString(body, `nonce="__NONCE__"`)
	body = volatileHiddenRE.ReplaceAllString(body, "__CSRF_HIDDEN__")
	body = volatileTokenRE.ReplaceAllString(body, "__VOLATILE__")
	body = volatileTelemetryRE.ReplaceAllString(body, `${1}"__TELEMETRY__"`)
	body = volatileHexHashRE.ReplaceAllString(body, "__HASH__")
	body = volatileNumericSeqRE.ReplaceAllString(body, "__SEQ__")
	return body
}
