package verification

import (
	"crypto/sha256"
	"encoding/hex"
	"sort"
	"strings"
	"time"

	"github.com/google/uuid"
)

type ObservationRole string

const (
	RoleCrossOriginRead       ObservationRole = "cross_origin_read"
	RoleNativeBaseline        ObservationRole = "native_baseline"
	RoleBaselineReplay        ObservationRole = "baseline_replay"
	RolePositiveProbe         ObservationRole = "positive_probe"
	RolePositiveReplay        ObservationRole = "positive_replay"
	RoleNegativeControl       ObservationRole = "negative_control"
	RoleSyntaxControl         ObservationRole = "syntax_control"
	RoleTrueBranch            ObservationRole = "true_branch"
	RoleFalseBranch           ObservationRole = "false_branch"
	RoleStateBefore           ObservationRole = "state_before"
	RoleStateAfter            ObservationRole = "state_after"
	RoleAnonymousControl      ObservationRole = "anonymous_control"
	RoleAnonymousProbe        ObservationRole = "anonymous_probe"
	RoleExpiredSessionControl ObservationRole = "expired_session_control"
	RoleIdentityA             ObservationRole = "role_a"
	RoleIdentityB             ObservationRole = "role_b"
	RoleOASTCallback          ObservationRole = "oast_callback"
	RoleDOMExecution          ObservationRole = "dom_execution"
	RoleRuntimeTrace          ObservationRole = "runtime_trace"
)

// Observation is an immutable, typed record of one real request/response or
// externally received callback. RequestID identifies the actual exchange;
// role/attempt IDs alone do not establish independent execution.
type Observation struct {
	// BrowserRendered records a separate renderer invocation, not an HTTP replay.
	BrowserRendered bool            `json:"browser_rendered,omitempty"`
	BrowserRead     bool            `json:"browser_read,omitempty"`
	BrowserData     string          `json:"browser_data,omitempty"`
	ID              string          `json:"id"`
	ScanID          string          `json:"scan_id"`
	Module          string          `json:"module"`
	Endpoint        string          `json:"endpoint"`
	Parameter       string          `json:"parameter,omitempty"`
	Location        string          `json:"location,omitempty"`
	Role            ObservationRole `json:"role"`
	Attempt         int             `json:"attempt"`
	IdentityID      string          `json:"identity_id,omitempty"`
	RequestID       string          `json:"request_id,omitempty"`
	RequestMethod   string          `json:"request_method,omitempty"`
	RequestURL      string          `json:"request_url,omitempty"`
	RequestHash     string          `json:"request_hash,omitempty"`
	ResponseHash    string          `json:"response_hash,omitempty"`
	NormalizedHash  string          `json:"normalized_hash,omitempty"`
	StatusCode      int             `json:"status_code,omitempty"`
	ContentType     string          `json:"content_type,omitempty"`
	DurationMs      int64           `json:"duration_ms,omitempty"`
	StateBeforeHash string          `json:"state_before_hash,omitempty"`
	StateAfterHash  string          `json:"state_after_hash,omitempty"`
	OASTPayloadID   string          `json:"oast_payload_id,omitempty"`
	RuntimeTraceID  string          `json:"runtime_trace_id,omitempty"`
	RuntimeSink     string          `json:"runtime_sink,omitempty"`
	RuntimeSafe     bool            `json:"runtime_safe,omitempty"`
	CreatedAt       time.Time       `json:"created_at"`
}

func NewHTTPObservation(scanID, module, endpoint, parameter, location string, role ObservationRole,
	attempt int, identityID, method, requestURL, requestBody string, requestHeaders map[string]string,
	response ResponseSnapshot) Observation {
	method = strings.ToUpper(strings.TrimSpace(method))
	requestURL = strings.TrimSpace(requestURL)
	reqHash := hashParts(method, requestURL, requestBody, canonicalHeaders(requestHeaders))
	respHash := hashParts(response.Body)
	normHash := ProofResponseHash(module, response)
	id := hashParts(scanID, module, endpoint, parameter, location, string(role),
		intString(attempt), reqHash, respHash)
	return Observation{
		ID: id, ScanID: scanID, Module: module, Endpoint: endpoint, Parameter: parameter,
		Location: location, Role: role, Attempt: attempt, IdentityID: identityID,
		RequestMethod: method, RequestURL: requestURL, RequestHash: reqHash,
		ResponseHash: respHash, NormalizedHash: normHash, StatusCode: response.StatusCode,
		ContentType: response.ContentType, DurationMs: response.DurationMs, CreatedAt: time.Now().UTC(),
	}
}

// ProofResponseHash includes the status and the security-bearing headers for
// the module. Volatile transport headers (Date, request IDs, etc.) are excluded.
// The version tag prevents old body-only observations from matching by accident.
func ProofResponseHash(module string, response ResponseSnapshot) string {
	selected := map[string]string{}
	for name, value := range response.Headers {
		key := strings.ToLower(name)
		keep := key == "content-type"
		switch module {
		case "cors":
			keep = keep || strings.HasPrefix(key, "access-control-") || key == "vary"
		case "open_redirect", "oauth", "host_header", "host_poisoning":
			keep = keep || key == "location" || key == "refresh"
		case "crlf", "security_headers", "cookie_security":
			keep = key != "date" && key != "content-length" && key != "x-request-id"
		}
		if keep {
			selected[key] = strings.TrimSpace(value)
		}
	}
	return hashParts("proof-response-v2", intString(response.StatusCode),
		NormalizeVolatileFields(response.Body), canonicalHeaders(selected))
}

func NewOASTObservation(scanID, module, endpoint, parameter, location, payloadID, callbackURL string,
	attempt int) Observation {
	id := hashParts(scanID, module, endpoint, parameter, string(RoleOASTCallback), payloadID, callbackURL, intString(attempt))
	return Observation{
		ID: id, ScanID: scanID, Module: module, Endpoint: endpoint, Parameter: parameter,
		Location: location, Role: RoleOASTCallback, Attempt: attempt, OASTPayloadID: payloadID,
		RequestURL: callbackURL, CreatedAt: time.Now().UTC(),
	}
}

func NewRuntimeObservation(scanID, module, endpoint, parameter, location, requestID, traceID, sink string,
	attempt int, safe bool) Observation {
	id := hashParts(scanID, module, endpoint, parameter, string(RoleRuntimeTrace), requestID, traceID, sink, intString(attempt))
	return Observation{
		ID: id, ScanID: scanID, Module: module, Endpoint: endpoint, Parameter: parameter,
		Location: location, Role: RoleRuntimeTrace, Attempt: attempt, RequestID: requestID,
		RuntimeTraceID: traceID, RuntimeSink: sink, RuntimeSafe: safe, CreatedAt: time.Now().UTC(),
	}
}

func (o Observation) Valid() bool {
	if strings.TrimSpace(o.ID) == "" || strings.TrimSpace(o.ScanID) == "" ||
		strings.TrimSpace(o.Module) == "" || strings.TrimSpace(o.Endpoint) == "" ||
		strings.TrimSpace(string(o.Role)) == "" || o.Attempt <= 0 || o.CreatedAt.IsZero() {
		return false
	}
	if o.BrowserRendered {
		return strings.HasPrefix(o.RequestID, "browser-") && o.RequestMethod == "GET" && o.RequestURL != "" &&
			o.RequestHash != "" && o.ResponseHash != "" && o.NormalizedHash != "" && o.StatusCode == 0
	}
	if o.BrowserRead {
		return (o.Role == RoleCrossOriginRead || o.Role == RoleNegativeControl) && o.ResponseHash == hashParts(o.BrowserData)
	}
	if o.Role == RoleOASTCallback {
		return strings.TrimSpace(o.OASTPayloadID) != "" && strings.TrimSpace(o.RequestURL) != ""
	}
	if o.Role == RoleRuntimeTrace {
		return strings.TrimSpace(o.RequestID) != "" && strings.TrimSpace(o.RuntimeTraceID) != "" &&
			strings.TrimSpace(o.RuntimeSink) != ""
	}
	return strings.TrimSpace(o.RequestMethod) != "" && strings.TrimSpace(o.RequestURL) != "" &&
		strings.TrimSpace(o.RequestHash) != "" && strings.TrimSpace(o.ResponseHash) != "" &&
		strings.TrimSpace(o.NormalizedHash) != "" && o.StatusCode > 0
}

// NewBrowserObservation must be called only after Render returned successfully.
// Render does not expose HTTP status; never invent one from an earlier exchange.
func NewBrowserObservation(scanID, module, endpoint, parameter, location string, role ObservationRole, attempt int, requestURL, markup string) Observation {
	o := NewHTTPObservation(scanID, module, endpoint, parameter, location, role, attempt, "", "GET", requestURL, "", nil, ResponseSnapshot{Body: markup})
	o.BrowserRendered = true
	o.RequestID = "browser-" + uuid.NewString()
	o.ID = hashParts(o.ID, o.RequestID)
	return o
}

func ValidateObservations(items []Observation) bool {
	seen := make(map[string]struct{}, len(items))
	positive := make(map[string]bool)
	negative := make(map[string]bool)
	for _, item := range items {
		if !item.Valid() {
			return false
		}
		if _, duplicate := seen[item.ID]; duplicate {
			return false
		}
		seen[item.ID] = struct{}{}
		if item.RequestID != "" {
			switch item.Role {
			case RolePositiveProbe, RolePositiveReplay:
				positive[item.RequestID] = true
			case RoleNegativeControl:
				negative[item.RequestID] = true
			}
		}
	}
	for id := range positive {
		if negative[id] {
			return false
		}
	}
	return true
}

func canonicalHeaders(headers map[string]string) string {
	if len(headers) == 0 {
		return ""
	}
	keys := make([]string, 0, len(headers))
	for key := range headers {
		keys = append(keys, strings.ToLower(strings.TrimSpace(key)))
	}
	sort.Strings(keys)
	var b strings.Builder
	for _, key := range keys {
		b.WriteString(key)
		b.WriteByte(':')
		for original, value := range headers {
			if strings.EqualFold(strings.TrimSpace(original), key) {
				b.WriteString(value)
				break
			}
		}
		b.WriteByte('\n')
	}
	return b.String()
}

func hashParts(parts ...string) string {
	h := sha256.New()
	for _, part := range parts {
		_, _ = h.Write([]byte(part))
		_, _ = h.Write([]byte{0})
	}
	return hex.EncodeToString(h.Sum(nil))
}

func intString(v int) string {
	if v == 0 {
		return "0"
	}
	const digits = "0123456789"
	var buf [20]byte
	i := len(buf)
	for v > 0 {
		i--
		buf[i] = digits[v%10]
		v /= 10
	}
	return string(buf[i:])
}

// NewBrowserReadObservation records actual script-visible data, without
// presenting it as an HTTP response. Raw data is retained as proof.
func NewBrowserReadObservation(scanID, module, endpoint string, role ObservationRole, attempt int, data string) Observation {
	readID := uuid.NewString()
	return Observation{ID: hashParts(scanID, module, endpoint, string(role), readID, data), RequestID: readID, ScanID: scanID, Module: module, Endpoint: endpoint, Role: role, Attempt: attempt, BrowserRead: true, BrowserData: data, ResponseHash: hashParts(data), CreatedAt: time.Now().UTC()}
}
