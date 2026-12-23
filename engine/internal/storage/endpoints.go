package storage

import (
	"database/sql"
	"encoding/json"
	"fmt"
	"strings"
)

const maxTrailResponseBytes = 4096

type sqlExecutor interface {
	QueryRow(query string, args ...interface{}) *sql.Row
	Exec(query string, args ...interface{}) (sql.Result, error)
}

func (db *DB) SaveDiscoveredEndpoint(scanID string, ep interface{}) error {
	if err := db.EnsureScan(scanID); err != nil {
		return fmt.Errorf("ensure scan: %w", err)
	}
	return db.saveDiscoveredEndpointExec(db.conn, scanID, ep)
}

// SaveDiscoveredEndpointsBatch persists multiple discovered endpoints in a
// single SQLite transaction. EnsureScan runs before opening the transaction to
// avoid deadlocking on the single-connection SQLite pool.
func (db *DB) SaveDiscoveredEndpointsBatch(scanID string, eps []interface{}) error {
	if len(eps) == 0 {
		return nil
	}
	if len(eps) == 1 {
		return db.SaveDiscoveredEndpoint(scanID, eps[0])
	}
	if err := db.EnsureScan(scanID); err != nil {
		return fmt.Errorf("ensure scan: %w", err)
	}
	tx, err := db.conn.Begin()
	if err != nil {
		return fmt.Errorf("begin endpoint batch tx: %w", err)
	}
	for _, ep := range eps {
		if err := db.saveDiscoveredEndpointExec(tx, scanID, ep); err != nil {
			_ = tx.Rollback()
			return err
		}
	}
	return tx.Commit()
}

func (db *DB) saveDiscoveredEndpointExec(exec sqlExecutor, scanID string, ep interface{}) error {
	b, err := json.Marshal(ep)
	if err != nil {
		return err
	}
	b = compactDiscoveryTrail(b)
	type endpointFields struct {
		URL           string  `json:"url"`
		Method        string  `json:"method"`
		NormalizedURL string  `json:"normalized_url"`
		Source        string  `json:"source"`
		Confidence    float64 `json:"confidence"`
		WhyDiscovered string  `json:"why_discovered"`
	}
	var fields endpointFields
	if err := json.Unmarshal(b, &fields); err != nil {
		return err
	}
	if fields.Method == "" {
		fields.Method = "GET"
	}
	if fields.NormalizedURL == "" {
		fields.NormalizedURL = fields.URL
	}

	var existingTrail string
	_ = exec.QueryRow(`SELECT discovery_trail_json FROM endpoints WHERE scan_id = ? AND url = ? AND method = ?`,
		scanID, fields.URL, fields.Method).Scan(&existingTrail)

	existingTrail, err = db.openDiscoveryTrail(existingTrail)
	if err != nil {
		return err
	}
	trail := mergeDiscoveryTrail(existingTrail, string(b))
	trail, err = db.protectDiscoveryTrail(trail)
	if err != nil {
		return err
	}
	_, err = exec.Exec(`
INSERT OR IGNORE INTO endpoints (scan_id, url, method, normalized_url, discovery_source, discovery_confidence, discovery_trail_json)
VALUES (?, ?, ?, ?, ?, ?, ?)`,
		scanID, fields.URL, fields.Method, fields.NormalizedURL,
		fields.Source, fields.Confidence, trail,
	)
	if err != nil {
		return fmt.Errorf("save discovered endpoint: %w", err)
	}
	_, err = exec.Exec(`
UPDATE endpoints SET discovery_trail_json = ?, discovery_confidence = MAX(discovery_confidence, ?)
WHERE scan_id = ? AND url = ? AND method = ?`,
		trail, fields.Confidence, scanID, fields.URL, fields.Method,
	)
	if err != nil {
		return fmt.Errorf("update endpoint trail: %w", err)
	}
	_, err = exec.Exec(`
INSERT OR IGNORE INTO endpoint_observation_sources (scan_id, url, method, source)
VALUES (?, ?, ?, ?)`, scanID, fields.URL, fields.Method, fields.Source)
	if err != nil {
		return fmt.Errorf("save endpoint observation source: %w", err)
	}
	return nil
}

// SaveEndpointResponseStatus records a failed baseline without replacing the
// observed request template or discovery source.
func (db *DB) SaveEndpointResponseStatus(endpointID int64, status int) error {
	var trailJSON string
	if err := db.conn.QueryRow(`SELECT COALESCE(discovery_trail_json, '') FROM endpoints WHERE id = ?`, endpointID).Scan(&trailJSON); err != nil {
		return err
	}
	trailJSON, err := db.openDiscoveryTrail(trailJSON)
	if err != nil {
		return err
	}
	trail := map[string]interface{}{}
	if trailJSON != "" {
		if err := json.Unmarshal([]byte(trailJSON), &trail); err != nil {
			return err
		}
	}
	template, ok := trail["request_template"].(map[string]interface{})
	if !ok {
		template = map[string]interface{}{}
	}
	template["response_status"] = status
	trail["request_template"] = template
	updated, err := json.Marshal(trail)
	if err != nil {
		return err
	}
	protected, err := db.protectDiscoveryTrail(string(updated))
	if err != nil {
		return err
	}
	_, err = db.execWrite(`UPDATE endpoints SET discovery_trail_json = ? WHERE id = ?`, protected, endpointID)
	return err
}

// SaveEndpointRequestTemplate merges a repaired or enriched request template
// into an endpoint's stored discovery trail without dropping existing metadata.
func (db *DB) SaveEndpointRequestTemplate(endpointID int64, tmpl DiscoveryRequestTemplate) error {
	var trailJSON string
	if err := db.conn.QueryRow(`SELECT COALESCE(discovery_trail_json, '') FROM endpoints WHERE id = ?`, endpointID).Scan(&trailJSON); err != nil {
		return err
	}
	trailJSON, err := db.openDiscoveryTrail(trailJSON)
	if err != nil {
		return err
	}
	trail := map[string]interface{}{}
	if trailJSON != "" {
		if err := json.Unmarshal([]byte(trailJSON), &trail); err != nil {
			return err
		}
	}
	existing, ok := trail["request_template"].(map[string]interface{})
	if !ok {
		existing = map[string]interface{}{}
	}
	if tmpl.Method != "" {
		existing["method"] = tmpl.Method
	}
	if tmpl.URL != "" {
		existing["url"] = tmpl.URL
	}
	if tmpl.Body != "" {
		existing["body"] = tmpl.Body
	}
	if tmpl.ContentType != "" {
		existing["content_type"] = tmpl.ContentType
	}
	if len(tmpl.Headers) > 0 {
		hdrs, ok := existing["headers"].(map[string]interface{})
		if !ok {
			hdrs = map[string]interface{}{}
		}
		for k, v := range tmpl.Headers {
			if k != "" && v != "" {
				hdrs[k] = v
			}
		}
		existing["headers"] = hdrs
	}
	if tmpl.ResponseStatus > 0 {
		existing["response_status"] = tmpl.ResponseStatus
	}
	if len(tmpl.ResponseHeaders) > 0 {
		rh := make(map[string]interface{}, len(tmpl.ResponseHeaders))
		for k, v := range tmpl.ResponseHeaders {
			rh[k] = v
		}
		existing["response_headers"] = rh
	}
	if tmpl.ResponseBody != "" {
		existing["response_body"] = tmpl.ResponseBody
	}
	trail["request_template"] = existing
	updated, err := json.Marshal(trail)
	if err != nil {
		return err
	}
	protected, err := db.protectDiscoveryTrail(string(updated))
	if err != nil {
		return err
	}
	_, err = db.execWrite(`UPDATE endpoints SET discovery_trail_json = ? WHERE id = ?`, protected, endpointID)
	return err
}

func mergeDiscoveryTrail(existingJSON, incomingJSON string) string {
	if existingJSON == "" {
		return incomingJSON
	}
	var existingDoc map[string]interface{}
	var incomingDoc map[string]interface{}
	if json.Unmarshal([]byte(existingJSON), &existingDoc) != nil ||
		json.Unmarshal([]byte(incomingJSON), &incomingDoc) != nil {
		return incomingJSON
	}
	existingTmpl, existHasTmpl := existingDoc["request_template"].(map[string]interface{})
	incomingTmpl, incHasTmpl := incomingDoc["request_template"].(map[string]interface{})
	if existHasTmpl && len(existingTmpl) > 0 {
		if !incHasTmpl || len(incomingTmpl) == 0 {
			incomingDoc["request_template"] = existingTmpl
		} else {
			existingSource, _ := existingDoc["source"].(string)
			incomingSource, _ := incomingDoc["source"].(string)
			existingWins := requestTemplateSourceRank(existingSource) > requestTemplateSourceRank(incomingSource)
			for _, field := range []string{"method", "url", "body", "content_type"} {
				existingValue, _ := existingTmpl[field].(string)
				incomingValue, _ := incomingTmpl[field].(string)
				if existingValue != "" && (incomingValue == "" || existingWins) {
					incomingTmpl[field] = existingValue
				}
			}
			incomingTmpl["headers"] = mergeTemplateHeaders(existingTmpl["headers"], incomingTmpl["headers"], existingWins)
			incomingDoc["request_template"] = incomingTmpl
		}
		if merged, err := json.Marshal(incomingDoc); err == nil {
			return string(merged)
		}
	}
	return incomingJSON
}

func requestTemplateSourceRank(source string) int {
	switch source {
	case "browser_xhr":
		return 4
	case "api_import", "graphql", "websocket":
		return 3
	case "js_ast", "js_bundle", "inline_js":
		return 2
	case "form":
		return 1
	default:
		return 0
	}
}

func mergeTemplateHeaders(existingRaw, incomingRaw interface{}, existingWins bool) map[string]interface{} {
	existing, _ := existingRaw.(map[string]interface{})
	incoming, _ := incomingRaw.(map[string]interface{})
	out := make(map[string]interface{}, len(existing)+len(incoming))
	canonicalKeys := make(map[string]string, len(existing)+len(incoming))
	for key, value := range existing {
		out[key] = value
		canonicalKeys[strings.ToLower(strings.TrimSpace(key))] = key
	}
	for key, value := range incoming {
		canonical := strings.ToLower(strings.TrimSpace(key))
		storedKey, exists := canonicalKeys[canonical]
		if !exists {
			out[key] = value
			canonicalKeys[canonical] = key
			continue
		}
		if !existingWins {
			// HTTP field names are case-insensitive. Replace the earlier spelling
			// as well as its value so a replay never emits duplicate logical fields.
			delete(out, storedKey)
			out[key] = value
			canonicalKeys[canonical] = key
		}
	}
	return out
}

func compactDiscoveryTrail(raw []byte) []byte {
	var doc map[string]interface{}
	if json.Unmarshal(raw, &doc) != nil {
		return raw
	}
	tmpl, ok := doc["request_template"].(map[string]interface{})
	if !ok {
		return raw
	}
	if body, ok := tmpl["response_body"].(string); ok && len(body) > maxTrailResponseBytes {
		tmpl["response_body"] = body[:maxTrailResponseBytes] + "...[truncated]"
		doc["request_template"] = tmpl
		out, err := json.Marshal(doc)
		if err == nil {
			return out
		}
	}
	return raw
}

func (db *DB) GetEndpointID(scanID, url, method string) (int64, error) {
	if method == "" {
		method = "GET"
	}
	row := db.conn.QueryRow(`SELECT id FROM endpoints WHERE scan_id = ? AND url = ? AND method = ? LIMIT 1`, scanID, url, method)
	var id int64
	if err := row.Scan(&id); err != nil {
		return 0, err
	}
	return id, nil
}

func (db *DB) CountEndpoints(scanID string) (int, error) {
	row := db.conn.QueryRow(`SELECT COUNT(*) FROM endpoints WHERE scan_id = ?`, scanID)
	var count int
	if err := row.Scan(&count); err != nil {
		return 0, err
	}
	return count, nil
}

// endpointDiscoveryOrderSQL prioritizes write/API endpoints before query-heavy
// GET pages so hidden-parameter discovery spends its budget on native POST/
// JSON/form surfaces before speculative query probing.
const endpointDiscoveryOrderSQL = `
ORDER BY
  CASE WHEN upper(method) IN ('POST','PUT','PATCH','DELETE') THEN 0 ELSE 1 END,
  CASE WHEN COALESCE(json_extract(discovery_trail_json, '$.request_template.body'), '') <> '' THEN 0 ELSE 1 END,
  CASE WHEN instr(lower(url), '/api/') > 0 OR instr(lower(url), '/graphql') > 0 OR instr(lower(url), '/v1/') > 0 THEN 0 ELSE 1 END,
  CASE WHEN instr(lower(url), '?') > 0 THEN 0 ELSE 1 END,
  CASE WHEN instr(lower(url), '.js') > 0 OR instr(lower(url), '.css') > 0 OR instr(lower(url), '.png') > 0 OR instr(lower(url), '.jpg') > 0 THEN 1 ELSE 0 END,
  id ASC`
