package storage

import (
	"database/sql"
	"encoding/json"
	"fmt"
	"net/url"
	"path"
	"strings"

	"github.com/akha-security/akca/engine/internal/urlutil"
)

const embeddedEvidenceMarker = "\n\nevidence: "

// ExtractEmbeddedEvidence pulls the JSON evidence blob the engine appends to
// finding descriptions when evidence_json was not stored separately.
func ExtractEmbeddedEvidence(description string) string {
	idx := strings.Index(description, embeddedEvidenceMarker)
	if idx < 0 {
		return ""
	}
	return strings.TrimSpace(description[idx+len(embeddedEvidenceMarker):])
}

func (db *DB) ListScriptEndpoints(scanID string, limit int) ([]string, error) {
	query := `
SELECT DISTINCT url FROM endpoints
WHERE scan_id = ? AND (
  url LIKE '%.js' OR url LIKE '%.mjs' OR url LIKE '%.cjs' OR
  url LIKE '%.js?%' OR url LIKE '%.mjs?%' OR url LIKE '%.cjs?%' OR
  discovery_source IN ('script', 'js_bundle', 'js_analyzer', 'inline_js')
)
AND COALESCE(json_extract(discovery_trail_json, '$.request_template.response_status'), 0) NOT IN (404, 410, 429)
AND COALESCE(json_extract(discovery_trail_json, '$.request_template.response_status'), 0) < 500
`
	var rows *sql.Rows
	var err error
	if limit > 0 {
		rows, err = db.conn.Query(query+` LIMIT ?`, scanID, limit)
	} else {
		rows, err = db.conn.Query(query, scanID)
	}
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var urls []string
	for rows.Next() {
		var u string
		if err := rows.Scan(&u); err != nil {
			return nil, err
		}
		if isScriptURL(u) {
			urls = append(urls, u)
		}
	}
	return urls, rows.Err()
}

// JSDiscoveredEndpoint is a JS-derived API endpoint with its HTTP method for re-crawl.
type JSDiscoveredEndpoint struct {
	URL         string
	Method      string
	Body        string
	ContentType string
	Headers     map[string]string
}

// ListJSDiscoveredAPIURLs returns non-script endpoints found via JavaScript analysis.
func (db *DB) ListJSDiscoveredAPIURLs(scanID string, limit int) ([]string, error) {
	eps, err := db.ListJSDiscoveredAPIEndpoints(scanID, limit)
	if err != nil {
		return nil, err
	}
	urls := make([]string, 0, len(eps))
	for _, ep := range eps {
		urls = append(urls, ep.URL)
	}
	return urls, nil
}

// ListJSDiscoveredAPIEndpoints returns JS-discovered endpoints with HTTP methods.
func (db *DB) ListJSDiscoveredAPIEndpoints(scanID string, limit int) ([]JSDiscoveredEndpoint, error) {
	return db.listJSDiscoveredAPIEndpoints(scanID, limit, false)
}

// ListPendingJSDiscoveredAPIEndpoints selects only requests that have not
// already received an HTTP response during this scan.
func (db *DB) ListPendingJSDiscoveredAPIEndpoints(scanID string, limit int) ([]JSDiscoveredEndpoint, error) {
	return db.listJSDiscoveredAPIEndpoints(scanID, limit, true)
}

func (db *DB) listJSDiscoveredAPIEndpoints(scanID string, limit int, pendingOnly bool) ([]JSDiscoveredEndpoint, error) {
	query := `
SELECT url, method, COALESCE(discovery_trail_json,'') FROM endpoints
WHERE scan_id = ? AND (discovery_source IN ('js_analyzer', 'js_bundle', 'inline_js', 'js_ast')
 OR EXISTS (SELECT 1 FROM endpoint_observation_sources s
 WHERE s.scan_id = endpoints.scan_id AND s.url = endpoints.url AND s.method = endpoints.method
 AND s.source IN ('js_analyzer', 'js_bundle', 'inline_js', 'js_ast')))
`
	if pendingOnly {
		query += `AND COALESCE(json_extract(discovery_trail_json, '$.request_template.response_status'), 0) = 0 `
	}
	query += `ORDER BY COALESCE(discovery_confidence, 0) DESC, id ASC`
	rows, err := db.conn.Query(query, scanID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []JSDiscoveredEndpoint
	for rows.Next() {
		var u, method, trail string
		if err := rows.Scan(&u, &method, &trail); err != nil {
			return nil, err
		}
		if isScriptURL(u) || (pendingOnly && urlutil.HasPathTemplate(u)) {
			continue
		}
		if method == "" {
			method = "GET"
		}
		trail, err = db.openDiscoveryTrail(trail)
		if err != nil {
			return nil, err
		}
		ep := JSDiscoveredEndpoint{URL: u, Method: strings.ToUpper(method)}
		if trail != "" {
			var doc struct {
				RequestTemplate *struct {
					Body        string            `json:"body"`
					ContentType string            `json:"content_type"`
					Headers     map[string]string `json:"headers"`
				} `json:"request_template"`
			}
			if json.Unmarshal([]byte(trail), &doc) == nil && doc.RequestTemplate != nil {
				ep.Body = doc.RequestTemplate.Body
				ep.ContentType = doc.RequestTemplate.ContentType
				ep.Headers = doc.RequestTemplate.Headers
			}
		}
		out = append(out, ep)
		if limit > 0 && len(out) >= limit {
			break
		}
	}
	return out, rows.Err()
}

func isScriptURL(rawURL string) bool {
	u, err := url.Parse(rawURL)
	if err != nil {
		return false
	}
	switch strings.ToLower(path.Ext(u.Path)) {
	case ".js", ".mjs", ".cjs":
		return true
	default:
		return false
	}
}

// GetFindingLearningTarget returns the endpoint URL and vuln_class for a persisted finding ID.
func (db *DB) GetFindingLearningTarget(findingID int64) (endpointURL, vulnClass string, err error) {
	err = db.conn.QueryRow(`SELECT COALESCE(endpoint_url,''), COALESCE(vuln_class,'') FROM findings WHERE id = ?`, findingID).Scan(&endpointURL, &vulnClass)
	return endpointURL, vulnClass, err
}

// SaveFinding persists a finding and returns its row id. When evidenceJSON is
// non-empty it is stored on the finding row so the UI can render HTTP proof even
// if the separate evidence table lookup fails.
func (db *DB) SaveFinding(scanID, title, severity, vulnClass, description, endpoint, parameter string, confidence float64, evidenceJSON string) (int64, error) {
	if vulnClass == "secret_exposure" && evidenceJSON != "" {
		var err error
		evidenceJSON, err = db.protectEvidence(evidenceJSON)
		if err != nil {
			return 0, err
		}
	}
	return saveFinding(db.conn, scanID, title, severity, vulnClass, description, endpoint, parameter, confidence, evidenceJSON)
}

func saveFinding(exec findingExecutor, scanID, title, severity, vulnClass, description, endpoint, parameter string, confidence float64, evidenceJSON string) (int64, error) {
	res, err := exec.Exec(`
INSERT INTO findings (scan_id, title, description, severity, confidence, confidence_score, vuln_class, endpoint_url, parameter, evidence_json)
VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		scanID, title, description, severity, confidenceLabel(confidence), confidence, vulnClass, endpoint, parameter, evidenceJSON,
	)
	if err != nil {
		return 0, err
	}
	return res.LastInsertId()
}

func confidenceLabel(score float64) string {
	switch {
	case score >= 0.9:
		return "Confirmed"
	case score >= 0.75:
		return "HighConfidence"
	case score >= 0.55:
		return "Potential"
	default:
		return "NeedsManualReview"
	}
}

func (db *DB) GetFinding(findingID int64) (FindingRecord, error) {
	var rec FindingRecord
	err := db.conn.QueryRow(`
SELECT id, title, COALESCE(summary,''), COALESCE(description,''), severity, confidence,
       COALESCE(confidence_score,0), vuln_class, COALESCE(endpoint_url,''),
       COALESCE(parameter,''), COALESCE(evidence_json,''), created_at
FROM findings WHERE id = ?`, findingID).Scan(
		&rec.ID, &rec.Title, &rec.Summary, &rec.Description, &rec.Severity, &rec.Confidence,
		&rec.ConfidenceScore, &rec.VulnClass, &rec.EndpointURL, &rec.Parameter,
		&rec.EvidenceJSON, &rec.CreatedAt,
	)
	if err == sql.ErrNoRows {
		return rec, sql.ErrNoRows
	}
	if err == nil {
		rec.EvidenceJSON, err = db.openEvidence(rec.EvidenceJSON)
	}
	return rec, err
}

// EvidenceDisplayURL removes credentials, query data and fragments from URLs
// displayed in finding evidence. This value is never used to replay a request.
func EvidenceDisplayURL(raw string) string {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || u.Hostname() == "" || (u.Scheme != "http" && u.Scheme != "https") {
		return ""
	}
	u.User = nil
	u.RawQuery = ""
	u.ForceQuery = false
	u.Fragment = ""
	u.RawFragment = ""
	return u.String()
}

type findingExecutor interface {
	Exec(string, ...any) (sql.Result, error)
}

// SaveFindingWithProof commits the finding row and its typed observations
// together. Callers decide whether to publish an event only after it succeeds.
func (db *DB) SaveFindingWithProof(scanID, title, severity, vulnClass, description, endpoint, parameter string, confidence float64, evidenceType, evidenceJSON string, observations []VerificationObservationRecord) (int64, error) {
	tx, err := db.conn.Begin()
	if err != nil {
		return 0, err
	}
	defer tx.Rollback()
	id, err := saveFinding(tx, scanID, title, severity, vulnClass, description, endpoint, parameter, confidence, evidenceJSON)
	if err != nil {
		return 0, err
	}
	if err := saveFindingProof(tx, scanID, id, evidenceType, evidenceJSON, observations); err != nil {
		return 0, err
	}
	if err := tx.Commit(); err != nil {
		return 0, err
	}
	return id, nil
}

// SaveFindingProofVariant keeps supplemental evidence consistent with its
// observation rows without modifying the original finding.
func (db *DB) SaveFindingProofVariant(scanID string, id int64, evidenceType, evidenceJSON string, observations []VerificationObservationRecord) error {
	tx, err := db.conn.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if err := saveFindingProof(tx, scanID, id, evidenceType, evidenceJSON, observations); err != nil {
		return err
	}
	return tx.Commit()
}

func saveFindingProof(tx *sql.Tx, scanID string, id int64, evidenceType, evidenceJSON string, observations []VerificationObservationRecord) error {
	if len(observations) == 0 {
		return fmt.Errorf("finding proof has no observations")
	}
	if _, err := tx.Exec(`
INSERT INTO evidence (scan_id, finding_id, evidence_type, evidence_json)
VALUES (?, ?, ?, ?)`, scanID, id, evidenceType, evidenceJSON); err != nil {
		return err
	}
	for _, item := range observations {
		if item.ID == "" || item.ScanID != scanID {
			return fmt.Errorf("finding proof observation has an invalid ID or scan binding")
		}
		if err := saveVerificationObservation(tx, id, item); err != nil {
			return err
		}
		// The existing observation table uses a globally unique ID. A stale
		// collision must not silently leave the new finding without proof.
		var owner int64
		if err := tx.QueryRow("SELECT COALESCE(finding_id,0) FROM verification_observations WHERE id = ?", item.ID).Scan(&owner); err != nil {
			return err
		}
		if owner != id {
			return fmt.Errorf("finding proof observation already belongs to another finding")
		}
	}
	return nil
}
