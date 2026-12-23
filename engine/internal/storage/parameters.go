package storage

import (
	"database/sql"
	"encoding/json"
)

type DiscoveryRequestTemplate struct {
	Method          string            `json:"method"`
	URL             string            `json:"url"`
	Headers         map[string]string `json:"headers,omitempty"`
	Body            string            `json:"body,omitempty"`
	ContentType     string            `json:"content_type,omitempty"`
	ResponseStatus  int               `json:"response_status,omitempty"`
	ResponseHeaders map[string]string `json:"response_headers,omitempty"`
	ResponseBody    string            `json:"response_body,omitempty"`
}

type DiscoveryEndpoint struct {
	ID              int64
	URL             string
	Method          string
	RequestTemplate DiscoveryRequestTemplate
}

func (db *DB) ListDiscoveryEndpoints(scanID string, limit int) ([]DiscoveryEndpoint, error) {
	query := `SELECT id, url, method, COALESCE(discovery_trail_json, '') FROM endpoints
WHERE scan_id = ? 
	  AND COALESCE(json_extract(discovery_trail_json, '$.request_template.response_status'), 0) NOT IN (404, 410, 429)
	  AND COALESCE(json_extract(discovery_trail_json, '$.request_template.response_status'), 0) < 500 ` + endpointDiscoveryOrderSQL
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
	out := make([]DiscoveryEndpoint, 0)
	for rows.Next() {
		var ep DiscoveryEndpoint
		var trailJSON string
		if err := rows.Scan(&ep.ID, &ep.URL, &ep.Method, &trailJSON); err != nil {
			return nil, err
		}
		trailJSON, err = db.openDiscoveryTrail(trailJSON)
		if err != nil {
			return nil, err
		}
		var trail struct {
			RequestTemplate *DiscoveryRequestTemplate `json:"request_template"`
		}
		if trailJSON != "" && json.Unmarshal([]byte(trailJSON), &trail) == nil && trail.RequestTemplate != nil {
			ep.RequestTemplate = *trail.RequestTemplate
		}
		out = append(out, ep)
	}
	return out, rows.Err()
}

type BatchParameter struct {
	EndpointID int64
	Name       string
	Location   string
	Priority   int
}

func (db *DB) SaveParameter(endpointID int64, name, location string, priority int) error {
	_, err := db.execWrite(`
INSERT INTO parameters (endpoint_id, name, location, priority) VALUES (?, ?, ?, ?)
ON CONFLICT(endpoint_id, name, location) DO UPDATE SET priority = MAX(parameters.priority, excluded.priority)`,
		endpointID, name, location, priority,
	)
	return err
}

func (db *DB) SaveParametersBatch(items []BatchParameter) error {
	if len(items) == 0 {
		return nil
	}
	if len(items) == 1 {
		return db.SaveParameter(items[0].EndpointID, items[0].Name, items[0].Location, items[0].Priority)
	}
	tx, err := db.conn.Begin()
	if err != nil {
		return err
	}
	stmt, err := tx.Prepare(`
INSERT INTO parameters (endpoint_id, name, location, priority) VALUES (?, ?, ?, ?)
ON CONFLICT(endpoint_id, name, location) DO UPDATE SET priority = MAX(parameters.priority, excluded.priority)`)
	if err != nil {
		_ = tx.Rollback()
		return err
	}
	defer func() { _ = stmt.Close() }()
	for _, item := range items {
		if _, err := stmt.Exec(item.EndpointID, item.Name, item.Location, item.Priority); err != nil {
			_ = tx.Rollback()
			return err
		}
	}
	return tx.Commit()
}

func (db *DB) CountParameters(endpointID int64) (int, error) {
	row := db.conn.QueryRow(`SELECT COUNT(*) FROM parameters WHERE endpoint_id = ?`, endpointID)
	var n int
	if err := row.Scan(&n); err != nil {
		return 0, err
	}
	return n, nil
}

// EnsureEndpoint returns existing endpoint ID or inserts a new endpoint for the given URL and method.
func (db *DB) EnsureEndpoint(scanID, endpointURL, method string) (int64, error) {
	return db.EnsureEndpointWithTemplate(scanID, endpointURL, method, nil, "")
}

// EnsureEndpointWithTemplate returns an existing endpoint ID or creates one,
// preserving captured request headers and content type when the trail is empty.
func (db *DB) EnsureEndpointWithTemplate(scanID, endpointURL, method string, headers map[string]string, contentType string) (int64, error) {
	if err := db.EnsureScan(scanID); err != nil {
		return 0, err
	}
	var id int64
	var existingTrail string
	err := db.conn.QueryRow(`SELECT id, COALESCE(discovery_trail_json, '') FROM endpoints WHERE scan_id = ? AND url = ? AND method = ?`, scanID, endpointURL, method).Scan(&id, &existingTrail)
	buildTrail := func() (string, error) {
		if len(headers) == 0 && contentType == "" {
			return "", nil
		}
		doc := map[string]interface{}{
			"url":    endpointURL,
			"method": method,
			"source": "param_discovery",
			"request_template": map[string]interface{}{
				"method":       method,
				"url":          endpointURL,
				"headers":      headers,
				"content_type": contentType,
			},
		}
		raw, mErr := json.Marshal(doc)
		if mErr != nil {
			return "", mErr
		}
		return db.protectDiscoveryTrail(string(raw))
	}
	if err == nil && id > 0 {
		if existingTrail == "" && (len(headers) > 0 || contentType != "") {
			if trail, tErr := buildTrail(); tErr == nil && trail != "" {
				_, _ = db.execWrite(`UPDATE endpoints SET discovery_trail_json = ? WHERE id = ?`, trail, id)
			}
		}
		return id, nil
	}
	trail, tErr := buildTrail()
	if tErr != nil {
		return 0, tErr
	}
	var trailArg interface{}
	if trail != "" {
		trailArg = trail
	}
	res, err := db.execWrite(`INSERT INTO endpoints (scan_id, url, method, normalized_url, discovery_trail_json) VALUES (?, ?, ?, ?, ?)`,
		scanID, endpointURL, method, endpointURL, trailArg)
	if err != nil {
		if errRow := db.conn.QueryRow(`SELECT id FROM endpoints WHERE scan_id = ? AND url = ? AND method = ?`, scanID, endpointURL, method).Scan(&id); errRow == nil && id > 0 {
			return id, nil
		}
		return 0, err
	}
	return res.LastInsertId()
}
