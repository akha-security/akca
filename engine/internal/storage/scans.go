package storage

import (
	"time"
)

func (db *DB) EnsureScan(scanID string) error {
	now := time.Now().UTC().Format("2006-01-02 15:04:05")
	_, err := db.conn.Exec(
		`INSERT INTO scans (id, status, config_json, started_at, created_at, updated_at) VALUES (?, 'running', '{}', ?, ?, ?)
		 ON CONFLICT(id) DO UPDATE SET updated_at = ?`,
		scanID, now, now, now, now,
	)
	return err
}

// UpdateScanStatus updates the status of a scan (e.g. running, completed, failed, stopped).
func (db *DB) UpdateScanStatus(scanID, status string) error {
	now := time.Now().UTC().Format("2006-01-02 15:04:05")
	if status == "completed" || status == "failed" || status == "stopped" || status == "partial" || status == "timeout" {
		_, err := db.conn.Exec(
			`UPDATE scans SET status = ?, completed_at = COALESCE(completed_at, ?), updated_at = ? WHERE id = ?`,
			status, now, now, scanID,
		)
		return err
	}
	_, err := db.conn.Exec(
		`UPDATE scans SET status = ?, updated_at = ? WHERE id = ?`,
		status, now, scanID,
	)
	return err
}

// UpdateScanFinished records the final status, total requests, and completion timestamp.
func (db *DB) UpdateScanFinished(scanID, status string, totalRequests int64, startedAt, completedAt time.Time) error {
	startStr := startedAt.UTC().Format("2006-01-02 15:04:05")
	compStr := completedAt.UTC().Format("2006-01-02 15:04:05")
	now := time.Now().UTC().Format("2006-01-02 15:04:05")
	_, err := db.conn.Exec(
		`UPDATE scans SET status = ?, requests_sent = MAX(COALESCE(requests_sent, 0), ?), started_at = ?, completed_at = ?, updated_at = ? WHERE id = ?`,
		status, totalRequests, startStr, compStr, now, scanID,
	)
	return err
}

// UpdateScanMetrics persists real-time request counts for a scan.
func (db *DB) UpdateScanMetrics(scanID string, totalRequests int64) error {
	_, err := db.conn.Exec(
		`UPDATE scans SET requests_sent = MAX(COALESCE(requests_sent, 0), ?), updated_at = datetime('now') WHERE id = ?`,
		totalRequests, scanID,
	)
	return err
}

// UpdateScanConfig persists the sanitized configuration JSON for a scan.
func (db *DB) UpdateScanConfig(scanID, configJSON string) error {
	_, err := db.conn.Exec(
		`UPDATE scans SET config_json = ?, updated_at = datetime('now') WHERE id = ?`,
		configJSON, scanID,
	)
	return err
}

// LatestScanID returns the ID of the most recently created scan in the database.
func (db *DB) LatestScanID() (string, error) {
	var id string
	err := db.conn.QueryRow(`SELECT id FROM scans ORDER BY created_at DESC LIMIT 1`).Scan(&id)
	return id, err
}

// ScanSummary describes a persisted scan record for CLI history listings.
type ScanSummary struct {
	ID           string `json:"id"`
	Status       string `json:"status"`
	StartedAt    string `json:"started_at,omitempty"`
	CompletedAt  string `json:"completed_at,omitempty"`
	RequestsSent int64  `json:"requests_sent"`
	Findings     int64  `json:"findings"`
}

// ListScans returns the most recent scans in descending creation order.
func (db *DB) ListScans(limit int) ([]ScanSummary, error) {
	if limit <= 0 {
		limit = 20
	}
	if limit > 500 {
		limit = 500
	}
	rows, err := db.conn.Query(`
		SELECT s.id, COALESCE(s.status, ''), COALESCE(s.started_at, ''), COALESCE(s.completed_at, ''),
		       COALESCE(s.requests_sent, 0),
		       (SELECT COUNT(*) FROM findings f WHERE f.scan_id = s.id)
		FROM scans s
		ORDER BY s.created_at DESC
		LIMIT ?`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []ScanSummary
	for rows.Next() {
		var item ScanSummary
		if err := rows.Scan(&item.ID, &item.Status, &item.StartedAt, &item.CompletedAt, &item.RequestsSent, &item.Findings); err != nil {
			return nil, err
		}
		out = append(out, item)
	}
	return out, rows.Err()
}

// ScanStatus returns the persisted lifecycle status for a scan.
func (db *DB) ScanStatus(scanID string) (string, error) {
	var status string
	err := db.conn.QueryRow(`SELECT status FROM scans WHERE id = ?`, scanID).Scan(&status)
	return status, err
}
