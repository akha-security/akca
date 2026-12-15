package storage

// A readiness entry is successful only when configured is explicitly true.
// CASE guards json_type against malformed payloads left in older databases.
const coverageGapPredicate = `CASE
	WHEN event_type = 'module_readiness' THEN
		CASE WHEN json_valid(event_json) THEN json_type(event_json, '$.configured') IS NOT 'true' ELSE 1 END
	ELSE event_type IN ('coverage_gap','resource_limit_reached','scan_error')
END`

const coverageEventTypes = `('module_readiness','coverage_gap','resource_limit_reached','scan_error',
	'verification_suppressed','php2shell_assessment','php2shell_probe')`

type CoverageCounts struct {
	Gaps         int
	Diagnostics  int
	RoutineSkips int
}

// CoverageEventCounts evaluates all persisted events. Display limits do not
// affect the result used by reports and policy evaluation.
func (db *DB) CoverageEventCounts(scanID string) (CoverageCounts, error) {
	var counts CoverageCounts
	err := db.conn.QueryRow(`SELECT
		COALESCE(SUM(`+coverageGapPredicate+`), 0),
		COALESCE(SUM(event_type IN `+coverageEventTypes+`), 0),
		COALESCE(SUM(event_type = 'plugin_skipped'), 0)
		FROM timeline_events WHERE scan_id = ?
		AND (event_type IN `+coverageEventTypes+` OR event_type = 'plugin_skipped')`, scanID).
		Scan(&counts.Gaps, &counts.Diagnostics, &counts.RoutineSkips)
	return counts, err
}

// ListCoverageDiagnostics gives gaps priority over nonblocking diagnostics.
func (db *DB) ListCoverageDiagnostics(scanID string, limit int) ([]TimelineRow, error) {
	if limit <= 0 {
		limit = 200
	}
	rows, err := db.conn.Query(`SELECT id, event_type, summary, COALESCE(event_json,''), created_at
		FROM timeline_events WHERE scan_id = ? AND event_type IN `+coverageEventTypes+`
		ORDER BY (`+coverageGapPredicate+`) DESC, id ASC LIMIT ?`, scanID, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []TimelineRow
	for rows.Next() {
		var row TimelineRow
		if err := rows.Scan(&row.ID, &row.EventType, &row.Summary, &row.EventJSON, &row.CreatedAt); err != nil {
			return nil, err
		}
		out = append(out, row)
	}
	return out, rows.Err()
}
