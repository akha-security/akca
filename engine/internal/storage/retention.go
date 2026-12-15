package storage

import (
	"database/sql"
	"fmt"
	"strings"
	"time"
)

// RetentionResult describes a prune operation. Tables holds the number of rows
// removed per table so callers can report what was cleaned up.
type RetentionResult struct {
	ScansDeleted int64            `json:"scans_deleted"`
	Tables       map[string]int64 `json:"tables,omitempty"`
}

// PruneScansBefore deletes terminal scans completed before cutoff and, when
// maxScans is positive, all but the newest maxScans terminal scans. Child rows
// are removed in the same transaction; deferred foreign keys let the deletes
// run in any order without violating constraints.
func (db *DB) PruneScansBefore(cutoff time.Time, maxScans int) (RetentionResult, error) {
	result := RetentionResult{Tables: map[string]int64{}}
	if cutoff.IsZero() && maxScans <= 0 {
		return result, nil
	}
	tx, err := db.conn.Begin()
	if err != nil {
		return result, err
	}
	defer tx.Rollback()
	if _, err := tx.Exec(`PRAGMA defer_foreign_keys = ON`); err != nil {
		return result, err
	}
	if err := stageRetentionScanIDs(tx, cutoff, maxScans); err != nil {
		return result, err
	}
	const selected = `SELECT id FROM temp.akca_retention_ids`
	var count int
	if err := tx.QueryRow(`SELECT count(*) FROM temp.akca_retention_ids`).Scan(&count); err != nil {
		return result, err
	}
	if count == 0 {
		return result, nil
	}

	// Child tables that reference parents indirectly (without a scan_id).
	indirect := []struct {
		name string
		sql  string
	}{
		{"response_records", `DELETE FROM response_records WHERE request_id IN
			(SELECT id FROM request_records WHERE scan_id IN (` + selected + `))`},
		{"parameters", `DELETE FROM parameters WHERE endpoint_id IN
			(SELECT id FROM endpoints WHERE scan_id IN (` + selected + `))`},
		{"endpoint_intelligence", `DELETE FROM endpoint_intelligence WHERE endpoint_id IN
			(SELECT id FROM endpoints WHERE scan_id IN (` + selected + `))`},
		{"user_finding_annotations", `DELETE FROM user_finding_annotations WHERE finding_id IN
			(SELECT id FROM findings WHERE scan_id IN (` + selected + `))`},
		{"shared_findings", `DELETE FROM shared_findings WHERE finding_id IN
			(SELECT id FROM findings WHERE scan_id IN (` + selected + `))`},
		{"comparison_scan_diffs", `DELETE FROM comparison_scan_diffs
			WHERE previous_scan_id IN (` + selected + `) OR current_scan_id IN (` + selected + `)`},
	}
	for _, item := range indirect {
		res, err := tx.Exec(item.sql)
		if err != nil {
			return RetentionResult{}, fmt.Errorf("prune %s: %w", item.name, err)
		}
		removed, _ := res.RowsAffected()
		if removed > 0 {
			result.Tables[item.name] = removed
		}
	}

	tables, err := scanScopedTables(tx)
	if err != nil {
		return RetentionResult{}, err
	}
	for _, table := range tables {
		if table == "scans" {
			continue
		}
		res, err := tx.Exec(`DELETE FROM ` + quoteIdentifier(table) + ` WHERE scan_id IN (` + selected + `)`)
		if err != nil {
			return RetentionResult{}, fmt.Errorf("prune %s: %w", table, err)
		}
		removed, _ := res.RowsAffected()
		if removed > 0 {
			result.Tables[table] = removed
		}
	}
	res, err := tx.Exec(`DELETE FROM scans WHERE id IN (` + selected + `)`)
	if err != nil {
		return RetentionResult{}, fmt.Errorf("prune scans: %w", err)
	}
	result.ScansDeleted, err = res.RowsAffected()
	if err != nil {
		return RetentionResult{}, err
	}
	if _, err := tx.Exec(`DROP TABLE temp.akca_retention_ids`); err != nil {
		return RetentionResult{}, err
	}
	if err := tx.Commit(); err != nil {
		return RetentionResult{}, fmt.Errorf("commit prune: %w", err)
	}
	return result, nil
}

// stageRetentionScanIDs materializes the selection on the transaction's
// connection, so deletion uses no per-scan bind variables and reuses one set.
func stageRetentionScanIDs(tx *sql.Tx, cutoff time.Time, maxScans int) error {
	if _, err := tx.Exec(`CREATE TEMP TABLE akca_retention_ids (id TEXT PRIMARY KEY) WITHOUT ROWID`); err != nil {
		return err
	}
	const terminal = `status IN ('completed','failed','stopped','partial','timeout')`
	if !cutoff.IsZero() {
		if _, err := tx.Exec(`INSERT INTO temp.akca_retention_ids
			SELECT id FROM scans WHERE `+terminal+`
			AND COALESCE(completed_at, created_at) < ?`, cutoff.UTC().Format("2006-01-02 15:04:05")); err != nil {
			return err
		}
	}
	if maxScans > 0 {
		if _, err := tx.Exec(`INSERT OR IGNORE INTO temp.akca_retention_ids
			SELECT id FROM scans WHERE `+terminal+`
			ORDER BY COALESCE(completed_at, created_at) DESC, id DESC LIMIT -1 OFFSET ?`, maxScans); err != nil {
			return err
		}
	}
	return nil
}

func scanScopedTables(tx *sql.Tx) ([]string, error) {
	rows, err := tx.Query(`SELECT name FROM sqlite_master WHERE type='table'
		AND name NOT LIKE 'sqlite_%' AND name NOT LIKE '%_fts_%' AND name <> 'scans'
		ORDER BY name`)
	if err != nil {
		return nil, err
	}
	var names []string
	for rows.Next() {
		var name string
		if err := rows.Scan(&name); err != nil {
			rows.Close()
			return nil, err
		}
		names = append(names, name)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, err
	}
	var out []string
	for _, name := range names {
		columns, err := tx.Query(`PRAGMA table_info(` + quoteIdentifier(name) + `)`)
		if err != nil {
			return nil, err
		}
		hasScanID := false
		for columns.Next() {
			var cid, notNull, primaryKey int
			var columnName, columnType string
			var defaultValue interface{}
			if err := columns.Scan(&cid, &columnName, &columnType, &notNull, &defaultValue, &primaryKey); err != nil {
				columns.Close()
				return nil, err
			}
			if columnName == "scan_id" {
				hasScanID = true
			}
		}
		columns.Close()
		if err := columns.Err(); err != nil {
			return nil, err
		}
		if hasScanID {
			out = append(out, name)
		}
	}
	return out, nil
}

// Checkpoint flushes the WAL and truncates it, returning disk space to the OS.
func (db *DB) Checkpoint() error {
	_, err := db.conn.Exec(`PRAGMA wal_checkpoint(TRUNCATE)`)
	return err
}

// DatabaseSizeBytes reports the logical SQLite database size.
func (db *DB) DatabaseSizeBytes() (int64, error) {
	var pages, pageSize int64
	if err := db.conn.QueryRow(`PRAGMA page_count`).Scan(&pages); err != nil {
		return 0, err
	}
	if err := db.conn.QueryRow(`PRAGMA page_size`).Scan(&pageSize); err != nil {
		return 0, err
	}
	return pages * pageSize, nil
}

func quoteIdentifier(name string) string {
	return `"` + strings.ReplaceAll(name, `"`, `""`) + `"`
}
