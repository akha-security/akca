package storage

import (
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

func TestReviewPruneExceedingHalfSQLVariableLimit(t *testing.T) {
	db, err := Open(filepath.Join(t.TempDir(), "review.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if err := db.Migrate(); err != nil {
		t.Fatal(err)
	}
	var opt string
	if err := db.Conn().QueryRow("SELECT compile_options FROM pragma_compile_options WHERE compile_options LIKE 'MAX_VARIABLE_NUMBER=%'").Scan(&opt); err != nil {
		t.Fatal(err)
	}
	limit, err := strconv.Atoi(strings.TrimPrefix(opt, "MAX_VARIABLE_NUMBER="))
	if err != nil {
		t.Fatal(err)
	}
	if limit > 100000 {
		t.Skipf("test fixture bounded: SQL variable limit=%d", limit)
	}
	n := limit/2 + 2
	_, err = db.Conn().Exec(`
		WITH RECURSIVE series(n) AS (SELECT 1 UNION ALL SELECT n+1 FROM series WHERE n<?)
		INSERT INTO scans(id, status, config_json) SELECT printf('fixture-%d', n), 'completed', '{}' FROM series
	`, n)
	if err != nil {
		t.Fatal(err)
	}
	res, err := db.PruneScansBefore(time.Time{}, 1)
	if err != nil || res.ScansDeleted != int64(n-1) {
		t.Fatalf("limit=%d persisted scans=%d deleted=%d prune error=%v; want %d deleted without error", limit, n, res.ScansDeleted, err, n-1)
	}
}
