package checkpoint

import (
	"encoding/json"
	"path/filepath"
	"testing"

	"github.com/akha-security/akca/engine/internal/storage"
)

func auditCheckpointDB(t *testing.T) (*storage.DB, string) {
	t.Helper()
	db, err := storage.Open(filepath.Join(t.TempDir(), "review.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	if err := db.Migrate(); err != nil {
		t.Fatal(err)
	}
	const id = "fixture"
	if err := db.EnsureScan(id); err != nil {
		t.Fatal(err)
	}
	return db, id
}

func TestReviewCheckpointInvalidJSONPreservesGoodState(t *testing.T) {
	db, id := auditCheckpointDB(t)
	s := NewStore(db)
	if err := s.Save(id, State{Phase: "known-good"}); err != nil {
		t.Fatal(err)
	}
	saveErr := s.Save(id, State{Phase: "bad-state", Config: json.RawMessage("{")})
	st, ok, readErr := s.Latest(id)
	if saveErr == nil || !ok || readErr != nil || st.Phase != "known-good" {
		t.Fatalf("Save error=%v; Latest ok=%v phase=%q error=%v; want save failure and previous state", saveErr, ok, st.Phase, readErr)
	}
}

func TestReviewCheckpointWriteIsAtomic(t *testing.T) {
	db, id := auditCheckpointDB(t)
	s := NewStore(db)
	if err := s.Save(id, State{Phase: "known-good"}); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Conn().Exec(`
    CREATE TRIGGER fixture_fail_resume BEFORE INSERT ON resume_state
    BEGIN SELECT RAISE(ABORT, 'fixture write failure'); END
  `); err != nil {
		t.Fatal(err)
	}
	saveErr := s.Save(id, State{Phase: "should-not-commit"})
	st, ok, readErr := s.Latest(id)
	if saveErr == nil || !ok || readErr != nil || st.Phase != "known-good" {
		t.Fatalf("Save error=%v; Latest ok=%v phase=%q error=%v; want write failure and previous state", saveErr, ok, st.Phase, readErr)
	}
}
