package distributed

import (
	"encoding/json"
	"errors"
	"testing"
	"time"
)

func TestExpiredLeaseRejectsAllMutationsAndCommitsFinalFailure(t *testing.T) {
	db, c := testCoordinator(t)
	defer db.Close()
	now := time.Date(2026, 12, 7, 0, 0, 0, 0, time.UTC)
	c.now = func() time.Time { return now }
	id, err := c.Enqueue(Spec{IdempotencyKey: "expiry", Type: JobReport, ScanID: "expiry", Payload: json.RawMessage(`{}`), MaxAttempts: 1})
	if err != nil {
		t.Fatal(err)
	}
	if _, err = c.Lease("worker"); err != nil {
		t.Fatal(err)
	}
	if err = c.Heartbeat(id, "worker"); err != nil {
		t.Fatalf("fresh subsecond lease rejected: %v", err)
	}
	now = now.Add(time.Hour)
	for _, mutate := range []func() error{func() error { return c.Heartbeat(id, "worker") }, func() error { return c.Checkpoint(id, "worker", map[string]int{"n": 1}) }, func() error { return c.Complete(id, "worker") }, func() error { return c.Fail(id, "worker", errors.New("fixture")) }} {
		if err = mutate(); !errors.Is(err, ErrLeaseLost) {
			t.Fatalf("expired lease mutation accepted: %v", err)
		}
	}
	if _, err = c.Lease("other"); !errors.Is(err, ErrNoJob) {
		t.Fatal(err)
	}
	j, err := c.Get(id)
	if err != nil || j.Status != StatusFailed {
		t.Fatalf("final lease not terminal: %+v %v", j, err)
	}
}
