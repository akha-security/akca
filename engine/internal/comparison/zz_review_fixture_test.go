package comparison

import (
	"path/filepath"
	"reflect"
	"testing"

	"github.com/akha-security/akca/engine/internal/storage"
)

func TestReviewComparisonPathsAgree(t *testing.T) {
	db, err := storage.Open(filepath.Join(t.TempDir(), "review.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if err := db.Migrate(); err != nil {
		t.Fatal(err)
	}
	const base, curr = "fixture-base", "fixture-current"
	for _, id := range []string{base, curr} {
		if err := db.EnsureScan(id); err != nil {
			t.Fatal(err)
		}
	}
	if err := db.SeedEndpointForTest(curr, "https://example.test/new-item"); err != nil {
		t.Fatal(err)
	}
	cachedFallback, err := db.CompareScansUI(base, curr)
	if err != nil {
		t.Fatal(err)
	}
	full, err := NewEngine(db).Compare(base, curr)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(cachedFallback.NewEndpoints, full.NewEndpoints) {
		t.Fatalf("fallback new endpoints=%v; full comparison new endpoints=%v; want identical results", cachedFallback.NewEndpoints, full.NewEndpoints)
	}
}
