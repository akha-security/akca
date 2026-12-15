package fuzzing

import (
	"context"
	"errors"
	"github.com/akha-security/akca/engine/internal/config"
	"github.com/akha-security/akca/engine/internal/httpclient"
	"github.com/akha-security/akca/engine/internal/scope"
	"github.com/akha-security/akca/engine/internal/storage"
	"path/filepath"
	"testing"
)

type unavailableDoer struct{}

func (unavailableDoer) Do(context.Context, string, string, []byte, map[string]string) (httpclient.RequestResponse, error) {
	return httpclient.RequestResponse{}, errors.New("fixture transport unavailable")
}
func TestFailedFuzzingReportsIncompleteCoverage(t *testing.T) {
	db, err := storage.Open(filepath.Join(t.TempDir(), "fixture.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if err = db.Migrate(); err != nil {
		t.Fatal(err)
	}
	cfg := config.DefaultScanConfig()
	cfg.IncludeDomains = []string{"a.test"}
	gap := false
	e := NewEngine("fixture", unavailableDoer{}, scope.NewEngine(cfg), db, func(kind, _ string, _ map[string]interface{}) error {
		if kind == "coverage_gap" {
			gap = true
		}
		return nil
	}, 1)
	err = e.RunTasks(context.Background(), []FuzzTask{{URL: "https://a.test/admin", Method: "GET"}})
	if !errors.Is(err, ErrCoverageIncomplete) || !gap || e.probed.Load() != 1 {
		t.Fatalf("err=%v gap=%v attempts=%d", err, gap, e.probed.Load())
	}
}
