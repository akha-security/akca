package comparison

import (
	"encoding/json"

	"github.com/akha-security/akca/engine/internal/storage"
)

type Engine struct {
	db *storage.DB
}

func NewEngine(db *storage.DB) *Engine {
	return &Engine{db: db}
}

type Diff struct {
	storage.ComparisonDiff
}

func (e *Engine) Compare(prevScanID, currScanID string) (Diff, error) {
	result, err := e.db.CompareScansUI(prevScanID, currScanID)
	if err != nil {
		return Diff{}, err
	}
	diff := Diff{ComparisonDiff: result}
	raw, err := json.Marshal(result)
	if err != nil {
		return diff, err
	}
	if err := e.db.SaveComparisonDiff(prevScanID, currScanID, string(raw)); err != nil {
		return diff, err
	}
	return diff, nil
}
