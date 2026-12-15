package report

import (
	"encoding/json"
	"fmt"
	"github.com/akha-security/akca/engine/internal/storage"
)

func replayCommandForRecord(rec storage.FindingRecord) string {
	var evidence struct {
		SecureReplay json.RawMessage   `json:"secure_replay"`
		ReplayPlan   []json.RawMessage `json:"replay_plan"`
		Request      struct {
			URL string `json:"url"`
		} `json:"request"`
	}
	if json.Unmarshal([]byte(evidenceJSONFromRecord(rec)), &evidence) != nil {
		return ""
	}
	if (len(evidence.SecureReplay) == 0 || string(evidence.SecureReplay) == "null") && len(evidence.ReplayPlan) == 0 && evidence.Request.URL == "" {
		return ""
	}
	return fmt.Sprintf("akca replay --finding %d", rec.ID)
}
