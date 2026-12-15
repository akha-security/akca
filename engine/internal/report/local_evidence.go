package report

import (
	"encoding/json"
	"github.com/akha-security/akca/engine/internal/storage"
	"strings"
)

func localAPIKeyDetails(raw string) string {
	var value map[string]interface{}
	if json.Unmarshal([]byte(raw), &value) != nil {
		return raw
	}
	if token, ok := value["token"].(string); ok && token != "" {
		// Keep legacy output consumers working while showing the retained full
		// token, rather than a shortened hint, in an unmasked local export.
		value["token_hint"] = token
		if b, err := json.Marshal(value); err == nil {
			return string(b)
		}
	}
	return raw
}

func (b *Builder) recordForOutput(rec storage.FindingRecord, redact bool) storage.FindingRecord {
	if b.db == nil {
		return rec
	}
	raw := evidenceJSONFromRecord(rec)
	opened, err := b.db.OpenSecureReplay(raw)
	if err != nil {
		rec.Description += "\nExact encrypted local evidence is unavailable: " + err.Error()
		return rec
	}
	if opened != raw {
		rec.EvidenceJSON = opened
		if strings.Contains(rec.Description, "Raw request and response data were not retained.") {
			rec.Description = "Exact request and response evidence was recovered from encrypted local storage."
		}
	}
	return rec
}
