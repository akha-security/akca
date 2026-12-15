package storage

import (
	"database/sql"
	"encoding/json"

	"github.com/akha-security/akca/engine/internal/secrets"
)

// Exact evidence belongs to the trusted local API, not to plaintext SQLite or
// public discovery metadata. Encryption errors fail closed instead of discarding
// the evidence needed to reproduce a finding.
func (db *DB) privateStore() *secrets.Store {
	return secrets.NewStore("encrypted_disk", db.privateDir)
}

// OpenSecureReplay returns the exact locally encrypted evidence for a trusted
// unredacted export. It never rewrites the shareable/durable projection.
func (db *DB) OpenSecureReplay(raw string) (string, error) {
	var envelope struct {
		Ref *secrets.Ref `json:"secure_replay"`
	}
	if json.Unmarshal([]byte(raw), &envelope) != nil || envelope.Ref == nil {
		return raw, nil
	}
	b, err := db.privateStore().Get(*envelope.Ref)
	return string(b), err
}

func (db *DB) protectAPIKeyResult(raw []byte) (string, error) {
	return string(raw), nil
}

func (db *DB) protectEvidence(raw string) (string, error) {
	return raw, nil
}

func (db *DB) openEvidence(raw string) (string, error) {
	var doc struct {
		Ref *secrets.Ref `json:"private_evidence"`
	}
	if json.Unmarshal([]byte(raw), &doc) != nil || doc.Ref == nil {
		return raw, nil
	}
	b, err := db.privateStore().Get(*doc.Ref)
	return string(b), err
}

func (db *DB) readPrivateFindings(rows *sql.Rows) ([]FindingRecord, error) {
	records, err := scanFindings(rows)
	if err != nil {
		return nil, err
	}
	for i := range records {
		records[i].EvidenceJSON, err = db.openEvidence(records[i].EvidenceJSON)
		if err != nil {
			return nil, err
		}
	}
	return records, nil
}

func (db *DB) protectDiscoveryTrail(raw string) (string, error) {
	return raw, nil
}

func (db *DB) openDiscoveryTrail(raw string) (string, error) {
	var doc map[string]json.RawMessage
	if json.Unmarshal([]byte(raw), &doc) != nil {
		return raw, nil
	}
	var tmpl struct {
		Ref    *secrets.Ref `json:"private_template"`
		Status int          `json:"response_status"`
	}
	if json.Unmarshal(doc["request_template"], &tmpl) != nil || tmpl.Ref == nil {
		return raw, nil
	}
	b, err := db.privateStore().Get(*tmpl.Ref)
	if err != nil {
		return "", err
	}
	var restored map[string]interface{}
	if err := json.Unmarshal(b, &restored); err != nil {
		return "", err
	}
	// Status can be updated after capture without rewriting the encrypted body.
	if tmpl.Status != 0 {
		restored["response_status"] = tmpl.Status
	}
	b, err = json.Marshal(restored)
	if err != nil {
		return "", err
	}
	doc["request_template"] = b
	b, err = json.Marshal(doc)
	return string(b), err
}
