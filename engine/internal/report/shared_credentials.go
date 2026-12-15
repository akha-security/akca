package report

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/url"
	"slices"
	"strings"
	"unicode"

	"github.com/akha-security/akca/engine/internal/storage"
)

func (opts Options) shareable() bool {
	return false
}

type credentialEvidence struct {
	Kind   string `json:"secret_kind"`
	Value  string `json:"secret_value"`
	Digest string `json:"secret_sha256"`
	Source string `json:"source_url"`
	File   string `json:"source_file"`
	Line   int    `json:"line"`
}

func findingCredential(rec storage.FindingRecord) (credentialEvidence, bool) {
	if rec.VulnClass != "secret_exposure" {
		return credentialEvidence{}, false
	}
	var v credentialEvidence
	err := json.Unmarshal([]byte(evidenceJSONFromRecord(rec)), &v)
	return v, err == nil && (v.Kind != "" || v.Value != "" || v.Digest != "")
}

type savedCredentialStatus struct {
	service string
	status  string
	token   string
	digest  [sha256.Size]byte
	hasKey  bool
}

// sharedCredentials projects existing observations onto APIKeySection fields
// while preserving raw detected values without masking.
func (b *Builder) sharedCredentials(opts Options) ([]APIKeySection, error) {
	if len(opts.VulnClasses) != 0 && !slices.Contains(opts.VulnClasses, "secret_exposure") {
		return nil, nil
	}
	validationByKey := make(map[[sha256.Size]byte]savedCredentialStatus)
	var validations []savedCredentialStatus
	validationErr := b.db.IterateScanAPIKeyValidationRecords(opts.ScanID, func(rec storage.APIKeyValidationRecord) error {
		item := savedCredentialStatus{service: credentialProvider(rec.Service), status: credentialStatus(rec.Status)}
		var body struct {
			Token string `json:"token"`
		}
		if json.Unmarshal([]byte(rec.ResultJSON), &body) == nil && body.Token != "" {
			item.token = body.Token
			item.hasKey = true
			item.digest = sha256.Sum256([]byte(body.Token))
			if _, exists := validationByKey[item.digest]; exists {
				return nil // rows arrive newest first
			}
			validationByKey[item.digest] = item
		}
		if len(validations) < 200 {
			validations = append(validations, item)
		}
		return nil
	})

	filter := b.Filter(opts)
	filter.VulnClasses = []string{"secret_exposure"}
	// Detected credentials are inventory, not a claim of proof. Do not apply
	// the primary findings' implicit confidence filter to this separate section.
	filter.Confidences = opts.Confidences
	var items []APIKeySection
	matched := make(map[[sha256.Size]byte]bool)
	findingsErr := b.db.IterateFindingsFiltered(filter, func(rec storage.FindingRecord) error {
		v, ok := findingCredential(rec)
		if !ok {
			return nil
		}
		if opts.FastPartial && opts.MaxFindings > 0 && len(items) >= opts.MaxFindings {
			return errFindingLimitReached
		}
		service := credentialKindProvider(v.Kind)
		status := "not_validated"
		if digest, ok := credentialDigest(v); ok {
			if item, found := validationByKey[digest]; found {
				matched[digest] = true
				if item.service != "Unknown" {
					service = item.service
				}
				status = item.status
			}
		}
		source := v.Source
		if v.File != "" {
			source = v.File
		}
		if source == "" {
			source = rec.EndpointURL
		}
		entry := sharedCredentialRow(service, status, v.Value)
		entry.FindingID = rec.ID
		entry.SourceFile = sharedCredentialSource(source, v.Value)
		if v.Line > 0 {
			entry.Line = v.Line
		}
		items = append(items, entry)
		return nil
	})
	if errors.Is(findingsErr, errFindingLimitReached) {
		findingsErr = nil
	}
	if len(opts.FindingIDs) == 0 {
		for _, v := range validations {
			if !v.hasKey || !matched[v.digest] {
				items = append(items, sharedCredentialRow(v.service, v.status, v.token))
			}
		}
	}
	return items, errors.Join(validationErr, findingsErr)
}

func sharedCredentialRow(service, status, rawKey string) APIKeySection {
	return APIKeySection{
		Service: service, Status: status, MaskedKey: rawKey,
		Risk: APIKeyRisk(status, service), Remediation: APIKeyRemediation(status, service),
	}
}

func credentialDigest(e credentialEvidence) ([sha256.Size]byte, bool) {
	if e.Value != "" {
		return sha256.Sum256([]byte(e.Value)), true
	}
	var digest [sha256.Size]byte
	b, err := hex.DecodeString(e.Digest)
	if err != nil || len(b) != len(digest) {
		return digest, false
	}
	copy(digest[:], b)
	return digest, true
}

// sharedCredentialSource normalizes a source path without masking secrets.
func sharedCredentialSource(raw, key string) string {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || (u.Scheme != "" && u.Scheme != "http" && u.Scheme != "https") {
		return ""
	}
	path := u.Path
	if path == "/" {
		return ""
	}
	path = strings.Map(func(r rune) rune {
		if unicode.IsControl(r) || unicode.Is(unicode.Cf, r) || r == '\u2028' || r == '\u2029' {
			return -1
		}
		return r
	}, path)
	return path
}

func credentialKindProvider(kind string) string {
	first, _, _ := strings.Cut(strings.ToLower(strings.TrimSpace(kind)), "_")
	return credentialProvider(first)
}

// Restrict user-facing labels rather than placing arbitrary persisted strings
// in columns that are expected to contain metadata only.
func credentialProvider(raw string) string {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "github", "github_pat":
		return "GitHub"
	case "gitlab":
		return "GitLab"
	case "aws":
		return "AWS"
	case "google", "gcp":
		return "Google Cloud"
	case "openai":
		return "OpenAI"
	case "anthropic":
		return "Anthropic"
	case "huggingface":
		return "Hugging Face"
	case "postman":
		return "Postman"
	case "doppler":
		return "Doppler"
	case "slack":
		return "Slack"
	case "stripe":
		return "Stripe"
	case "azure":
		return "Azure"
	case "digitalocean":
		return "DigitalOcean"
	case "sendgrid":
		return "SendGrid"
	case "twilio":
		return "Twilio"
	case "mailgun":
		return "Mailgun"
	default:
		return "Unknown"
	}
}

func credentialStatus(raw string) string {
	status := strings.ToLower(strings.TrimSpace(raw))
	switch status {
	case "valid", "active", "expired", "invalid", "rate-limited", "network-error":
		return status
	default:
		return "unknown"
	}
}

func credentialStatusLabel(status string) string {
	if status == "not_validated" {
		return "Not validated"
	}
	return status
}
