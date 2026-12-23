package wafintel

import (
	"context"
	"encoding/json"
	"html"
	"net/http"
	"net/url"
	"strings"

	"github.com/akha-security/akca/engine/internal/storage"
	"github.com/akha-security/akca/engine/internal/urlutil"
)

type EventSink func(eventType, message string, payload map[string]interface{}) error

// HTTPDoer performs outbound requests during WAF calibration.
type HTTPDoer interface {
	Do(ctx context.Context, method, rawURL string, body []byte, headers map[string]string) (statusCode int, respBody string, err error)
}

type Runner struct {
	scanID string
	db     *storage.DB
	emit   EventSink
	client HTTPDoer
}

type CalibrationOptions struct {
	MaxStrategies            int
	DisablePayloadAdaptation bool
	AllowProtocolMutations   bool
}

func NewRunner(scanID string, db *storage.DB, emit EventSink) *Runner {
	return &Runner{scanID: scanID, db: db, emit: emit}
}

func (r *Runner) SetClient(client HTTPDoer) {
	r.client = client
}

func (r *Runner) Calibrate(ctx context.Context, targets []string) error {
	return r.CalibrateWithOptions(ctx, targets, CalibrationOptions{MaxStrategies: 3})
}

func (r *Runner) CalibrateWithOptions(ctx context.Context, targets []string, opts CalibrationOptions) error {
	_ = r.emit("waf_evasion_started", "waf evasion intelligence started", map[string]interface{}{"scan_id": r.scanID})
	if opts.DisablePayloadAdaptation {
		return r.emit("waf_evasion_finished", "WAF payload adaptation disabled", map[string]interface{}{"scan_id": r.scanID, "disabled": true})
	}
	for _, target := range targets {
		if ctx.Err() != nil {
			break
		}
		host := HostFromTarget(target)
		if host == "" {
			continue
		}
		learn := r.loadWAFLearn(host)
		probeURL := calibrationURL(target)
		baselineStatus, baselineBody := r.probe(ctx, probeURL, "akca-baseline", nil)
		learn = r.probeParserTomography(ctx, probeURL, baselineStatus, baselineBody, learn)
		if learn.Decoder.QueryURLDecodeObserved || learn.Decoder.QueryPlusObserved {
			_ = r.emit("parser_tomography_observed", "query decoder behavior observed", map[string]interface{}{
				"scan_id": r.scanID, "host": host, "decoder_profile": learn.Decoder,
			})
		}

		waf, err := r.db.GetWAFProfile(r.scanID, host)
		if err != nil || waf.Vendor == "" {
			_ = r.db.SaveWAFLearningProfile(host, learn)
			continue
		}

		// Character Pre-flight Matrix: probe critical separator/injection characters
		learn = r.probeCharacterMatrix(ctx, probeURL, baselineStatus, baselineBody, learn)

		strategies := vendorStrategies[strings.ToLower(strings.TrimSpace(waf.Vendor))]
		if len(strategies) == 0 {
			strategies = defaultStrategies()
		}
		limit := len(strategies)
		maxStrategies := opts.MaxStrategies
		if maxStrategies <= 0 {
			maxStrategies = 3
		}
		if limit > maxStrategies {
			limit = maxStrategies
		}
		for i := 0; i < limit; i++ {
			if ctx.Err() != nil {
				break
			}
			strategy := strategies[i]
			if !opts.AllowProtocolMutations {
				strategy.Protocol = nil
			}
			sample := strategySamplePayload(strategy)
			mutated, headers := ApplyStrategy(sample, strategy)
			if !strategyMutatesMeaningfully(sample, mutated, strategy) {
				continue
			}
			testURL := probeURL
			if strings.Contains(testURL, "?") {
				testURL += "&"
			} else {
				testURL += "?"
			}
			isHPP := false
			for _, trick := range strategy.Protocol {
				if trick == "hpp" {
					isHPP = true
					break
				}
			}
			if isHPP {
				baseMutated := strings.TrimSuffix(mutated, "&akca=1")
				testURL += "akca_waf_probe=" + url.QueryEscape(baseMutated) + "&akca_waf_probe=1"
			} else {
				probeVal := mutated
				if !IsURLSafePayload(mutated) {
					probeVal = url.QueryEscape(mutated)
				}
				testURL += "akca_waf_probe=" + probeVal
			}
			status, body := r.probe(ctx, testURL, mutated, headers)
			if status == 0 || status == http.StatusTooManyRequests {
				continue
			}
			blocked := isWAFBlocked(baselineStatus, baselineBody, status, body)
			learn = RecordStrategyResult(learn, strategy.ID, !blocked)
			for _, enc := range strategy.Encodings {
				learn = RecordTechniqueResult(learn, enc, !blocked)
			}
			for _, protocol := range strategy.Protocol {
				learn = RecordTechniqueResult(learn, "protocol:"+protocol, !blocked)
			}
			raw, _ := json.Marshal(map[string]interface{}{
				"vendor": waf.Vendor, "strategy_id": strategy.ID, "blocked": blocked,
				"status": status, "headers": headers,
			})
			_ = r.db.SaveWAFBypassResult(r.scanID, strategy.ID, string(raw))
		}

		strategy := SelectStrategy(waf.Vendor, learn)
		if !opts.AllowProtocolMutations {
			strategy.Protocol = nil
		}
		_, headers := ApplyStrategy(`<script>alert(1)</script>`, strategy)
		result := map[string]interface{}{
			"vendor": waf.Vendor, "strategy_id": strategy.ID, "headers": headers, "verified": r.client != nil,
		}
		raw, _ := json.Marshal(result)
		_ = r.db.SaveWAFBypassResult(r.scanID, strategy.ID, string(raw))
		_ = r.db.SaveWAFLearningProfile(host, learn)
		_ = r.emit("waf_strategy_selected", strategy.Name, map[string]interface{}{
			"scan_id": r.scanID, "host": host, "vendor": waf.Vendor, "strategy_id": strategy.ID,
			"encodings": strategy.Encodings, "protocol": strategy.Protocol, "decoder_profile": learn.Decoder,
		})
	}
	_ = r.emit("waf_evasion_finished", "waf evasion intelligence finished", map[string]interface{}{"scan_id": r.scanID})
	return nil
}

// probeParserTomography sends inert markers whose reflected form reveals the
// target's query normalization pipeline. A result is persisted only when the
// exact marker is observable in the response.
func (r *Runner) probeParserTomography(ctx context.Context, probeURL string, baseStatus int, baseBody string, learn LearningProfile) LearningProfile {
	if r.client == nil || ctx.Err() != nil {
		return learn
	}
	prefix := "akcaT9Q"
	depthWireValue := prefix + "%252541z"
	status, body := r.probe(ctx, appendRawQuery(probeURL, "akca_tomography", depthWireValue), depthWireValue, nil)
	if !isWAFBlocked(baseStatus, baseBody, status, body) {
		if depth, observed := inferQueryURLDecodeDepth(body, prefix); observed {
			recordQueryURLDecodeDepth(&learn.Decoder, depth)
		}
	}

	plusWireValue := prefix + "P+Qz"
	status, body = r.probe(ctx, appendRawQuery(probeURL, "akca_tomography_plus", plusWireValue), plusWireValue, nil)
	if !isWAFBlocked(baseStatus, baseBody, status, body) {
		switch {
		case responseContainsMarker(body, prefix+"P Qz"):
			recordQueryPlusBehavior(&learn.Decoder, true)
		case responseContainsMarker(body, prefix+"P+Qz"):
			recordQueryPlusBehavior(&learn.Decoder, false)
		}
	}
	return learn
}

func recordQueryURLDecodeDepth(profile *DecoderProfile, depth int) {
	if profile.QueryURLDecodeObserved && profile.QueryURLDecodeDepth != depth {
		profile.QueryURLDecodeConflict = true
		return
	}
	profile.QueryURLDecodeDepth = depth
	profile.QueryURLDecodeObserved = true
}

func recordQueryPlusBehavior(profile *DecoderProfile, plusAsSpace bool) {
	if profile.QueryPlusObserved && profile.QueryPlusAsSpace != plusAsSpace {
		profile.QueryPlusConflict = true
		return
	}
	profile.QueryPlusAsSpace = plusAsSpace
	profile.QueryPlusObserved = true
}

func inferQueryURLDecodeDepth(body, prefix string) (int, bool) {
	candidates := []struct {
		depth  int
		marker string
	}{
		{3, prefix + "Az"},
		{2, prefix + "%41z"},
		{1, prefix + "%2541z"},
		{0, prefix + "%252541z"},
	}
	for _, candidate := range candidates {
		if responseContainsMarker(body, candidate.marker) {
			return candidate.depth, true
		}
	}
	return 0, false
}

func responseContainsMarker(body, marker string) bool {
	return strings.Contains(body, marker) || strings.Contains(body, html.EscapeString(marker))
}

func appendRawQuery(rawURL, name, rawValue string) string {
	u, err := url.Parse(rawURL)
	if err != nil {
		return rawURL
	}
	pair := url.QueryEscape(name) + "=" + rawValue
	if u.RawQuery == "" {
		u.RawQuery = pair
	} else {
		u.RawQuery += "&" + pair
	}
	return u.String()
}

func (r *Runner) probe(ctx context.Context, rawURL, payload string, headers map[string]string) (int, string) {
	if r.client == nil {
		return 0, ""
	}
	status, body, err := r.client.Do(ctx, http.MethodGet, rawURL, nil, headers)
	if err != nil {
		return 0, ""
	}
	return status, body
}

// probeCharacterMatrix sends harmless single characters or minimal probes to map
// which syntactic characters trigger WAF blocks and which encodings bypass them.
func (r *Runner) probeCharacterMatrix(ctx context.Context, probeURL string, baseStatus int, baseBody string, learn LearningProfile) LearningProfile {
	if r.client == nil {
		return learn
	}

	charTests := []struct {
		token string
		char  string
	}{
		{"single_quote", "'"},
		{"double_quote", `"`},
		{"angle_bracket", "<"},
		{"semicolon", ";"},
		{"pipe", "|"},
	}

	sep := "?"
	if strings.Contains(probeURL, "?") {
		sep = "&"
	}

	for _, ct := range charTests {
		if ctx.Err() != nil {
			break
		}
		testURL := probeURL + sep + "akca_char_probe=" + url.QueryEscape("akca_"+ct.char)
		status, body := r.probe(ctx, testURL, ct.char, nil)
		if status == 0 || status == http.StatusTooManyRequests {
			continue
		}
		blocked := isWAFBlocked(baseStatus, baseBody, status, body)
		learn = RecordCharResult(learn, ct.token, !blocked)

		// If a character was blocked, immediately test if double-url or unicode bypasses it
		if blocked {
			doubleEscaped := url.QueryEscape(url.QueryEscape("akca_" + ct.char))
			statusDbl, bodyDbl := r.probe(ctx, probeURL+sep+"akca_char_probe="+doubleEscaped, ct.char, nil)
			if statusDbl > 0 && statusDbl != http.StatusTooManyRequests {
				learn = RecordTechniqueResult(learn, "double_url", !isWAFBlocked(baseStatus, baseBody, statusDbl, bodyDbl))
			}
			unicodeEscaped := url.QueryEscape(unicodeEscapeAll(ct.char))
			statusUni, bodyUni := r.probe(ctx, probeURL+sep+"akca_char_probe="+unicodeEscaped, ct.char, nil)
			if statusUni > 0 && statusUni != http.StatusTooManyRequests {
				learn = RecordTechniqueResult(learn, "unicode", !isWAFBlocked(baseStatus, baseBody, statusUni, bodyUni))
			}
		}
	}
	return learn
}

func calibrationURL(target string) string {
	target = strings.TrimSpace(target)
	if target == "" {
		return "https://example.com/"
	}
	if !strings.Contains(target, "://") {
		target = "https://" + target
	}
	u, err := url.Parse(target)
	if err != nil {
		return target
	}
	if u.Path == "" {
		u.Path = "/"
	}
	return u.String()
}

func isWAFBlocked(baseStatus int, baseBody string, status int, body string) bool {
	if status == 0 {
		return false
	}
	switch status {
	case http.StatusTooManyRequests, http.StatusNotAcceptable, 418:
		return true
	case http.StatusForbidden:
		if baseStatus != http.StatusForbidden {
			return true
		}
	}
	lower := strings.ToLower(body)
	baseLower := strings.ToLower(baseBody)
	for _, marker := range []string{"access denied", "request blocked", "firewall", "captcha"} {
		if strings.Contains(lower, marker) && !strings.Contains(baseLower, marker) {
			return true
		}
	}
	if strings.Contains(lower, "cloudflare") && strings.Contains(lower, "ray id") &&
		!(strings.Contains(baseLower, "cloudflare") && strings.Contains(baseLower, "ray id")) {
		return true
	}
	if baseStatus >= 200 && baseStatus < 400 && status >= 400 && status != http.StatusNotFound && status != http.StatusForbidden {
		return true
	}
	return false
}

func (r *Runner) loadWAFLearn(host string) LearningProfile {
	raw, err := r.db.LoadWAFLearningProfile(host)
	if err != nil {
		return NewLearningProfile(host)
	}
	var lp LearningProfile
	if json.Unmarshal([]byte(raw), &lp) == nil {
		return lp
	}
	return NewLearningProfile(host)
}

func HostFromTarget(raw string) string {
	return urlutil.CanonicalHost(raw)
}
