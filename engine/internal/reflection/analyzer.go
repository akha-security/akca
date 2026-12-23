package reflection

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"sync"

	"github.com/akha-security/akca/engine/internal/httpclient"
	"github.com/akha-security/akca/engine/internal/scope"
	"github.com/akha-security/akca/engine/internal/storage"
	"github.com/akha-security/akca/engine/internal/targeting"
	"github.com/akha-security/akca/engine/internal/urlutil"
)

type HTTPDoer interface {
	Do(ctx context.Context, method, rawURL string, body []byte, headers map[string]string) (httpclient.RequestResponse, error)
}

type Analyzer struct {
	scanID      string
	client      HTTPDoer
	scope       *scope.Engine
	db          *storage.DB
	emit        EventSink
	maxParams   int
	concurrency int
	incremental bool
	forceURLs   []string
	mu          sync.Mutex
}

func NewAnalyzer(scanID string, client HTTPDoer, scopeEngine *scope.Engine, db *storage.DB, emit EventSink) *Analyzer {
	return &Analyzer{
		scanID: scanID, client: client, scope: scopeEngine, db: db, emit: emit,
		maxParams: 0, concurrency: 6,
	}
}

func (a *Analyzer) SetMaxParams(n int) {
	a.maxParams = n
}

func (a *Analyzer) SetIncremental(enabled bool) { a.incremental = enabled }

func (a *Analyzer) SetForcedActiveURLs(urls []string) { a.forceURLs = append([]string(nil), urls...) }

func (a *Analyzer) SetConcurrency(n int) {
	if n > 0 {
		a.concurrency = n
	}
}

func (a *Analyzer) Run(ctx context.Context, limit int) ([]ReflectionProfile, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if limit == 0 && a.maxParams > 0 {
		limit = a.maxParams
	}
	_ = a.emit("reflection_started", "reflection analysis started", map[string]interface{}{"scan_id": a.scanID})
	_ = a.db.EnsureScan(a.scanID)

	queryLimit := limit
	if a.incremental {
		queryLimit = 0
	}
	params, err := a.db.ListParameterTargets(a.scanID, queryLimit)
	if err != nil {
		return nil, err
	}

	seen := map[string]bool{}
	if a.incremental {
		stored, err := a.db.ListReflectionProfileJSON(a.scanID, 0)
		if err != nil {
			return nil, err
		}
		for _, raw := range stored {
			var profile ReflectionProfile
			if json.Unmarshal([]byte(raw), &profile) == nil {
				seen[profileSeenKey(profile.EndpointURL, profile.Method, profile.Parameter, profile.ParameterLocation)] = true
				if profile.NativeMethod != "" {
					seen[profileSeenKey(profile.EndpointURL, profile.NativeMethod, profile.Parameter, profile.ParameterLocation)] = true
				}
			}
		}
	}
	const maxReflectionPerRouteFamily = 3
	familyCounts := make(map[string]int, len(params))
	var validTargets []storage.ParameterTarget
	for _, target := range params {
		if seen[profileSeenKey(target.EndpointURL, target.Method, target.Parameter, target.Location)] {
			continue
		}
		if UnusableJSONInput(target.BodyTemplate, target.Parameter, target.Location) {
			continue
		}
		ct := ""
		for name, value := range target.ResponseHeaders {
			if strings.EqualFold(name, "Content-Type") {
				ct = value
			}
		}
		if reason := targeting.InactiveReason(targeting.Resource{URL: target.EndpointURL, Method: target.Method,
			Status: target.ResponseStatus, ContentType: ct, Body: target.ResponseBody, DynamicInput: target.BodyTemplate != "", ForceActive: targeting.ForcedURL(target.EndpointURL, a.forceURLs)}); reason != "" {
			_ = a.emit("plugin_skipped", reason, map[string]interface{}{"module": "reflection", "endpoint": target.EndpointURL})
			continue
		}
		if !a.scope.IsInScope(target.EndpointURL) {
			continue
		}
		if !targeting.ForcedURL(target.EndpointURL, a.forceURLs) {
			fk := reflectionRouteFamilyKey(target.EndpointURL, target.Method, target.Parameter, target.Location)
			if familyCounts[fk] >= maxReflectionPerRouteFamily {
				continue
			}
			familyCounts[fk]++
		}
		validTargets = append(validTargets, target)
	}
	if limit > 0 && len(validTargets) > limit {
		validTargets = storage.SelectParameterTargetsBalanced(validTargets, limit)
	}

	if len(validTargets) == 0 {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		_ = a.emit("reflection_finished", "reflection analysis finished", map[string]interface{}{
			"scan_id": a.scanID, "count": 0,
		})
		return nil, nil
	}

	concurrency := a.concurrency
	if concurrency <= 0 {
		concurrency = 6
	}
	if concurrency > len(validTargets) {
		concurrency = len(validTargets)
	}

	jobs := make(chan storage.ParameterTarget, len(validTargets))
	for _, t := range validTargets {
		jobs <- t
	}
	close(jobs)

	var wg sync.WaitGroup
	var mu sync.Mutex
	var profiles []ReflectionProfile

	for w := 0; w < concurrency; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for target := range jobs {
				if ctx.Err() != nil {
					return
				}
				stop := func(t storage.ParameterTarget) (stop bool) {
					defer func() {
						if rec := recover(); rec != nil {
							if a.emit != nil {
								_ = a.emit("reflection_worker_recovered",
									fmt.Sprintf("recovered panic analyzing %s %s (%s): %v", t.Method, t.EndpointURL, t.Parameter, rec),
									map[string]interface{}{"scan_id": a.scanID, "url": t.EndpointURL, "parameter": t.Parameter})
							}
						}
					}()
					profile, err := a.AnalyzeParameterWithTemplate(ctx, RequestTemplate{
						Method: t.Method, URL: t.EndpointURL, Headers: t.Headers,
						Body: t.BodyTemplate, ContentType: t.ContentType,
						AllowNewFields: strings.EqualFold(t.Location, "multipart"),
					}, t.Parameter, t.Location)
					if err != nil {
						if strings.Contains(err.Error(), "request budget exhausted") {
							return true
						}
						return false
					}
					if a.db != nil {
						_ = a.db.SaveReflectionProfileContext(ctx, a.scanID, profile)
					}
					mu.Lock()
					profiles = append(profiles, profile)
					mu.Unlock()
					_ = a.emit("reflection_analyzed", profile.Parameter, map[string]interface{}{
						"scan_id": a.scanID, "profile": profile,
					})
					return false
				}(target)
				if stop {
					return
				}
			}
		}()
	}
	wg.Wait()
	if err := ctx.Err(); err != nil {
		return profiles, err
	}

	_ = a.emit("reflection_finished", "reflection analysis finished", map[string]interface{}{
		"scan_id": a.scanID, "count": len(profiles),
	})
	return profiles, ctx.Err()
}

func (a *Analyzer) AnalyzeParameter(ctx context.Context, endpointURL, method, param, location string) (ReflectionProfile, error) {
	return a.AnalyzeParameterWithTemplate(ctx, RequestTemplate{Method: method, URL: endpointURL}, param, location)
}

// AnalyzeParameterWithTemplate performs reflection analysis by replaying the
// discovered request rather than synthesizing a new minimal request.
func (a *Analyzer) AnalyzeParameterWithTemplate(ctx context.Context, template RequestTemplate, param, location string) (ReflectionProfile, error) {
	canaryID, canary := NewCanary()
	probe, err := MutateRequest(template, param, location, canary)
	if err != nil {
		return ReflectionProfile{}, err
	}

	rr1, err := a.client.Do(ctx, probe.Method, probe.URL, probe.Body, probe.Headers)
	if err != nil {
		return ReflectionProfile{}, err
	}
	responseContentType := headerValue(rr1.Response.Headers, "Content-Type")
	requestContentType := template.ContentType
	if requestContentType == "" {
		requestContentType = headerValue(template.Headers, "Content-Type")
	}
	contentType := requestContentType
	if contentType == "" {
		contentType = responseContentType
	}
	kind := ClassifyReflectionKind(rr1.Response.Body, canary)
	occurrences := ClassifyAllOccurrences(rr1.Response.Body, canary, responseContentType)
	ctxType, quote := ClassifyContext(rr1.Response.Body, canary, responseContentType)
	headerReflections := inspectHeaderReflections(rr1.Response.Headers, rr1.Response.FinalURL, rr1.Response.Redirected, canary)

	var avail, blocked []string
	var encodingMap map[string]string
	var stripped []string
	var sentinelWAFBlocked bool

	// If reflection is observed, perform a dedicated sentinel probe to genuinely test
	// which special characters the target server allows, encodes, or filters.
	if kind == ReflectionRaw || kind == ReflectionEncoded || kind == ReflectionPartial {
		charCanary := buildCharSentinelPayloadForLocation(canary, location)
		if probe3, err3 := MutateRequest(template, param, location, charCanary); err3 == nil {
			if rr3, err3 := a.client.Do(ctx, probe3.Method, probe3.URL, probe3.Body, probe3.Headers); err3 == nil {
				if isSentinelResponseBlocked(rr1.Response.StatusCode, rr3.Response, canary) {
					sentinelWAFBlocked = true
					avail, blocked, encodingMap, stripped = a.probeCharSentinelsSplit(ctx, template, param, location, canary, rr1.Response.StatusCode)
				} else {
					var hasEncoded bool
					avail, blocked, encodingMap, stripped, hasEncoded = evaluateCharSentinelsDetailedForLocation(rr3.Response.Body, location)
					if hasEncoded && kind == ReflectionRaw && criticalBreakoutEncoded(avail, encodingMap) {
						kind = ReflectionEncoded
					}
				}
			}
		}
	}
	if len(occurrences) > 0 {
		for i := range occurrences {
			occurrences[i].AvailableChars = append([]string(nil), avail...)
			if len(encodingMap) > 0 {
				occurrences[i].EncodedChars = encodingMap
			}
			occurrences[i].StrippedChars = append([]string(nil), stripped...)
		}
		if chosenCtx, chosenQuote, ok := pickExploitableOccurrence(occurrences, avail); ok {
			ctxType, quote = chosenCtx, chosenQuote
		}
	}

	var stable bool
	if kind != ReflectionRemoved {
		_, canary2 := NewCanary()
		if probe2, err2 := MutateRequest(template, param, location, canary2); err2 == nil {
			if rr2, err := a.client.Do(ctx, probe2.Method, probe2.URL, probe2.Body, probe2.Headers); err == nil {
				kind2 := ClassifyReflectionKind(rr2.Response.Body, canary2)
				ctx2, _ := ClassifyContext(rr2.Response.Body, canary2, responseContentType)
				stable = kind2 != ReflectionRemoved && ctx2 == ctxType
			}
		}
	}

	profile := ReflectionProfile{
		ScanID: a.scanID, EndpointURL: template.URL, Method: probe.Method, NativeMethod: EffectiveMethod(template.Method, "query"),
		Parameter: param, ParameterLocation: location,
		CanaryID: canaryID, CanaryValue: canary,
		ReflectionKind: kind, Context: ctxType, QuoteType: quote,
		AvailableChars: avail, BlockedChars: blocked,
		EncodingMap: encodingMap, StrippedChars: stripped,
		SentinelWAFBlocked: sentinelWAFBlocked,
		ReflectionCount:    len(occurrences),
		Occurrences:        occurrences,
		HeaderReflections:  headerReflections,
		Stable:             stable, ContentType: contentType, ResponseContentType: responseContentType,
		Confidence: confidenceScore(kind, ctxType, stable),
	}
	profile.HoneypotSuspected = false
	return profile, nil
}

type sentinelProbeSpec struct {
	char            string
	rawPattern      string
	prefix          string
	suffix          string
	encodedPatterns []string
}

var sentinelProbes = []sentinelProbeSpec{
	{">", "CK>DK", "CK", "DK", []string{"CK&gt;DK", "CK&#62;DK", "CK&#x3e;DK", "CK&#x3E;DK", "CK%3EDK", "CK\\u003eDK"}},
	{"<", "AK<BK", "AK", "BK", []string{"AK&lt;BK", "AK&#60;BK", "AK&#x3c;BK", "AK&#x3C;BK", "AK%3CBK", "AK\\u003cBK"}},
	{"\"", "EK\"FK", "EK", "FK", []string{"EK&quot;FK", "EK&#34;FK", "EK&#x22;FK", "EK%22FK", "EK\\\"FK", "EK\\u0022FK"}},
	{"'", "GK'HK", "GK", "HK", []string{"GK&#39;HK", "GK&#039;HK", "GK&#x27;HK", "GK&apos;HK", "GK%27HK", "GK\\'HK", "GK\\u0027HK"}},
	{"`", "IK`JK", "IK", "JK", []string{"IK&#96;JK", "IK&#x60;JK", "IK%60JK", "IK\\`JK", "IK\\u0060JK"}},
	{"(", "KK(LK", "KK", "LK", []string{"KK&#40;LK", "KK%28LK"}},
	{")", "MK)NK", "MK", "NK", []string{"MK&#41;NK", "MK%29NK"}},
	{"{", "OK{PK", "OK", "PK", []string{"OK&#123;PK", "OK%7BPK"}},
	{"}", "QK}RK", "QK", "RK", []string{"QK&#125;RK", "QK%7DRK"}},
	{"/", "SK/TK", "SK", "TK", []string{"SK&#47;TK", "SK%2FTK", "SK\\/TK"}},
	{"\\", "UK\\VK", "UK", "VK", []string{"UK&#92;VK", "UK%5CVK", "UK\\\\VK"}},
	{"&", "WK&XK", "WK", "XK", []string{"WK&amp;XK", "WK&#38;XK", "WK%26XK"}},
	{";", "YK;ZK", "YK", "ZK", []string{"YK&#59;ZK", "YK%3BZK"}},
}

func buildCharSentinelPayload(canary string) string {
	return buildCharSentinelPayloadForLocation(canary, "")
}

func buildCharSentinelPayloadForLocation(canary, location string) string {
	var b strings.Builder
	b.WriteString(canary)
	isCookie := strings.EqualFold(strings.TrimSpace(location), "cookie")
	for _, s := range sentinelProbes {
		if isCookie && s.char == ";" {
			continue
		}
		b.WriteString(s.rawPattern)
	}
	b.WriteString(canary)
	return b.String()
}

func evaluateCharSentinels(body string) (available, blocked []string, hasEncoded bool) {
	avail, blk, _, _, hasEnc := evaluateCharSentinelsDetailedForLocation(body, "")
	return avail, blk, hasEnc
}

func evaluateCharSentinelsDetailedForLocation(body, location string) (available, blocked []string, encodingMap map[string]string, stripped []string, hasEncoded bool) {
	lowerBody := strings.ToLower(body)
	isCookie := strings.EqualFold(strings.TrimSpace(location), "cookie")
	for _, s := range sentinelProbes {
		if isCookie && s.char == ";" {
			continue
		}
		if strings.Contains(lowerBody, strings.ToLower(s.rawPattern)) {
			available = append(available, s.char)
			continue
		}
		matchedEnc := ""
		for _, enc := range s.encodedPatterns {
			if strings.Contains(lowerBody, strings.ToLower(enc)) {
				matchedEnc = enc
				hasEncoded = true
				break
			}
		}
		if matchedEnc != "" {
			if encodingMap == nil {
				encodingMap = make(map[string]string)
			}
			encodingMap[s.char] = matchedEnc
		} else if strings.Contains(lowerBody, strings.ToLower(s.prefix+s.suffix)) {
			stripped = append(stripped, s.char)
		}
		blocked = append(blocked, s.char)
	}
	return available, blocked, encodingMap, stripped, hasEncoded
}

func isSentinelResponseBlocked(baseStatus int, rr3 httpclient.ResponseRecord, canary string) bool {
	if rr3.WAFBlocked {
		return true
	}
	if rr3.StatusCode >= 400 && baseStatus < 400 {
		return true
	}
	return canary != "" && !strings.Contains(strings.ToLower(rr3.Body), strings.ToLower(canary))
}

func criticalBreakoutEncoded(avail []string, encMap map[string]string) bool {
	if len(encMap) == 0 {
		return false
	}
	rawSet := make(map[string]bool, len(avail))
	for _, c := range avail {
		rawSet[c] = true
	}
	for _, critical := range []string{"<", ">", `"`, "'"} {
		if rawSet[critical] {
			continue
		}
		if _, encoded := encMap[critical]; encoded {
			return true
		}
	}
	return false
}

func (a *Analyzer) probeCharSentinelsSplit(ctx context.Context, template RequestTemplate, param, location, canary string, baseStatus int) (avail, blocked []string, encMap map[string]string, stripped []string) {
	groups := [][]string{
		{">", "<", "\"", "'"},
		{"`", "(", ")", "{", "}", "/", "\\", "&", ";"},
	}
	isCookie := strings.EqualFold(strings.TrimSpace(location), "cookie")
	specByChar := make(map[string]sentinelProbeSpec, len(sentinelProbes))
	for _, s := range sentinelProbes {
		specByChar[s.char] = s
	}
	for _, grp := range groups {
		var b strings.Builder
		b.WriteString(canary)
		var activeSpecs []sentinelProbeSpec
		for _, ch := range grp {
			if isCookie && ch == ";" {
				continue
			}
			if spec, ok := specByChar[ch]; ok {
				b.WriteString(spec.rawPattern)
				activeSpecs = append(activeSpecs, spec)
			}
		}
		b.WriteString(canary)
		probe, err := MutateRequest(template, param, location, b.String())
		if err != nil {
			continue
		}
		rr, err := a.client.Do(ctx, probe.Method, probe.URL, probe.Body, probe.Headers)
		if err != nil || isSentinelResponseBlocked(baseStatus, rr.Response, canary) {
			continue
		}
		lowerBody := strings.ToLower(rr.Response.Body)
		for _, s := range activeSpecs {
			if strings.Contains(lowerBody, strings.ToLower(s.rawPattern)) {
				avail = append(avail, s.char)
				continue
			}
			matchedEnc := ""
			for _, enc := range s.encodedPatterns {
				if strings.Contains(lowerBody, strings.ToLower(enc)) {
					matchedEnc = enc
					break
				}
			}
			if matchedEnc != "" {
				if encMap == nil {
					encMap = make(map[string]string)
				}
				encMap[s.char] = matchedEnc
			} else if strings.Contains(lowerBody, strings.ToLower(s.prefix+s.suffix)) {
				stripped = append(stripped, s.char)
			}
			blocked = append(blocked, s.char)
		}
	}
	return avail, blocked, encMap, stripped
}

func inspectHeaderReflections(headers map[string]string, finalURL string, redirected bool, canary string) []HeaderReflection {
	lowerCanary := strings.ToLower(canary)
	if lowerCanary == "" {
		return nil
	}
	var out []HeaderReflection
	seen := make(map[string]bool)
	for k, v := range headers {
		if strings.Contains(strings.ToLower(v), lowerCanary) {
			seen[k] = true
			out = append(out, HeaderReflection{
				Header: k,
				Raw:    strings.Contains(v, canary) || !strings.Contains(v, "%"),
			})
		}
	}
	if redirected && finalURL != "" && !seen["Location"] && strings.Contains(strings.ToLower(finalURL), lowerCanary) {
		out = append(out, HeaderReflection{Header: "Location", Raw: true})
	}
	return out
}

func profileSeenKey(endpointURL, method, param, location string) string {
	return endpointURL + "\x00" + strings.ToUpper(strings.TrimSpace(method)) + "\x00" + param + "\x00" + strings.ToLower(strings.TrimSpace(location))
}

func pickExploitableOccurrence(occurrences []ReflectionOccurrence, avail []string) (ContextType, string, bool) {
	if len(occurrences) == 0 {
		return ContextUnknown, "none", false
	}
	availSet := make(map[string]bool, len(avail))
	for _, ch := range avail {
		availSet[ch] = true
	}
	bestIdx := 0
	bestScore := -1000
	for i, occ := range occurrences {
		score := contextPriority[occ.Context] * 10
		switch occ.Context {
		case ContextHTML:
			if len(availSet) > 0 && availSet["<"] && availSet[">"] {
				score += 40
			}
		case ContextAttribute:
			if len(availSet) > 0 && ((occ.QuoteType == "double" && availSet[`"`]) || (occ.QuoteType == "single" && availSet[`'`]) || occ.QuoteType == "none") {
				score += 40
			}
		case ContextJavaScript:
			if occ.SubContext == "js_code" {
				score += 40
			} else if len(availSet) > 0 && ((occ.QuoteType == "double" && availSet[`"`]) || (occ.QuoteType == "single" && availSet[`'`]) || (occ.QuoteType == "backtick" && availSet["`"])) {
				score += 40
			}
		}
		if score > bestScore {
			bestScore = score
			bestIdx = i
		}
	}
	q := occurrences[bestIdx].QuoteType
	if q == "" {
		q = "none"
	}
	return occurrences[bestIdx].Context, q, true
}

var (
	reflUUIDRe = regexp.MustCompile(`(?i)^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)
	reflULIDRe = regexp.MustCompile(`(?i)^[0-9A-HJKMNP-TV-Z]{26}$`)
	reflHexRe  = regexp.MustCompile(`^[0-9a-fA-F]{16,}$`)
)

func reflectionRouteFamilyKey(rawURL, method, param, location string) string {
	m := strings.ToUpper(strings.TrimSpace(method))
	if m == "" {
		m = http.MethodGet
	}
	host := urlutil.CanonicalHost(rawURL)
	u, err := url.Parse(rawURL)
	pathStr := "/"
	if err == nil && u.Path != "" {
		segs := strings.Split(strings.Trim(u.Path, "/"), "/")
		for i, seg := range segs {
			if seg == "" {
				continue
			}
			allDigits := true
			for j := 0; j < len(seg); j++ {
				if seg[j] < '0' || seg[j] > '9' {
					allDigits = false
					break
				}
			}
			if allDigits || reflUUIDRe.MatchString(seg) || reflULIDRe.MatchString(seg) || reflHexRe.MatchString(seg) {
				segs[i] = ":id"
			}
		}
		pathStr = "/" + strings.Join(segs, "/")
	}
	return m + "|" + host + "|" + pathStr + "|" + param + "|" + strings.ToLower(strings.TrimSpace(location))
}

// buildProbeRequest is a backward-compatible alias for BuildProbeRequest.
func buildProbeRequest(endpointURL, method, param, location, canary string) (string, []byte, map[string]string, error) {
	return BuildProbeRequest(endpointURL, method, param, location, canary)
}

func injectCanary(endpointURL, _ /*method*/, param, _ /*location*/, canary string) (string, error) {
	u, err := url.Parse(endpointURL)
	if err != nil {
		return "", err
	}
	q := u.Query()
	q.Set(param, canary)
	u.RawQuery = q.Encode()
	return u.String(), nil
}

func confidenceScore(kind ReflectionKind, ctx ContextType, stable bool) float64 {
	score := 0.4
	if kind == ReflectionRaw || kind == ReflectionEncoded {
		score += 0.25
	}
	if ctx != ContextUnknown {
		score += 0.2
	}
	if stable {
		score += 0.15
	}
	if score > 1 {
		return 1
	}
	return score
}

func headerValue(headers map[string]string, key string) string {
	for k, v := range headers {
		if strings.EqualFold(k, key) {
			return v
		}
	}
	return ""
}

func (a *Analyzer) ProbeURL(endpointURL, param, canary string) (string, error) {
	return injectCanary(endpointURL, http.MethodGet, param, "query", canary)
}

func FormatProbe(endpointURL, param, canary string) string {
	u, err := injectCanary(endpointURL, http.MethodGet, param, "query", canary)
	if err != nil {
		return fmt.Sprintf("%s?%s=%s", endpointURL, param, canary)
	}
	return u
}
