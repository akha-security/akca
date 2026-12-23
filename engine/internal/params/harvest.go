package params

import (
	"encoding/json"
	"fmt"
	"net/url"
	"regexp"
	"sort"
	"strings"
	"sync"

	"github.com/akha-security/akca/engine/internal/storage"
)

const (
	maxHarvestKeys       = 500
	maxHarvestValsPerKey = 8
	maxHarvestScanBytes  = 256 * 1024
)

var (
	harvestFieldNameRe = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_-]{1,39}$`)
	harvestSelectRe    = regexp.MustCompile(`(?is)<select[^>]*\bname\s*=\s*["']([^"']+)["'][^>]*>(.*?)</select>`)
	harvestOptionRe    = regexp.MustCompile(`(?is)<option[^>]*\bvalue\s*=\s*["']([^"']+)["']`)
	harvestInputRe     = regexp.MustCompile(`(?is)<input\b([^>]+)>`)
	harvestAttrNameRe  = regexp.MustCompile(`(?is)\bname\s*=\s*["']([^"']+)["']`)
	harvestAttrValRe   = regexp.MustCompile(`(?is)\bvalue\s*=\s*["']([^"']+)["']`)
	harvestAttrTypeRe  = regexp.MustCompile(`(?is)\btype\s*=\s*["']([^"']+)["']`)
	harvestHrefRe      = regexp.MustCompile(`(?is)\bhref\s*=\s*["']([^"']*\?[^"'#]+)`)
)

// HarvestPool stores real field names and sample values collected passively
// from target responses, HTML controls, and URLs for closed-loop reuse.
type HarvestPool struct {
	mu           sync.RWMutex
	values       map[string][]string
	counts       map[string]int
	displayNames map[string]string
}

func NewHarvestPool() *HarvestPool {
	return &HarvestPool{
		values:       make(map[string][]string),
		counts:       make(map[string]int),
		displayNames: make(map[string]string),
	}
}

func (p *HarvestPool) SeedFromEndpoints(endpoints []storage.DiscoveryEndpoint) {
	if p == nil {
		return
	}
	for _, ep := range endpoints {
		p.HarvestURL(ep.URL)
		if ep.RequestTemplate.Body != "" {
			p.HarvestResponse(ep.RequestTemplate.ContentType, ep.RequestTemplate.Body)
		}
		if ep.RequestTemplate.ResponseBody != "" {
			ct := headerValue(ep.RequestTemplate.ResponseHeaders, "Content-Type")
			p.HarvestResponse(ct, ep.RequestTemplate.ResponseBody)
		}
	}
}

func (p *HarvestPool) HarvestURL(rawURL string) {
	if p == nil || strings.TrimSpace(rawURL) == "" {
		return
	}
	u, err := url.Parse(rawURL)
	if err != nil || u.RawQuery == "" {
		return
	}
	for name, vals := range u.Query() {
		for _, v := range vals {
			p.Record(name, v)
		}
	}
}

func (p *HarvestPool) HarvestResponse(contentType, body string) {
	if p == nil || strings.TrimSpace(body) == "" {
		return
	}
	if len(body) > maxHarvestScanBytes {
		body = body[:maxHarvestScanBytes]
	}
	lowerCT := strings.ToLower(contentType)
	trimmed := strings.TrimSpace(body)

	if strings.Contains(lowerCT, "json") || strings.HasPrefix(trimmed, "{") || strings.HasPrefix(trimmed, "[") {
		var doc interface{}
		if json.Unmarshal([]byte(trimmed), &doc) == nil {
			p.harvestJSON(doc, 0)
			return
		}
	}

	if strings.Contains(lowerCT, "html") || strings.Contains(strings.ToLower(trimmed), "<html") || strings.Contains(strings.ToLower(trimmed), "<select") || strings.Contains(strings.ToLower(trimmed), "<input") {
		p.harvestHTML(trimmed)
	}
}

func (p *HarvestPool) harvestJSON(node interface{}, depth int) {
	if depth > 5 || node == nil {
		return
	}
	switch v := node.(type) {
	case map[string]interface{}:
		for k, child := range v {
			switch scalar := child.(type) {
			case string:
				p.Record(k, scalar)
			case float64:
				if scalar == float64(int64(scalar)) {
					p.Record(k, fmt.Sprintf("%d", int64(scalar)))
				} else {
					p.Record(k, fmt.Sprintf("%g", scalar))
				}
			case bool:
				p.Record(k, fmt.Sprintf("%t", scalar))
			default:
				p.harvestJSON(child, depth+1)
			}
		}
	case []interface{}:
		limit := len(v)
		if limit > 25 {
			limit = 25
		}
		for i := 0; i < limit; i++ {
			p.harvestJSON(v[i], depth+1)
		}
	}
}

func (p *HarvestPool) harvestHTML(body string) {
	for _, sm := range harvestSelectRe.FindAllStringSubmatch(body, 40) {
		fieldName := strings.TrimSpace(sm[1])
		for _, om := range harvestOptionRe.FindAllStringSubmatch(sm[2], 12) {
			p.Record(fieldName, strings.TrimSpace(om[1]))
		}
	}
	for _, im := range harvestInputRe.FindAllStringSubmatch(body, 80) {
		attrs := im[1]
		if tm := harvestAttrTypeRe.FindStringSubmatch(attrs); len(tm) == 2 && strings.EqualFold(tm[1], "password") {
			continue
		}
		nm := harvestAttrNameRe.FindStringSubmatch(attrs)
		if len(nm) != 2 {
			continue
		}
		fieldName := strings.TrimSpace(nm[1])
		if vm := harvestAttrValRe.FindStringSubmatch(attrs); len(vm) == 2 {
			p.Record(fieldName, strings.TrimSpace(vm[1]))
		} else {
			p.recordNameOnly(fieldName)
		}
	}
	for _, hm := range harvestHrefRe.FindAllStringSubmatch(body, 60) {
		p.HarvestURL(hm[1])
	}
}

func (p *HarvestPool) recordNameOnly(name string) {
	name = strings.TrimSpace(name)
	if !harvestFieldNameRe.MatchString(name) || isSensitiveHarvestKey(name) {
		return
	}
	key := strings.ToLower(name)
	p.mu.Lock()
	defer p.mu.Unlock()
	if _, exists := p.counts[key]; !exists && len(p.counts) >= maxHarvestKeys {
		return
	}
	p.counts[key]++
	if _, exists := p.displayNames[key]; !exists {
		p.displayNames[key] = name
	}
}

func (p *HarvestPool) Record(name, value string) {
	name = strings.TrimSpace(name)
	value = strings.TrimSpace(value)
	if !harvestFieldNameRe.MatchString(name) || isSensitiveHarvestKey(name) {
		return
	}
	if value == "" || len(value) > 64 || strings.ContainsAny(value, "\r\n<>") {
		p.recordNameOnly(name)
		return
	}
	key := strings.ToLower(name)
	p.mu.Lock()
	defer p.mu.Unlock()
	if _, exists := p.counts[key]; !exists && len(p.counts) >= maxHarvestKeys {
		return
	}
	p.counts[key]++
	if _, exists := p.displayNames[key]; !exists {
		p.displayNames[key] = name
	}
	existing := p.values[key]
	if len(existing) >= maxHarvestValsPerKey {
		return
	}
	for _, cur := range existing {
		if cur == value {
			return
		}
	}
	p.values[key] = append(existing, value)
}

func (p *HarvestPool) LookupValue(fieldName string) (string, bool) {
	if p == nil {
		return "", false
	}
	leaf := strings.TrimSpace(fieldName)
	if idx := strings.LastIndex(leaf, "."); idx >= 0 {
		leaf = leaf[idx+1:]
	}
	key := strings.ToLower(leaf)
	if key == "" || isSensitiveHarvestKey(key) {
		return "", false
	}
	p.mu.RLock()
	defer p.mu.RUnlock()
	if vals := p.values[key]; len(vals) > 0 {
		return vals[0], true
	}
	norm := normalizeHarvestKey(key)
	for k, vals := range p.values {
		if len(vals) > 0 && normalizeHarvestKey(k) == norm {
			return vals[0], true
		}
	}
	return "", false
}

func (p *HarvestPool) LearnedFieldNames(limit int) []string {
	if p == nil {
		return nil
	}
	if limit <= 0 {
		limit = 40
	}
	type entry struct {
		name  string
		count int
	}
	p.mu.RLock()
	items := make([]entry, 0, len(p.counts))
	for k, c := range p.counts {
		if c > 0 {
			items = append(items, entry{name: p.displayNames[k], count: c})
		}
	}
	p.mu.RUnlock()
	sort.Slice(items, func(i, j int) bool {
		if items[i].count == items[j].count {
			return items[i].name < items[j].name
		}
		return items[i].count > items[j].count
	})
	if len(items) > limit {
		items = items[:limit]
	}
	out := make([]string, 0, len(items))
	for _, item := range items {
		out = append(out, item.name)
	}
	return out
}

func normalizeHarvestKey(k string) string {
	return strings.NewReplacer("_", "", "-", "").Replace(strings.ToLower(k))
}

func isSensitiveHarvestKey(name string) bool {
	lower := strings.ToLower(name)
	for _, s := range []string{
		"password", "passwd", "secret", "token", "authorization",
		"cookie", "apikey", "api_key", "access_token", "refresh_token",
		"jwt", "session", "csrf", "xsrf", "nonce",
	} {
		if strings.Contains(lower, s) {
			return true
		}
	}
	return false
}
