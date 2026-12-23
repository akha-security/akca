package jsanalyzer

import (
	"sort"
	"strings"

	"github.com/akha-security/akca/engine/internal/storage"
)

// DeduplicateSemantic merges endpoints by normalized template + method while
// preserving RequestTemplate metadata across duplicates.
func DeduplicateSemantic(endpoints []ExtractedEndpoint) []ExtractedEndpoint {
	best := map[string]ExtractedEndpoint{}
	for _, ep := range endpoints {
		tmpl := ep.Template
		if javascriptDependency(ep) {
			// Chunk identifiers are filenames, not REST resource IDs. Merging
			// 123.js with 456.js can discard an entire lazy API dependency.
			tmpl = ep.URL
		}
		if tmpl == "" {
			tmpl = NormalizeTemplate(ep.URL)
		}
		ep.Template = tmpl
		key := strings.ToUpper(ep.Method) + " " + tmpl
		existing, ok := best[key]
		if !ok {
			best[key] = ep
			continue
		}
		incomingWins := ep.Confidence > existing.Confidence ||
			(ep.Confidence == existing.Confidence && hasUsefulTemplate(ep.RequestTemplate) && !hasUsefulTemplate(existing.RequestTemplate))
		if incomingWins {
			ep.RequestTemplate = mergeEndpointRequestTemplate(ep.RequestTemplate, existing.RequestTemplate)
			best[key] = ep
		} else {
			existing.RequestTemplate = mergeEndpointRequestTemplate(existing.RequestTemplate, ep.RequestTemplate)
			best[key] = existing
		}
	}
	out := make([]ExtractedEndpoint, 0, len(best))
	for _, ep := range best {
		out = append(out, ep)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Method != out[j].Method {
			return out[i].Method < out[j].Method
		}
		return out[i].URL < out[j].URL
	})
	return out
}

func hasUsefulTemplate(t *storage.DiscoveryRequestTemplate) bool {
	return t != nil && (t.Body != "" || len(t.Headers) > 0 || t.ContentType != "")
}

func mergeEndpointRequestTemplate(primary, secondary *storage.DiscoveryRequestTemplate) *storage.DiscoveryRequestTemplate {
	if primary == nil && secondary == nil {
		return nil
	}
	if primary == nil {
		cp := *secondary
		if secondary.Headers != nil {
			cp.Headers = make(map[string]string, len(secondary.Headers))
			for k, v := range secondary.Headers {
				cp.Headers[k] = v
			}
		}
		return &cp
	}
	if secondary == nil {
		return primary
	}
	if primary.Body == "" && secondary.Body != "" {
		primary.Body = secondary.Body
	}
	if primary.ContentType == "" && secondary.ContentType != "" {
		primary.ContentType = secondary.ContentType
	}
	if primary.Method == "" && secondary.Method != "" {
		primary.Method = secondary.Method
	}
	if primary.URL == "" && secondary.URL != "" {
		primary.URL = secondary.URL
	}
	if len(secondary.Headers) > 0 {
		if primary.Headers == nil {
			primary.Headers = make(map[string]string, len(secondary.Headers))
		}
		for k, v := range secondary.Headers {
			if _, exists := primary.Headers[k]; !exists && v != "" {
				primary.Headers[k] = v
			}
		}
	}
	return primary
}
