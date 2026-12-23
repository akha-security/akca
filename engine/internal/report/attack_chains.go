package report

import (
	"encoding/json"
	"fmt"
	"html/template"
	"strings"

	"github.com/akha-security/akca/engine/internal/storage"
)

type attackChainView struct {
	RootCause string
	ChainType string
	Severity  string
	Summary   string
	Endpoints []string
	Count     int
}

func extractAttackChains(groups []storage.FindingGroupRecord) []attackChainView {
	var out []attackChainView
	for _, g := range groups {
		var payload struct {
			GroupKind string   `json:"group_kind"`
			ChainType string   `json:"chain_type"`
			Severity  string   `json:"severity"`
			Summary   string   `json:"summary"`
			Endpoints []string `json:"endpoints"`
			Count     int      `json:"count"`
		}
		if g.GroupJSON != "" {
			_ = json.Unmarshal([]byte(g.GroupJSON), &payload)
		}
		if payload.GroupKind != "attack_chain" && strings.TrimSpace(payload.ChainType) == "" {
			continue
		}
		sev := strings.TrimSpace(payload.Severity)
		if sev == "" {
			sev = "High"
		}
		summary := strings.TrimSpace(payload.Summary)
		if summary == "" {
			summary = "Combined findings on the same host elevate overall exploitability."
		}
		out = append(out, attackChainView{
			RootCause: g.RootCause,
			ChainType: payload.ChainType,
			Severity:  sev,
			Summary:   summary,
			Endpoints: payload.Endpoints,
			Count:     payload.Count,
		})
	}
	return out
}

func isAttackChainGroup(g storage.FindingGroupRecord) bool {
	var payload struct {
		GroupKind string `json:"group_kind"`
		ChainType string `json:"chain_type"`
	}
	if g.GroupJSON != "" {
		_ = json.Unmarshal([]byte(g.GroupJSON), &payload)
	}
	return payload.GroupKind == "attack_chain" || strings.TrimSpace(payload.ChainType) != ""
}

func nonChainRootCauseGroups(groups []storage.FindingGroupRecord) []storage.FindingGroupRecord {
	var out []storage.FindingGroupRecord
	for _, g := range groups {
		if !isAttackChainGroup(g) {
			out = append(out, g)
		}
	}
	return out
}

func hasAttackChains(groups []storage.FindingGroupRecord) bool {
	return len(extractAttackChains(groups)) > 0
}

func attackChainsHTML(groups []storage.FindingGroupRecord) string {
	chains := extractAttackChains(groups)
	if len(chains) == 0 {
		return ""
	}
	var b strings.Builder
	b.WriteString(`<div class="attack-chains-grid">`)
	for _, ch := range chains {
		sevKey := strings.ToLower(strings.TrimSpace(ch.Severity))
		chainLabel := strings.ReplaceAll(ch.ChainType, "_", " ")
		if chainLabel == "" {
			chainLabel = "attack chain"
		}
		fmt.Fprintf(&b, `<article class="attack-chain-card sev-%s">`, template.HTMLEscapeString(sevKey))
		fmt.Fprintf(&b, `<div class="attack-chain-head"><span class="chain-type-pill">%s</span><span class="badge badge-%s">%s</span></div>`,
			template.HTMLEscapeString(strings.ToUpper(chainLabel)),
			template.HTMLEscapeString(sevKey),
			template.HTMLEscapeString(ch.Severity))
		fmt.Fprintf(&b, `<h3>%s</h3><p>%s</p>`,
			template.HTMLEscapeString(ch.RootCause),
			template.HTMLEscapeString(ch.Summary))
		if len(ch.Endpoints) > 0 {
			b.WriteString(`<div class="attack-chain-endpoints">`)
			limit := len(ch.Endpoints)
			if limit > 5 {
				limit = 5
			}
			for _, ep := range ch.Endpoints[:limit] {
				fmt.Fprintf(&b, `<code>%s</code>`, template.HTMLEscapeString(ep))
			}
			b.WriteString(`</div>`)
		}
		b.WriteString(`</article>`)
	}
	b.WriteString(`</div>`)
	return b.String()
}

func attackChainsMarkdown(groups []storage.FindingGroupRecord) string {
	chains := extractAttackChains(groups)
	if len(chains) == 0 {
		return ""
	}
	var b strings.Builder
	b.WriteString("\n## Attack Chains\n\n")
	for _, ch := range chains {
		fmt.Fprintf(&b, "### [%s] %s\n\n", strings.ToUpper(ch.Severity), ch.RootCause)
		if ch.ChainType != "" {
			fmt.Fprintf(&b, "- **Chain Type:** `%s`\n", ch.ChainType)
		}
		fmt.Fprintf(&b, "- **Impact Summary:** %s\n", ch.Summary)
		if len(ch.Endpoints) > 0 {
			fmt.Fprintf(&b, "- **Endpoints:** `%s`\n", strings.Join(ch.Endpoints, "`, `"))
		}
		b.WriteString("\n")
	}
	return b.String()
}
