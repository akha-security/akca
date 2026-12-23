package correlation

import (
	"encoding/json"
	"fmt"
	"net/url"
	"regexp"
	"sort"
	"strings"

	"github.com/akha-security/akca/engine/internal/storage"
)

type Engine struct {
	db *storage.DB
}

func NewEngine(db *storage.DB) *Engine {
	return &Engine{db: db}
}

type Group struct {
	RootCause string   `json:"root_cause"`
	Template  string   `json:"template"`
	Instances []int64  `json:"finding_ids"`
	Titles    []string `json:"titles"`
	Count     int      `json:"count"`
	ChainType string   `json:"chain_type,omitempty"`
	Severity  string   `json:"severity,omitempty"`
	Summary   string   `json:"summary,omitempty"`
	Parameter string   `json:"parameter,omitempty"`
	Signal    string   `json:"signal,omitempty"`
	Endpoints []string `json:"endpoints,omitempty"`
	GroupKind string   `json:"group_kind,omitempty"`
}

func (e *Engine) Run(scanID string) ([]Group, error) {
	findings, err := e.db.ListFindings(scanID, 2000, 0)
	if err != nil {
		return nil, err
	}
	buckets := map[string]*Group{}
	policyBuckets := map[string]*Group{}
	paramBuckets := map[string]*Group{}
	for _, f := range findings {
		tmpl := templateKey(f.EndpointURL)
		key := f.VulnClass + "|" + tmpl
		g, ok := buckets[key]
		if !ok {
			g = &Group{
				RootCause: f.VulnClass + " on " + tmpl,
				Template:  tmpl,
				GroupKind: "route_template",
			}
			buckets[key] = g
		}
		g.Instances = append(g.Instances, f.ID)
		g.Titles = append(g.Titles, f.Title)
		g.Endpoints = appendUniqueLimited(g.Endpoints, f.EndpointURL, 25)
		g.Count++

		host := hostKey(f.EndpointURL)
		if host != "" && isOriginPolicyClass(f.VulnClass) {
			pkey := strings.ToLower(f.VulnClass) + "|" + host + "|" + strings.ToLower(strings.TrimSpace(f.Title))
			pg, exists := policyBuckets[pkey]
			if !exists {
				pg = &Group{
					RootCause: fmt.Sprintf("%s policy across %s (%s)", f.VulnClass, host, f.Title),
					Template:  host + " [policy]",
					GroupKind: "origin_policy",
					Severity:  f.Severity,
					Summary:   fmt.Sprintf("Repeated %s finding across multiple endpoints on %s likely shares a single middleware or server configuration root cause.", f.VulnClass, host),
				}
				policyBuckets[pkey] = pg
			}
			pg.Instances = append(pg.Instances, f.ID)
			pg.Titles = append(pg.Titles, f.Title)
			pg.Endpoints = appendUniqueLimited(pg.Endpoints, f.EndpointURL, 25)
			pg.Count++
		}

		param := strings.ToLower(strings.TrimSpace(f.Parameter))
		if host != "" && param != "" {
			skey := strings.ToLower(f.VulnClass) + "|" + host + "|" + param
			sg, exists := paramBuckets[skey]
			if !exists {
				sg = &Group{
					RootCause: fmt.Sprintf("%s via shared parameter %q on %s", f.VulnClass, param, host),
					Template:  host + " [param:" + param + "]",
					Parameter: param,
					GroupKind: "shared_parameter",
					Severity:  f.Severity,
					Summary:   fmt.Sprintf("Parameter %q triggers %s across multiple endpoints on %s, indicating a shared parser or handler.", param, f.VulnClass, host),
				}
				paramBuckets[skey] = sg
			}
			sg.Instances = append(sg.Instances, f.ID)
			sg.Titles = append(sg.Titles, f.Title)
			sg.Endpoints = appendUniqueLimited(sg.Endpoints, f.EndpointURL, 25)
			sg.Count++
		}
	}
	seenIDSets := map[string]struct{}{}
	out := make([]Group, 0, len(buckets))
	saveGroup := func(g *Group, meta map[string]interface{}) error {
		if g.Count < 2 {
			return nil
		}
		sig := idSetSignature(g.Instances)
		if _, dup := seenIDSets[sig]; dup {
			return nil
		}
		seenIDSets[sig] = struct{}{}
		if err := e.db.SaveFindingGroup(scanID, g.RootCause, g); err != nil {
			return err
		}
		if err := e.db.SaveRootCauseCluster(scanID, g.Template, meta); err != nil {
			return err
		}
		out = append(out, *g)
		return nil
	}
	for _, g := range buckets {
		if err := saveGroup(g, map[string]interface{}{
			"vuln_class": strings.Split(g.RootCause, " on ")[0],
			"group_kind": g.GroupKind,
			"instances":  g.Count,
		}); err != nil {
			return nil, err
		}
	}
	for _, pg := range policyBuckets {
		if err := saveGroup(pg, map[string]interface{}{
			"group_kind": pg.GroupKind,
			"severity":   pg.Severity,
			"instances":  pg.Count,
			"summary":    pg.Summary,
		}); err != nil {
			return nil, err
		}
	}
	for _, sg := range paramBuckets {
		if len(sg.Endpoints) < 2 {
			continue
		}
		if err := saveGroup(sg, map[string]interface{}{
			"group_kind": sg.GroupKind,
			"parameter":  sg.Parameter,
			"severity":   sg.Severity,
			"instances":  sg.Count,
			"summary":    sg.Summary,
		}); err != nil {
			return nil, err
		}
	}

	// Deterministic multi-finding risk chain correlation.
	for _, chain := range detectChains(findings) {
		if chain.GroupKind == "" {
			chain.GroupKind = "attack_chain"
		}
		if err := e.db.SaveFindingGroup(scanID, chain.RootCause, chain); err != nil {
			return nil, err
		}
		if err := e.db.SaveRootCauseCluster(scanID, chain.Template, map[string]interface{}{
			"chain_type": chain.ChainType,
			"group_kind": chain.GroupKind,
			"severity":   chain.Severity,
			"instances":  chain.Count,
			"summary":    chain.Summary,
		}); err != nil {
			return nil, err
		}
		out = append(out, chain)
	}
	return out, nil
}

func isOriginPolicyClass(vulnClass string) bool {
	switch strings.ToLower(strings.TrimSpace(vulnClass)) {
	case "security_headers", "cookie_security", "cors", "tls_misconfig", "csrf":
		return true
	default:
		return false
	}
}

func appendUniqueLimited(list []string, item string, limit int) []string {
	item = strings.TrimSpace(item)
	if item == "" || len(list) >= limit {
		return list
	}
	for _, existing := range list {
		if existing == item {
			return list
		}
	}
	return append(list, item)
}

func idSetSignature(ids []int64) string {
	cp := append([]int64(nil), ids...)
	sort.Slice(cp, func(i, j int) bool { return cp[i] < cp[j] })
	parts := make([]string, len(cp))
	for i, id := range cp {
		parts[i] = fmt.Sprintf("%d", id)
	}
	return strings.Join(parts, ",")
}

type chainRule struct {
	chainType string
	severity  string
	summary   string
	left      map[string]struct{}
	right     map[string]struct{}
}

func classSet(names ...string) map[string]struct{} {
	s := make(map[string]struct{}, len(names))
	for _, n := range names {
		s[strings.ToLower(strings.TrimSpace(n))] = struct{}{}
	}
	return s
}

var defaultChainRules = []chainRule{
	{
		chainType: "credential_access_chain",
		severity:  "Critical",
		summary:   "Exposed credentials or source material combined with an access-control weakness on the same host increases unauthorized access risk.",
		left:      classSet("secret_exposure", "source_code_disclosure", "git_recovery", "backup_archives"),
		right:     classSet("broken_auth", "idor", "bfla", "tenant_isolation", "access_control_bypass", "auth_bypass", "route_auth_bypass"),
	},
	{
		chainType: "client_session_chain",
		severity:  "High",
		summary:   "Client-side script execution combined with weak cookie, CORS, or CSRF controls on the same host increases session impact.",
		left:      classSet("xss", "blind_xss", "dom_taint", "csti_detection"),
		right:     classSet("cors", "cookie_security", "csrf"),
	},
	{
		chainType: "ssrf_metadata_chain",
		severity:  "Critical",
		summary:   "SSRF combined with cloud/API exposure or sensitive data disclosure on the same host increases internal data exposure risk.",
		left:      classSet("ssrf"),
		right:     classSet("cloud_posture", "cloud_storage", "sensitive_data", "api_exposure", "cloud_native_exposure"),
	},
	{
		chainType: "disclosure_injection_chain",
		severity:  "High",
		summary:   "Server-side injection combined with debug or diagnostic disclosure on the same host simplifies targeted remediation bypasses.",
		left:      classSet("sqli", "nosql", "ssti", "command_injection", "lfi", "xxe"),
		right:     classSet("information_disclosure", "framework_debug", "debug_admin", "actuator"),
	},
	{
		chainType: "redirect_token_chain",
		severity:  "High",
		summary:   "Open redirect combined with JWT or SSRF findings on the same host raises token/redirect safety risk.",
		left:      classSet("open_redirect"),
		right:     classSet("jwt", "ssrf"),
	},
	{
		chainType: "cors_session_exfil_chain",
		severity:  "High",
		summary:   "Permissive CORS combined with weak cookie, CSRF, session lifecycle, or sensitive data exposure on the same host enables cross-origin session or data exfiltration.",
		left:      classSet("cors", "jsonp_callback", "ws_cswsh"),
		right:     classSet("csrf", "cookie_security", "session_lifecycle", "sensitive_data"),
	},
	{
		chainType: "oauth_account_takeover_chain",
		severity:  "Critical",
		summary:   "Open redirect or Host header poisoning combined with OAuth, account recovery, or broken authentication risks full account takeover via token interception.",
		left:      classSet("open_redirect", "host_header", "host_poisoning"),
		right:     classSet("oauth", "oauth_flow_audit", "account_recovery", "broken_auth", "improper_auth"),
	},
	{
		chainType: "idor_privilege_escalation_chain",
		severity:  "Critical",
		summary:   "Object/tenant authorization weakness combined with mass assignment, BFLA, or JWT flaws enables horizontal-to-vertical privilege escalation.",
		left:      classSet("idor", "tenant_isolation"),
		right:     classSet("mass_assignment", "bfla", "jwt", "route_auth_bypass"),
	},
	{
		chainType: "cache_poisoning_xss_chain",
		severity:  "Critical",
		summary:   "Cache poisoning or cache deception combined with XSS, CORS, or Host header flaws amplifies single-request bugs into multi-user impact.",
		left:      classSet("cache_poisoning", "cache_deception", "cpdos"),
		right:     classSet("xss", "cors", "host_header", "host_poisoning"),
	},
	{
		chainType: "template_injection_rce_chain",
		severity:  "Critical",
		summary:   "Server-side template injection, deserialization, or unsafe file upload combined with file/source disclosure or debug endpoints escalates toward remote code execution.",
		left:      classSet("ssti", "deserialization", "insecure_deserialization", "file_upload"),
		right:     classSet("lfi", "source_code_disclosure", "debug_admin", "actuator", "framework_debug"),
	},
}

func detectChains(findings []storage.FindingRecord) []Group {
	if len(findings) < 2 {
		return nil
	}
	byHost := map[string][]storage.FindingRecord{}
	byTemplate := map[string][]storage.FindingRecord{}
	for _, f := range findings {
		host := hostKey(f.EndpointURL)
		if host != "" {
			byHost[host] = append(byHost[host], f)
		}
		tmpl := templateKey(f.EndpointURL)
		byTemplate[tmpl] = append(byTemplate[tmpl], f)
	}

	var chains []Group
	seenRoot := map[string]struct{}{}

	// 1. Host-scoped cross-class chain rules.
	hosts := make([]string, 0, len(byHost))
	for h := range byHost {
		hosts = append(hosts, h)
	}
	sort.Strings(hosts)
	for _, host := range hosts {
		hostFindings := byHost[host]
		for _, rule := range defaultChainRules {
			var matched []storage.FindingRecord
			hasLeft, hasRight := false, false
			classes := map[string]struct{}{}
			for _, f := range hostFindings {
				cls := strings.ToLower(strings.TrimSpace(f.VulnClass))
				_, inL := rule.left[cls]
				_, inR := rule.right[cls]
				if inL || inR {
					matched = append(matched, f)
					classes[cls] = struct{}{}
					if inL {
						hasLeft = true
					}
					if inR {
						hasRight = true
					}
				}
			}
			if !hasLeft || !hasRight || len(classes) < 2 {
				continue
			}
			root := rule.chainType + " on " + host
			if _, dup := seenRoot[root]; dup {
				continue
			}
			seenRoot[root] = struct{}{}
			g := Group{
				RootCause: root,
				Template:  host,
				ChainType: rule.chainType,
				Severity:  rule.severity,
				Summary:   rule.summary,
			}
			for _, f := range matched {
				g.Instances = append(g.Instances, f.ID)
				g.Titles = append(g.Titles, f.Title)
			}
			g.Count = len(g.Instances)
			chains = append(chains, g)
		}
	}

	// Deduplicate host-scoped chains matching the exact same finding ID set,
	// retaining the highest-severity chain rule.
	if len(chains) > 1 {
		rank := func(sev string) int {
			switch strings.ToLower(strings.TrimSpace(sev)) {
			case "critical":
				return 4
			case "high":
				return 3
			case "medium":
				return 2
			case "low":
				return 1
			default:
				return 0
			}
		}
		bestBySig := make(map[string]int, len(chains))
		deduped := make([]Group, 0, len(chains))
		for _, ch := range chains {
			sig := ch.Template + "|" + idSetSignature(ch.Instances)
			if idx, exists := bestBySig[sig]; exists {
				if rank(ch.Severity) > rank(deduped[idx].Severity) {
					deduped[idx] = ch
				}
				continue
			}
			bestBySig[sig] = len(deduped)
			deduped = append(deduped, ch)
		}
		chains = deduped
	}

	// 2. Endpoint hotspot: >= 3 distinct vulnerability classes on same normalized endpoint template.
	tmpls := make([]string, 0, len(byTemplate))
	for tmpl := range byTemplate {
		tmpls = append(tmpls, tmpl)
	}
	sort.Strings(tmpls)
	for _, tmpl := range tmpls {
		tFindings := byTemplate[tmpl]
		classes := map[string]struct{}{}
		for _, f := range tFindings {
			if cls := strings.ToLower(strings.TrimSpace(f.VulnClass)); cls != "" {
				classes[cls] = struct{}{}
			}
		}
		if len(classes) < 3 {
			continue
		}
		root := "endpoint_hotspot on " + tmpl
		if _, dup := seenRoot[root]; dup {
			continue
		}
		seenRoot[root] = struct{}{}
		g := Group{
			RootCause: root,
			Template:  tmpl,
			ChainType: "endpoint_hotspot",
			Severity:  "High",
			Summary:   fmt.Sprintf("Endpoint concentrates %d distinct vulnerability classes and warrants prioritized remediation.", len(classes)),
		}
		for _, f := range tFindings {
			g.Instances = append(g.Instances, f.ID)
			g.Titles = append(g.Titles, f.Title)
		}
		g.Count = len(g.Instances)
		chains = append(chains, g)
	}
	return chains
}

func hostKey(rawURL string) string {
	u, err := url.Parse(strings.TrimSpace(rawURL))
	if err != nil || u.Host == "" {
		return ""
	}
	return strings.ToLower(u.Host)
}

var (
	reNumericSeg = regexp.MustCompile(`^\d+$`)
	reUUIDSeg    = regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`)
	reHexObjSeg  = regexp.MustCompile(`^[0-9a-fA-F]{16,}$`)
	reDateSeg    = regexp.MustCompile(`^\d{4}-\d{2}-\d{2}$`)
)

func templateKey(rawURL string) string {
	rawURL = strings.TrimSpace(rawURL)
	if rawURL == "" {
		return "/"
	}
	prefix := ""
	pathPart := rawURL
	if u, err := url.Parse(rawURL); err == nil {
		if u.Scheme != "" && u.Host != "" {
			prefix = u.Scheme + "://" + u.Host
		}
		pathPart = u.Path
	} else {
		if idx := strings.IndexAny(pathPart, "?#"); idx >= 0 {
			pathPart = pathPart[:idx]
		}
	}
	parts := strings.Split(pathPart, "/")
	for i, p := range parts {
		if p == "" {
			continue
		}
		if reNumericSeg.MatchString(p) || reUUIDSeg.MatchString(p) || reHexObjSeg.MatchString(p) || reDateSeg.MatchString(p) {
			parts[i] = "{id}"
		}
	}
	normalized := strings.Join(parts, "/")
	if prefix == "" && normalized == "" {
		return "/"
	}
	return prefix + normalized
}

func (e *Engine) MergeGroups(scanID, sourceRoot, targetRoot string) error {
	if sourceRoot == "" || targetRoot == "" || sourceRoot == targetRoot {
		return fmt.Errorf("invalid merge roots")
	}
	groups, err := e.db.ListFindingGroups(scanID, 500)
	if err != nil {
		return err
	}
	var src, tgt *Group
	var srcID int64
	for _, rec := range groups {
		var g Group
		if json.Unmarshal([]byte(rec.GroupJSON), &g) != nil {
			continue
		}
		switch rec.RootCause {
		case sourceRoot:
			src = &g
			srcID = rec.ID
		case targetRoot:
			tgt = &g
		}
	}
	if src == nil || tgt == nil {
		return fmt.Errorf("group not found")
	}
	tgt.Instances = append(tgt.Instances, src.Instances...)
	tgt.Titles = append(tgt.Titles, src.Titles...)
	tgt.Count = len(tgt.Instances)
	if err := e.db.SaveFindingGroup(scanID, targetRoot, tgt); err != nil {
		return err
	}
	return e.db.DeleteFindingGroup(srcID)
}

func (e *Engine) SplitGroup(scanID, rootCause, findingTitle string) error {
	groups, err := e.db.ListFindingGroups(scanID, 500)
	if err != nil {
		return err
	}
	for _, rec := range groups {
		if rec.RootCause != rootCause {
			continue
		}
		var g Group
		if json.Unmarshal([]byte(rec.GroupJSON), &g) != nil {
			return fmt.Errorf("invalid group json")
		}
		idx := -1
		for i, title := range g.Titles {
			if title == findingTitle {
				idx = i
				break
			}
		}
		if idx < 0 {
			return fmt.Errorf("finding not in group")
		}
		g.Titles = append(g.Titles[:idx], g.Titles[idx+1:]...)
		if idx < len(g.Instances) {
			g.Instances = append(g.Instances[:idx], g.Instances[idx+1:]...)
		}
		g.Count = len(g.Instances)
		_ = e.db.DeleteFindingGroup(rec.ID)
		if g.Count == 0 {
			return nil
		}
		return e.db.SaveFindingGroup(scanID, rootCause, g)
	}
	return fmt.Errorf("group not found")
}
