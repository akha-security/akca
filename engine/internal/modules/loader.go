package modules

import (
	"bytes"
	"context"
	"encoding/json"
	"encoding/xml"
	"io"
	"mime"
	"mime/multipart"
	"net/http"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"github.com/akha-security/akca/engine/internal/httpclient"
	"github.com/akha-security/akca/engine/internal/learning"
	"github.com/akha-security/akca/engine/internal/payloadgen"
	"github.com/akha-security/akca/engine/internal/planner"
	"github.com/akha-security/akca/engine/internal/reflection"
	"github.com/akha-security/akca/engine/internal/targeting"
)

func (r *Runner) LoadTargetsFromDB(limit int) ([]ScanTarget, error) {
	targets, err := r.loadTargetsUnplanned(limit)
	if err != nil {
		return nil, err
	}
	targets = deduplicateTargetFamilies(targets, r.cfg.ForceActiveScanURLs)
	return r.planAndCapTargets(targets, limit)
}

func (r *Runner) loadTargetsUnplanned(limit int) ([]ScanTarget, error) {
	candidateLimit := 0
	if limit > 0 {
		candidateLimit = limit * 10
		if candidateLimit < 10000 {
			candidateLimit = 10000
		}
	}
	targets, err := r.loadParameterTargets(candidateLimit)
	if err != nil {
		return nil, err
	}
	seen := make(map[string]struct{}, len(targets))
	for _, t := range targets {
		seen[t.EndpointURL+"::"+t.Method+"::"+t.Parameter+"::"+t.Location] = struct{}{}
	}
	fallbacks, err := r.fallbackTargetsFromEndpoints(candidateLimit)
	if err == nil {
		for _, f := range fallbacks {
			key := f.EndpointURL + "::" + f.Method + "::" + f.Parameter + "::" + f.Location
			if _, ok := seen[key]; !ok {
				seen[key] = struct{}{}
				targets = append(targets, f)
			}
		}
	}
	return targets, nil
}

// LoadTargetsWithEndpointsFromDB preserves parameter targets (from DB parameters
// and discovered URL query strings) and also adds one target for every discovered
// parameterless endpoint. Injection Group A needs an actual mutation surface, but
// endpoint-level modules (security headers, debug exposure, GraphQL, WebSocket, TLS
// and similar checks) must not vanish merely because some other endpoint in the
// scan had parameters.
func (r *Runner) LoadTargetsWithEndpointsFromDB(limit int) ([]ScanTarget, error) {
	targets, err := r.loadTargetsUnplanned(limit)
	if err != nil {
		return nil, err
	}
	seenParameters := make(map[string]struct{}, len(targets))
	seenEndpoints := make(map[string]struct{}, len(targets))
	for _, target := range targets {
		if target.Parameter != "" {
			seenParameters[target.EndpointURL+"::"+target.Method+"::"+target.Parameter] = struct{}{}
		} else {
			seenEndpoints[targetSurfaceKey(target.EndpointURL, target.Method)] = struct{}{}
		}
	}
	endpoints, err := r.db.ListDiscoveryEndpoints(r.scanID, limit)
	if err != nil {
		return nil, err
	}
	observedResponses := make(map[string]struct {
		rr       *httpclient.RequestResponse
		complete bool
	})
	nativeTemplates := make(map[string]reflection.RequestTemplate, len(endpoints))
	for _, endpoint := range endpoints {
		if !r.scope.IsInScope(endpoint.URL) {
			continue
		}
		method := strings.ToUpper(strings.TrimSpace(endpoint.Method))
		if method == "" {
			method = http.MethodGet
		}
		nativeTemplates[targetSurfaceKey(endpoint.URL, method)] = reflection.RequestTemplate{
			Method: method, URL: endpoint.URL, Headers: endpoint.RequestTemplate.Headers,
			Body: endpoint.RequestTemplate.Body, ContentType: endpoint.RequestTemplate.ContentType,
		}
		if endpoint.RequestTemplate.ResponseStatus > 0 {
			rr := &httpclient.RequestResponse{
				Request: httpclient.RequestRecord{
					Method: method, URL: endpoint.URL, Headers: endpoint.RequestTemplate.Headers,
					Body: endpoint.RequestTemplate.Body,
				},
				Response: httpclient.ResponseRecord{
					StatusCode: endpoint.RequestTemplate.ResponseStatus,
					Headers:    endpoint.RequestTemplate.ResponseHeaders,
					Body:       endpoint.RequestTemplate.ResponseBody,
					FinalURL:   endpoint.URL,
				},
			}
			complete := !strings.HasSuffix(endpoint.RequestTemplate.ResponseBody, "...[truncated]")
			observedResponses[targetSurfaceKey(endpoint.URL, method)] = struct {
				rr       *httpclient.RequestResponse
				complete bool
			}{rr: rr, complete: complete}
		}
		// Extract URL query parameters for endpoints discovered during crawling
		params := paramsFromURL(endpoint.URL)
		if len(params) > 0 {
			for _, pName := range params {
				paramKey := endpoint.URL + "::" + method + "::" + pName
				if _, exists := seenParameters[paramKey]; !exists {
					seenParameters[paramKey] = struct{}{}
					targets = append(targets, ScanTarget{
						EndpointURL: endpoint.URL,
						Method:      method,
						Parameter:   pName,
						Location:    "query",
						Profile: reflection.ReflectionProfile{
							ScanID: r.scanID, EndpointURL: endpoint.URL, Method: method,
							Parameter: pName, ParameterLocation: "query",
						},
					})
				}
			}
		}
		// Extract path parameters for endpoints with URL rewrite / REST path IDs
		pathParams := pathParamsFromURL(endpoint.URL)
		if len(pathParams) > 0 {
			for _, pName := range pathParams {
				paramKey := endpoint.URL + "::" + method + "::" + pName + "::path"
				if _, exists := seenParameters[paramKey]; !exists {
					seenParameters[paramKey] = struct{}{}
					targets = append(targets, ScanTarget{
						EndpointURL: endpoint.URL,
						Method:      method,
						Parameter:   pName,
						Location:    "path",
						Profile: reflection.ReflectionProfile{
							ScanID: r.scanID, EndpointURL: endpoint.URL, Method: method,
							Parameter: pName, ParameterLocation: "path",
						},
					})
				}
			}
		}
		// Extract Form / Body / JSON parameters for POST/PUT endpoints discovered during crawling
		bodyParams, bodyLoc := paramsFromBody(endpoint.RequestTemplate.Body, endpoint.RequestTemplate.ContentType)
		if len(bodyParams) > 0 {
			for _, pName := range bodyParams {
				paramKey := endpoint.URL + "::" + method + "::" + pName + "::" + bodyLoc
				if _, exists := seenParameters[paramKey]; !exists {
					seenParameters[paramKey] = struct{}{}
					targets = append(targets, ScanTarget{
						EndpointURL:  endpoint.URL,
						Method:       method,
						Parameter:    pName,
						Location:     bodyLoc,
						BodyTemplate: endpoint.RequestTemplate.Body,
						Profile: reflection.ReflectionProfile{
							ScanID: r.scanID, EndpointURL: endpoint.URL, Method: method,
							Parameter: pName, ParameterLocation: bodyLoc,
							ContentType: endpoint.RequestTemplate.ContentType,
						},
						RequestTemplate: reflection.RequestTemplate{
							Method:      method,
							URL:         endpoint.URL,
							Headers:     endpoint.RequestTemplate.Headers,
							Body:        endpoint.RequestTemplate.Body,
							ContentType: endpoint.RequestTemplate.ContentType,
						},
					})
				}
			}
		}
		for _, hName := range mutableObservedHeaders(endpoint.RequestTemplate.Headers) {
			paramKey := endpoint.URL + "::" + method + "::" + hName + "::header"
			if _, exists := seenParameters[paramKey]; exists {
				continue
			}
			seenParameters[paramKey] = struct{}{}
			targets = append(targets, ScanTarget{
				EndpointURL: endpoint.URL, Method: method, Parameter: hName, Location: "header",
				Profile:         reflection.ReflectionProfile{ScanID: r.scanID, EndpointURL: endpoint.URL, Method: method, Parameter: hName, ParameterLocation: "header"},
				RequestTemplate: reflection.RequestTemplate{Method: method, URL: endpoint.URL, Headers: endpoint.RequestTemplate.Headers, Body: endpoint.RequestTemplate.Body, ContentType: endpoint.RequestTemplate.ContentType},
			})
		}
		key := targetSurfaceKey(endpoint.URL, method)
		if _, exists := seenEndpoints[key]; !exists {
			seenEndpoints[key] = struct{}{}
			targets = append(targets, ScanTarget{
				EndpointURL: endpoint.URL,
				Method:      method,
				Profile: reflection.ReflectionProfile{
					ScanID: r.scanID, EndpointURL: endpoint.URL, Method: method,
				},
			})
		}
	}
	for i := range targets {
		if native, ok := nativeTemplates[targetSurfaceKey(targets[i].EndpointURL, targets[i].Method)]; ok {
			current := &targets[i].RequestTemplate
			if current.Method == "" {
				current.Method = native.Method
			}
			if current.URL == "" {
				current.URL = native.URL
			}
			if current.Body == "" {
				current.Body = native.Body
			}
			if current.ContentType == "" {
				current.ContentType = native.ContentType
			}
			current.Headers = mergeHeaders(native.Headers, current.Headers)
			if targets[i].BodyTemplate == "" {
				targets[i].BodyTemplate = current.Body
			}
		}
		if observed, ok := observedResponses[targetSurfaceKey(targets[i].EndpointURL, targets[i].Method)]; ok {
			targets[i].ObservedResponse = observed.rr
			targets[i].ObservedComplete = observed.complete
		}
	}
	targets = deduplicateTargetFamilies(targets, r.cfg.ForceActiveScanURLs)
	selected, err := r.planAndCapBalancedTargets(targets, limit)
	if err == nil {
		r.AdjustCategoryBudgetsFromTargets(selected)
	}
	return selected, err
}

// planAndCapBalancedTargets reserves part of the hard limit for parameterless
// endpoint targets. Without this reservation, a large parameter corpus can
// starve passive and endpoint-level modules entirely.
func (r *Runner) planAndCapBalancedTargets(targets []ScanTarget, limit int) ([]ScanTarget, error) {
	planned, err := r.applySmartPlan(targets)
	if err != nil {
		return planned, err
	}
	planned = orderTargetsByEndpointCoverage(planned)
	if limit <= 0 || len(planned) <= limit {
		return planned, nil
	}
	endpointCount, parameterCount := 0, 0
	for _, target := range planned {
		if target.Parameter == "" {
			endpointCount++
		} else {
			parameterCount++
		}
	}
	endpointBudget := limit / 4
	if endpointBudget < 1 && endpointCount > 0 {
		endpointBudget = 1
	}
	if endpointBudget > endpointCount {
		endpointBudget = endpointCount
	}
	parameterBudget := limit - endpointBudget
	if parameterBudget > parameterCount {
		parameterBudget = parameterCount
		endpointBudget = minInt(endpointCount, limit-parameterBudget)
	}
	if endpointBudget < endpointCount && endpointBudget+parameterBudget < limit {
		endpointBudget = minInt(endpointCount, limit-parameterBudget)
	}
	selected := make([]ScanTarget, 0, limit)
	usedEndpoints, usedParameters := 0, 0
	for _, target := range planned {
		if target.Parameter == "" {
			if usedEndpoints >= endpointBudget {
				continue
			}
			usedEndpoints++
		} else {
			if usedParameters >= parameterBudget {
				continue
			}
			usedParameters++
		}
		selected = append(selected, target)
	}
	return selected, nil
}

func (r *Runner) planAndCapTargets(targets []ScanTarget, limit int) ([]ScanTarget, error) {
	planned, err := r.applySmartPlan(targets)
	if err != nil {
		return nil, err
	}
	planned = orderTargetsByEndpointCoverage(planned)
	if limit > 0 && len(planned) > limit {
		planned = planned[:limit]
	}
	return planned, nil
}

// orderTargetsByEndpointCoverage keeps the smart planner's endpoint and
// parameter priority, but distributes work round-robin across endpoints. Each
// discovered route gets its first mutation surface before any route gets its
// second, and so on.
//
// Besides preventing hard-limit starvation, this also prevents a scan with no
// effective hard cap from spending minutes on every parameter/header of one
// route while later crawler links appear untouched.
func orderTargetsByEndpointCoverage(planned []ScanTarget) []ScanTarget {
	if len(planned) < 2 {
		return planned
	}
	endpointOrder := make([]string, 0)
	buckets := make(map[string][]ScanTarget)
	for _, target := range planned {
		key := targetSurfaceKey(target.EndpointURL, target.Method)
		if _, exists := buckets[key]; !exists {
			endpointOrder = append(endpointOrder, key)
		}
		buckets[key] = append(buckets[key], target)
	}

	ordered := make([]ScanTarget, 0, len(planned))
	// Sort targets in each endpoint bucket by Priority descending (highest risk first)
	for key := range buckets {
		sort.SliceStable(buckets[key], func(i, j int) bool {
			return buckets[key][i].Priority > buckets[key][j].Priority
		})
	}
	// Sort endpoints by their maximum target priority descending (highest risk endpoints first)
	sort.SliceStable(endpointOrder, func(i, j int) bool {
		priI := 0
		if len(buckets[endpointOrder[i]]) > 0 {
			priI = buckets[endpointOrder[i]][0].Priority
		}
		priJ := 0
		if len(buckets[endpointOrder[j]]) > 0 {
			priJ = buckets[endpointOrder[j]][0].Priority
		}
		return priI > priJ
	})

	for round := 0; len(ordered) < len(planned); round++ {
		for _, key := range endpointOrder {
			bucket := buckets[key]
			if round < len(bucket) {
				ordered = append(ordered, bucket[round])
			}
		}
	}
	return ordered
}

func capTargetsWithEndpointCoverage(planned []ScanTarget, limit int) []ScanTarget {
	ordered := orderTargetsByEndpointCoverage(planned)
	if limit > 0 && len(ordered) > limit {
		return ordered[:limit]
	}
	return ordered
}

func targetSurfaceKey(endpointURL, method string) string {
	method = strings.ToUpper(strings.TrimSpace(method))
	if method == "" {
		method = http.MethodGet
	}
	return endpointURL + "::" + method
}

func (r *Runner) applySmartPlan(targets []ScanTarget) ([]ScanTarget, error) {
	plans, err := r.db.ListEndpointPlans(r.scanID)
	if err != nil {
		return nil, err
	}
	profiles := map[string]learning.Profile{}
	techByHost := map[string]payloadgen.TechHints{}
	store := learning.NewStore(r.db)
	items := make([]planner.RequestItem, 0, len(targets))
	byKey := map[string][]ScanTarget{}
	for i := range targets {
		t := targets[i]
		if t.Parameter != "" && targeting.IsCloudflareInfrastructure(t.EndpointURL) && !r.forcedActiveTarget(t.EndpointURL) {
			continue
		}
		method := strings.ToUpper(t.Method)
		if method == "" {
			method = http.MethodGet
		}
		if plan, ok := plans[t.EndpointURL+"::"+method]; ok {
			t.EndpointType = plan.EndpointType
			t.RiskTags = append([]string(nil), plan.RiskTags...)
			t.RecommendedModules = append([]string(nil), plan.RecommendedModules...)
			t.Priority = 50 + len(plan.RecommendedModules)*5
			if plan.StateChanging || plan.AuthRequired {
				t.Priority += 10
			}
		}
		host := hostFromModuleURL(t.EndpointURL)
		tech, cached := techByHost[host]
		if !cached {
			if fp, fpErr := r.db.GetTechFingerprint(r.scanID, host); fpErr == nil {
				tech = payloadgen.TechHints{
					BackendLanguage: fp.BackendLanguage,
					Framework:       fp.Framework,
					Database:        fp.Database,
					ServerCDN:       fp.ServerCDN,
					JSFramework:     fp.JSFramework,
					Hints:           append([]string(nil), fp.Hints...),
				}
			}
			techByHost[host] = tech
		}
		t.Payloads.Tech = mergeTechHints(t.Payloads.Tech, tech)
		if _, ok := profiles[host]; !ok {
			profiles[host] = store.Load(host, "")
		}
		key := t.EndpointURL + "::" + method + "::" + t.Parameter
		byKey[key] = append(byKey[key], t)
		items = append(items, planner.RequestItem{URL: t.EndpointURL, Method: method, Parameter: t.Parameter, Priority: t.Priority, Reason: "endpoint intelligence"})
	}
	ordered := planner.New(profiles).Order(items)
	out := make([]ScanTarget, 0, len(targets))
	for _, item := range ordered {
		key := item.URL + "::" + strings.ToUpper(item.Method) + "::" + item.Parameter
		bucket := byKey[key]
		if len(bucket) == 0 {
			continue
		}
		t := bucket[0]
		t.Priority = item.Priority
		out = append(out, t)
		byKey[key] = bucket[1:]
	}
	_ = r.emit("smart_plan_ready", "endpoint intelligence plan applied", map[string]interface{}{
		"scan_id": r.scanID, "targets": len(out), "intelligence_profiles": len(plans), "learning_domains": len(profiles),
	})
	return out, nil
}

func mergeTechHints(current, detected payloadgen.TechHints) payloadgen.TechHints {
	if detected.BackendLanguage != "" {
		current.BackendLanguage = detected.BackendLanguage
	}
	if detected.Framework != "" {
		current.Framework = detected.Framework
	}
	if detected.Database != "" {
		current.Database = detected.Database
	}
	if detected.ServerCDN != "" {
		current.ServerCDN = detected.ServerCDN
	}
	if detected.JSFramework != "" {
		current.JSFramework = detected.JSFramework
	}
	if len(detected.Hints) > 0 {
		current.Hints = append([]string(nil), detected.Hints...)
	}
	return current
}

func (r *Runner) loadParameterTargets(limit int) ([]ScanTarget, error) {
	params, err := r.db.ListParameterTargets(r.scanID, limit)
	if err != nil {
		return nil, err
	}
	profiles, err := r.db.ListReflectionProfileJSON(r.scanID, r.cfg.ReflectionProfileLimit())
	if err != nil {
		return nil, err
	}
	profileByKey := map[string]reflection.ReflectionProfile{}
	for _, raw := range profiles {
		var p reflection.ReflectionProfile
		if json.Unmarshal([]byte(raw), &p) == nil {
			method := p.NativeMethod
			if method == "" {
				method = p.Method
			}
			key := makeProfileKey(method, p.EndpointURL, p.Parameter, p.ParameterLocation)
			if _, exists := profileByKey[key]; !exists {
				profileByKey[key] = p
			}
			fallbackKey := p.EndpointURL + "::" + p.Parameter
			if _, exists := profileByKey[fallbackKey]; !exists && method == "" && p.ParameterLocation == "" {
				profileByKey[fallbackKey] = p
			}
		}
	}
	var targets []ScanTarget
	for _, param := range params {
		if reflection.UnusableJSONInput(param.BodyTemplate, param.Parameter, param.Location) {
			continue
		}
		key := makeProfileKey(param.Method, param.EndpointURL, param.Parameter, param.Location)
		profile, found := profileByKey[key]
		if !found {
			profile = profileByKey[param.EndpointURL+"::"+param.Parameter]
		}
		if profile.EndpointURL == "" {
			profile = reflection.ReflectionProfile{
				ScanID: r.scanID, EndpointURL: param.EndpointURL, Method: param.Method,
				Parameter: param.Parameter, ParameterLocation: param.Location,
				ContentType: param.ContentType,
			}
		}
		if profile.ContentType == "" && param.ContentType != "" {
			profile.ContentType = param.ContentType
		}
		genRaw, _ := r.db.LoadGeneratedPayloadsJSON(r.scanID, param.Method, param.EndpointURL, param.Parameter, param.Location)
		var gen payloadgen.GenerationResult
		_ = json.Unmarshal([]byte(genRaw), &gen)
		if !r.cfg.WAFPayloadsEnabled() {
			gen = payloadgen.WithoutWAFAdaptation(gen)
		}
		targets = append(targets, ScanTarget{
			EndpointURL: param.EndpointURL, Method: param.Method,
			Parameter: param.Parameter, Location: param.Location,
			Profile: profile, Payloads: gen,
			BodyTemplate: param.BodyTemplate,
			RequestTemplate: reflection.RequestTemplate{
				Method: param.Method, URL: param.EndpointURL, Headers: param.Headers,
				Body: param.BodyTemplate, ContentType: param.ContentType,
				AllowNewFields: strings.EqualFold(param.Location, "multipart"),
			},
		})
	}
	return targets, nil
}

func (r *Runner) fallbackTargetsFromEndpoints(limit int) ([]ScanTarget, error) {
	if limit <= 0 {
		limit = 100
	}
	endpoints, err := r.db.ListDiscoveryEndpoints(r.scanID, limit)
	if err != nil {
		return nil, err
	}
	seen := map[string]struct{}{}
	var targets []ScanTarget
	headerParams := []string{"User-Agent", "Referer", "X-Forwarded-For", "Cookie"}
	includeHeaders := r.cfg.EnableWAFBypassHeaders

	for _, ep := range endpoints {
		if !r.scope.IsInScope(ep.URL) {
			continue
		}
		method := strings.ToUpper(ep.Method)
		if method == "" {
			method = http.MethodGet
		}
		names := paramsFromURL(ep.URL)
		pathNames := pathParamsFromURL(ep.URL)
		bodyParams, bodyLoc := paramsFromBody(ep.RequestTemplate.Body, ep.RequestTemplate.ContentType)
		observedHeaders := mutableObservedHeaders(ep.RequestTemplate.Headers)
		if len(names) == 0 && len(pathNames) == 0 && len(bodyParams) == 0 && len(observedHeaders) == 0 && !includeHeaders {
			continue
		}
		for _, name := range names {
			key := ep.URL + "::" + method + "::" + name
			if _, ok := seen[key]; ok {
				continue
			}
			seen[key] = struct{}{}
			loc := "query"
			targets = append(targets, ScanTarget{
				EndpointURL: ep.URL,
				Method:      method,
				Parameter:   name,
				Location:    loc,
				Profile: reflection.ReflectionProfile{
					ScanID: r.scanID, EndpointURL: ep.URL, Method: method,
					Parameter: name, ParameterLocation: loc,
				},
				RequestTemplate: reflection.RequestTemplate{
					Method: ep.RequestTemplate.Method, URL: ep.RequestTemplate.URL,
					Headers: ep.RequestTemplate.Headers, Body: ep.RequestTemplate.Body,
					ContentType: ep.RequestTemplate.ContentType,
				},
			})
		}
		for _, name := range pathNames {
			key := ep.URL + "::" + method + "::" + name + "::path"
			if _, ok := seen[key]; ok {
				continue
			}
			seen[key] = struct{}{}
			loc := "path"
			targets = append(targets, ScanTarget{
				EndpointURL: ep.URL,
				Method:      method,
				Parameter:   name,
				Location:    loc,
				Profile: reflection.ReflectionProfile{
					ScanID: r.scanID, EndpointURL: ep.URL, Method: method,
					Parameter: name, ParameterLocation: loc,
				},
				RequestTemplate: reflection.RequestTemplate{
					Method: ep.RequestTemplate.Method, URL: ep.RequestTemplate.URL,
					Headers: ep.RequestTemplate.Headers, Body: ep.RequestTemplate.Body,
					ContentType: ep.RequestTemplate.ContentType,
				},
			})
		}
		for _, name := range bodyParams {
			key := ep.URL + "::" + method + "::" + name + "::" + bodyLoc
			if _, ok := seen[key]; ok {
				continue
			}
			seen[key] = struct{}{}
			targets = append(targets, ScanTarget{
				EndpointURL:  ep.URL,
				Method:       method,
				Parameter:    name,
				Location:     bodyLoc,
				BodyTemplate: ep.RequestTemplate.Body,
				Profile: reflection.ReflectionProfile{
					ScanID: r.scanID, EndpointURL: ep.URL, Method: method,
					Parameter: name, ParameterLocation: bodyLoc,
					ContentType: ep.RequestTemplate.ContentType,
				},
				RequestTemplate: reflection.RequestTemplate{
					Method:      method,
					URL:         ep.URL,
					Headers:     ep.RequestTemplate.Headers,
					Body:        ep.RequestTemplate.Body,
					ContentType: ep.RequestTemplate.ContentType,
				},
			})
		}
		headersToProbe := append([]string(nil), observedHeaders...)
		if includeHeaders {
			headersToProbe = append(headersToProbe, headerParams...)
		}
		for _, hName := range deduplicateStrings(headersToProbe) {
			key := ep.URL + "::" + method + "::header::" + hName
			if _, ok := seen[key]; ok {
				continue
			}
			seen[key] = struct{}{}
			targets = append(targets, ScanTarget{
				EndpointURL: ep.URL,
				Method:      method,
				Parameter:   hName,
				Location:    "header",
				Profile: reflection.ReflectionProfile{
					ScanID: r.scanID, EndpointURL: ep.URL, Method: method,
					Parameter: hName, ParameterLocation: "header",
				},
				RequestTemplate: reflection.RequestTemplate{
					Method: ep.RequestTemplate.Method, URL: ep.RequestTemplate.URL,
					Headers: ep.RequestTemplate.Headers, Body: ep.RequestTemplate.Body,
					ContentType: ep.RequestTemplate.ContentType,
				},
			})
		}
		if len(targets) >= limit {
			return targets[:limit], nil
		}
	}
	return targets, nil
}

func paramsFromURL(rawURL string) []string {
	u, err := url.Parse(rawURL)
	if err != nil || u.RawQuery == "" {
		return nil
	}
	var out []string
	for name := range u.Query() {
		name = strings.TrimSpace(name)
		if name != "" {
			out = append(out, name)
		}
	}
	return out
}

var (
	loaderPathUUIDRe = regexp.MustCompile(`(?i)^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)
	loaderPathULIDRe = regexp.MustCompile(`(?i)^[0-9A-HJKMNP-TV-Z]{26}$`)
	loaderPathHexRe  = regexp.MustCompile(`(?i)^[0-9a-f]{12,128}$`)
	loaderPathB64Re  = regexp.MustCompile(`^[A-Za-z0-9_-]{16,256}={0,2}$`)
)

func pathParamsFromURL(rawURL string) []string {
	u, err := url.Parse(rawURL)
	if err != nil || u.Path == "" {
		return nil
	}
	for _, placeholder := range []string{"{", ":", "["} {
		if strings.Contains(u.Path, placeholder) {
			return []string{"path_segment"}
		}
	}
	segs := strings.Split(strings.Trim(u.EscapedPath(), "/"), "/")
	for index, seg := range segs {
		seg, _ = url.PathUnescape(seg)
		seg = strings.TrimSpace(seg)
		if len(seg) == 0 {
			continue
		}
		if pathSegmentLooksLikeIdentifier(seg) {
			return []string{"path_segment_" + strconv.Itoa(index)}
		}
	}
	return nil
}

func pathSegmentLooksLikeIdentifier(segment string) bool {
	if segment == "" {
		return false
	}
	if isAllASCIIDigits(segment) {
		return true
	}
	if loaderPathUUIDRe.MatchString(segment) || loaderPathULIDRe.MatchString(segment) || loaderPathHexRe.MatchString(segment) {
		return true
	}
	if loaderPathB64Re.MatchString(segment) {
		hasLower, hasDigit, hasUpper := false, false, false
		for _, char := range segment {
			hasLower = hasLower || (char >= 'a' && char <= 'z')
			hasDigit = hasDigit || (char >= '0' && char <= '9')
			hasUpper = hasUpper || (char >= 'A' && char <= 'Z')
		}
		return (hasLower && hasUpper && hasDigit) || ((hasUpper || hasDigit) && strings.HasSuffix(segment, "="))
	}
	return false
}

const maxTargetsPerRouteFamily = 3

var loaderCanonicalHexRe = regexp.MustCompile(`^[0-9a-fA-F]{16,}$`)

func isAllASCIIDigits(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

func canonicalFamilyPath(rawPath string) string {
	trimmed := strings.TrimSpace(rawPath)
	if trimmed == "" || trimmed == "/" {
		return "/"
	}
	hasTrailing := strings.HasSuffix(trimmed, "/") && len(trimmed) > 1
	segs := strings.Split(strings.Trim(trimmed, "/"), "/")
	for i, seg := range segs {
		decoded, err := url.PathUnescape(seg)
		if err != nil {
			decoded = seg
		}
		if decoded == "" {
			continue
		}
		if isAllASCIIDigits(decoded) ||
			loaderPathUUIDRe.MatchString(decoded) ||
			loaderPathULIDRe.MatchString(decoded) ||
			loaderCanonicalHexRe.MatchString(decoded) {
			segs[i] = ":id"
		}
	}
	out := "/" + strings.Join(segs, "/")
	if hasTrailing {
		out += "/"
	}
	return out
}

func targetFamilyKey(t ScanTarget) string {
	method := strings.ToUpper(strings.TrimSpace(t.Method))
	if method == "" {
		method = http.MethodGet
	}
	param := strings.TrimSpace(t.Parameter)
	loc := strings.ToLower(strings.TrimSpace(t.Location))
	u, err := url.Parse(t.EndpointURL)
	if err != nil || u.Host == "" {
		return method + "|||" + t.EndpointURL + "||" + param + "|" + loc
	}
	qKeys := make([]string, 0, len(u.Query()))
	for k := range u.Query() {
		qKeys = append(qKeys, k)
	}
	sort.Strings(qKeys)
	return method + "|" + strings.ToLower(u.Scheme) + "|" + strings.ToLower(u.Host) + "|" +
		canonicalFamilyPath(u.EscapedPath()) + "|" + strings.Join(qKeys, ",") + "|" + param + "|" + loc
}

func targetRetentionScore(t ScanTarget, forced []string) int {
	score := t.Priority
	if targeting.ForcedURL(t.EndpointURL, forced) {
		score += 10000
	}
	if t.ObservedResponse != nil || t.ObservedComplete ||
		(t.Profile.ReflectionKind != "" && t.Profile.ReflectionKind != reflection.ReflectionRemoved) {
		score += 500
	}
	if len(t.Payloads.Payloads) > 0 || len(t.Payloads.TestCases) > 0 {
		score += 200
	}
	if t.BodyTemplate != "" || t.RequestTemplate.Body != "" {
		score += 100
	}
	return score
}

func deduplicateTargetFamilies(targets []ScanTarget, forced []string) []ScanTarget {
	if len(targets) <= 1 {
		return targets
	}
	type indexedTarget struct {
		idx    int
		forced bool
		score  int
	}
	familyOrder := make([]string, 0, len(targets))
	buckets := make(map[string][]indexedTarget)
	for i, t := range targets {
		key := targetFamilyKey(t)
		if _, exists := buckets[key]; !exists {
			familyOrder = append(familyOrder, key)
		}
		buckets[key] = append(buckets[key], indexedTarget{
			idx:    i,
			forced: targeting.ForcedURL(t.EndpointURL, forced),
			score:  targetRetentionScore(t, forced),
		})
	}
	keep := make([]bool, len(targets))
	for _, key := range familyOrder {
		bucket := buckets[key]
		if len(bucket) <= maxTargetsPerRouteFamily {
			for _, item := range bucket {
				keep[item.idx] = true
			}
			continue
		}
		sort.SliceStable(bucket, func(i, j int) bool {
			if bucket[i].forced != bucket[j].forced {
				return bucket[i].forced
			}
			if bucket[i].score != bucket[j].score {
				return bucket[i].score > bucket[j].score
			}
			return bucket[i].idx < bucket[j].idx
		})
		kept := 0
		for _, item := range bucket {
			if item.forced || kept < maxTargetsPerRouteFamily {
				keep[item.idx] = true
				kept++
			}
		}
	}
	out := make([]ScanTarget, 0, len(targets))
	for i, t := range targets {
		if keep[i] {
			out = append(out, t)
		}
	}
	return out
}

func makeProfileKey(method, endpointURL, param, location string) string {
	m := strings.ToUpper(strings.TrimSpace(method))
	if m == "" {
		m = "GET"
	}
	loc := strings.ToLower(strings.TrimSpace(location))
	return m + "::" + endpointURL + "::" + param + "::" + loc
}

func (r *Runner) RunGroupAFromDB(ctx context.Context, limit int) ([]ModuleFinding, error) {
	targets, err := r.LoadTargetsFromDB(limit)
	if err != nil {
		return nil, err
	}
	return r.RunGroupA(ctx, targets)
}

func paramsFromBody(body, contentType string) ([]string, string) {
	trimmed := strings.TrimSpace(body)
	if trimmed == "" {
		return nil, "query"
	}
	ct := strings.ToLower(contentType)
	if strings.Contains(ct, "json") || strings.HasPrefix(trimmed, "{") || strings.HasPrefix(trimmed, "[") {
		var doc interface{}
		if err := json.Unmarshal([]byte(trimmed), &doc); err == nil {
			var keys []string
			collectJSONKeys(doc, "", &keys)
			if len(keys) > 0 {
				location := "json"
				if strings.Contains(ct, "graphql") || jsonLooksLikeGraphQL(doc) {
					location = "graphql"
				}
				if strings.Contains(ct, "websocket") {
					location = "websocket"
				}
				return deduplicateStrings(keys), location
			}
		}
	}
	if strings.Contains(ct, "xml") || strings.HasPrefix(trimmed, "<") {
		if keys := xmlParameterPaths(trimmed); len(keys) > 0 {
			return keys, "xml"
		}
	}
	if strings.Contains(ct, "multipart/") {
		if keys := multipartParameterNames([]byte(body), contentType); len(keys) > 0 {
			return keys, "multipart"
		}
	}
	if strings.Contains(ct, "application/graphql") {
		if keys := graphqlVariableNames(trimmed); len(keys) > 0 {
			return keys, "graphql_query"
		}
	}
	// Default to form urlencoded
	if parsed, err := url.ParseQuery(trimmed); err == nil && len(parsed) > 0 {
		var keys []string
		for k := range parsed {
			k = strings.TrimSpace(k)
			if k != "" {
				keys = append(keys, k)
			}
		}
		if len(keys) > 0 {
			return deduplicateStrings(keys), "form"
		}
	}
	return nil, "form"
}

func jsonLooksLikeGraphQL(doc interface{}) bool {
	root, ok := doc.(map[string]interface{})
	if !ok {
		return false
	}
	_, hasQuery := root["query"]
	_, hasVariables := root["variables"]
	_, hasOperation := root["operationName"]
	return hasQuery && (hasVariables || hasOperation)
}

func xmlParameterPaths(body string) []string {
	decoder := xml.NewDecoder(strings.NewReader(body))
	stack := make([]string, 0, 8)
	var keys []string
	for {
		token, err := decoder.Token()
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil
		}
		switch value := token.(type) {
		case xml.StartElement:
			stack = append(stack, value.Name.Local)
			path := strings.Join(stack, ".")
			for _, attr := range value.Attr {
				if attr.Name.Local != "" && !strings.HasPrefix(attr.Name.Local, "xmlns") {
					keys = append(keys, path+"@"+attr.Name.Local)
				}
			}
		case xml.CharData:
			if strings.TrimSpace(string(value)) != "" && len(stack) > 0 {
				keys = append(keys, strings.Join(stack, "."))
			}
		case xml.EndElement:
			if len(stack) > 0 {
				stack = stack[:len(stack)-1]
			}
		}
	}
	return deduplicateStrings(keys)
}

func multipartParameterNames(body []byte, contentType string) []string {
	_, params, err := mime.ParseMediaType(contentType)
	if err != nil || params["boundary"] == "" {
		return nil
	}
	reader := multipart.NewReader(bytes.NewReader(body), params["boundary"])
	var keys []string
	for {
		part, err := reader.NextPart()
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil
		}
		if name := strings.TrimSpace(part.FormName()); name != "" {
			keys = append(keys, name)
		}
		_ = part.Close()
	}
	return deduplicateStrings(keys)
}

var graphQLVariableRe = regexp.MustCompile(`\$([_A-Za-z][_0-9A-Za-z]*)\s*:`)

func graphqlVariableNames(query string) []string {
	matches := graphQLVariableRe.FindAllStringSubmatch(query, -1)
	keys := make([]string, 0, len(matches))
	for _, match := range matches {
		if len(match) == 2 {
			keys = append(keys, match[1])
		}
	}
	return deduplicateStrings(keys)
}

func mutableObservedHeaders(headers map[string]string) []string {
	standard := map[string]bool{
		"accept": true, "accept-encoding": true, "accept-language": true, "authorization": true,
		"connection": true, "content-length": true, "content-type": true, "cookie": true,
		"host": true, "origin": true, "referer": true, "sec-fetch-dest": true,
		"sec-fetch-mode": true, "sec-fetch-site": true, "user-agent": true,
	}
	var out []string
	for name := range headers {
		name = strings.TrimSpace(name)
		if name == "" || standard[strings.ToLower(name)] || isBrowserControlHeader(name) {
			continue
		}
		out = append(out, name)
	}
	sort.Strings(out)
	return out
}

func isBrowserControlHeader(name string) bool {
	name = strings.ToLower(strings.TrimSpace(name))
	return name == "upgrade-insecure-requests" || name == "dnt" || name == "priority" ||
		strings.HasPrefix(name, "sec-ch-") || strings.HasPrefix(name, "sec-fetch-")
}

func deduplicateStrings(items []string) []string {
	seen := make(map[string]struct{}, len(items))
	out := make([]string, 0, len(items))
	for _, item := range items {
		if _, exists := seen[item]; !exists {
			seen[item] = struct{}{}
			out = append(out, item)
		}
	}
	return out
}

func collectJSONKeys(doc interface{}, prefix string, keys *[]string) {
	switch v := doc.(type) {
	case map[string]interface{}:
		for k, val := range v {
			fullKey := k
			if prefix != "" {
				fullKey = prefix + "." + k
			}
			switch val.(type) {
			case map[string]interface{}, []interface{}:
				collectJSONKeys(val, fullKey, keys)
			default:
				*keys = append(*keys, fullKey)
			}
		}
	case []interface{}:
		for i, item := range v {
			indexedPrefix := strconv.Itoa(i)
			if prefix != "" {
				indexedPrefix = prefix + "." + indexedPrefix
			}
			switch item.(type) {
			case map[string]interface{}, []interface{}:
				collectJSONKeys(item, indexedPrefix, keys)
				if prefix != "" {
					collectJSONKeys(item, prefix, keys)
				}
			default:
				*keys = append(*keys, indexedPrefix)
			}
			if i >= 2 {
				break
			}
		}
	}
}
