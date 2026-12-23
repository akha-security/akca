package modules

import (
	"context"
	"encoding/json"
	"net/http"
	"net/url"
	"path"
	"sort"
	"strconv"
	"strings"

	"github.com/akha-security/akca/engine/internal/config"
	"github.com/akha-security/akca/engine/internal/scope"
	"github.com/akha-security/akca/engine/internal/verification"
)

const (
	maxAuthMatrixEndpoints   = 20
	maxAutoCandidatesPerCall = 6
	maxAutoBFLAPairs         = 3
)

type resolvedRole struct {
	Role config.RoleProfile
	Auth config.AuthProfile
}

// OwnedResourceID represents an identifier empirically observed exclusively in
// one authenticated identity's API responses (and never in other roles or
// anonymous responses).
type OwnedResourceID struct {
	KeyName        string
	Value          string
	ResourceHint   string
	SourceEndpoint string
	IsTenantScope  bool
}

// PrivilegePair represents an ordered high -> low privilege boundary, either
// inferred from role labels or empirically from access-control asymmetry.
type PrivilegePair struct {
	High   resolvedRole
	Low    resolvedRole
	Reason string
}

// AuthMatrix holds the policy-free cross-identity ownership, tenant, and
// privilege map built deterministically from configured authentication profiles.
type AuthMatrix struct {
	Roles           []resolvedRole
	ExclusiveIDs    map[string][]OwnedResourceID // keyed by Auth.ID
	IdentityTenants map[string]string            // keyed by Auth.ID
	PrivilegePairs  []PrivilegePair
	Built           bool
	ProbedEndpoints int
}

func (m *AuthMatrix) HasExclusiveIDs() bool {
	if m == nil {
		return false
	}
	for _, ids := range m.ExclusiveIDs {
		if len(ids) > 0 {
			return true
		}
	}
	return false
}

func (m *AuthMatrix) HasDistinctTenants() bool {
	if m == nil || len(m.IdentityTenants) < 2 {
		return false
	}
	seen := map[string]struct{}{}
	for _, t := range m.IdentityTenants {
		if t != "" {
			seen[t] = struct{}{}
		}
	}
	return len(seen) >= 2
}

func (m *AuthMatrix) HasPrivilegePairs() bool {
	return m != nil && len(m.PrivilegePairs) > 0
}

func (r *Runner) effectiveRoleProfiles() []resolvedRole {
	var out []resolvedRole
	seenAuth := map[string]struct{}{}
	for _, role := range r.cfg.RoleProfiles {
		auth, ok := r.resolveAuthProfile(role.AuthProfileID)
		if !ok || auth.ID == "" {
			continue
		}
		if _, dup := seenAuth[auth.ID]; dup {
			continue
		}
		seenAuth[auth.ID] = struct{}{}
		if strings.TrimSpace(role.Name) == "" {
			role.Name = firstNonEmptyStr(auth.Name, auth.ID, role.ID)
		}
		out = append(out, resolvedRole{Role: role, Auth: auth})
	}
	if len(out) >= 2 {
		return out
	}
	// Synthesize role entries directly from AuthProfiles when RoleProfiles are omitted.
	if len(r.cfg.AuthProfiles) >= 2 {
		out = nil
		seenAuth = map[string]struct{}{}
		for _, p := range r.cfg.AuthProfiles {
			if p.ID == "" {
				continue
			}
			if _, dup := seenAuth[p.ID]; dup {
				continue
			}
			seenAuth[p.ID] = struct{}{}
			role := config.RoleProfile{
				ID:            p.ID,
				Name:          firstNonEmptyStr(p.Name, p.ID),
				AuthProfileID: p.ID,
			}
			out = append(out, resolvedRole{Role: role, Auth: p})
		}
	}
	return out
}

// PrepareAuthMatrix probes a bounded set of read-only GET endpoints across all
// configured authentication profiles plus anonymous access to deterministically
// infer exclusive object ownership, tenant boundaries, and privilege dominance
// without requiring manual policy declarations.
func (r *Runner) PrepareAuthMatrix(ctx context.Context, targets []ScanTarget) *AuthMatrix {
	r.authMatrixMu.Lock()
	defer r.authMatrixMu.Unlock()
	if r.authMatrix != nil {
		return r.authMatrix
	}
	roles := r.effectiveRoleProfiles()
	if len(roles) < 2 {
		return nil
	}
	profClient, profOK := r.client.(profiledHTTPDoer)
	anonClient, anonOK := r.client.(sessionlessHTTPDoer)
	if !profOK || !anonOK {
		return nil
	}

	matrix := &AuthMatrix{
		Roles:           roles,
		ExclusiveIDs:    map[string][]OwnedResourceID{},
		IdentityTenants: map[string]string{},
		Built:           true,
	}

	endpoints := selectAuthMatrixEndpoints(targets, r.scope, maxAuthMatrixEndpoints)
	if len(endpoints) == 0 {
		r.authMatrix = matrix
		return matrix
	}

	type idObservation struct {
		owners map[string]OwnedResourceID // authID -> meta
		inAnon bool
	}
	observedIDs := map[string]*idObservation{}

	// Per-endpoint access outcomes for empirical privilege dominance inference.
	type epAccess struct {
		allowed map[string]bool
		denied  map[string]bool
		priv    bool
	}
	var accessLog []epAccess

	for _, epURL := range endpoints {
		if ctx.Err() != nil {
			break
		}
		matrix.ProbedEndpoints++
		acc := epAccess{
			allowed: map[string]bool{},
			denied:  map[string]bool{},
		}
		hint := inferResourceHintFromURL(epURL)

		// Anonymous control probe first.
		anonRR, anonErr := anonClient.DoWithoutSession(ctx, http.MethodGet, epURL, nil, nil)
		if anonErr == nil && successfulResourceResponse(anonRR.Response) {
			for _, rec := range extractJSONResourceIDs(anonRR.Response.Body, epURL, hint) {
				obs := observedIDs[rec.Value]
				if obs == nil {
					obs = &idObservation{owners: map[string]OwnedResourceID{}}
					observedIDs[rec.Value] = obs
				}
				obs.inAnon = true
			}
		}

		for _, rrRole := range roles {
			if ctx.Err() != nil {
				break
			}
			rr, err := profClient.DoWithAuthProfile(ctx, http.MethodGet, epURL, nil, nil, rrRole.Auth)
			if err != nil {
				continue
			}
			status := rr.Response.StatusCode
			bodyLower := strings.ToLower(rr.Response.Body)
			switch {
			case successfulResourceResponse(rr.Response):
				acc.allowed[rrRole.Auth.ID] = true
				if privateAuthResourceEvidence(rr.Response.Body) || privateObjectRecordSignal(bodyLower) {
					acc.priv = true
				}
				for _, rec := range extractJSONResourceIDs(rr.Response.Body, epURL, hint) {
					obs := observedIDs[rec.Value]
					if obs == nil {
						obs = &idObservation{owners: map[string]OwnedResourceID{}}
						observedIDs[rec.Value] = obs
					}
					if prev, exists := obs.owners[rrRole.Auth.ID]; !exists || (!prev.IsTenantScope && rec.IsTenantScope) {
						obs.owners[rrRole.Auth.ID] = rec
					}
				}
			case status == http.StatusUnauthorized || status == http.StatusForbidden || authDeniedBody(bodyLower):
				acc.denied[rrRole.Auth.ID] = true
			}
		}
		accessLog = append(accessLog, acc)
	}

	// 1. Strict identity exclusivity: values seen in EXACTLY ONE identity and NEVER in anonymous.
	for _, obs := range observedIDs {
		if obs.inAnon || len(obs.owners) != 1 {
			continue
		}
		for authID, rec := range obs.owners {
			matrix.ExclusiveIDs[authID] = append(matrix.ExclusiveIDs[authID], rec)
		}
	}
	for authID := range matrix.ExclusiveIDs {
		sort.Slice(matrix.ExclusiveIDs[authID], func(i, j int) bool {
			a, b := matrix.ExclusiveIDs[authID][i], matrix.ExclusiveIDs[authID][j]
			if a.IsTenantScope != b.IsTenantScope {
				return a.IsTenantScope
			}
			return a.Value < b.Value
		})
	}

	// 2. Identity tenants: distinct exclusive tenant-scoped values across >= 2 identities.
	tenantValues := map[string]string{}
	distinctTenants := map[string]struct{}{}
	for authID, recs := range matrix.ExclusiveIDs {
		for _, rec := range recs {
			if rec.IsTenantScope && rec.Value != "" {
				tenantValues[authID] = rec.Value
				distinctTenants[rec.Value] = struct{}{}
				break
			}
		}
	}
	if len(distinctTenants) >= 2 {
		matrix.IdentityTenants = tenantValues
	}

	// 3. Privilege dominance pairs (named labels + empirical access asymmetry).
	seenPairs := map[string]struct{}{}
	addPair := func(high, low resolvedRole, reason string) {
		if high.Auth.ID == "" || low.Auth.ID == "" || high.Auth.ID == low.Auth.ID {
			return
		}
		key := high.Auth.ID + "->" + low.Auth.ID
		if _, dup := seenPairs[key]; dup {
			return
		}
		seenPairs[key] = struct{}{}
		matrix.PrivilegePairs = append(matrix.PrivilegePairs, PrivilegePair{High: high, Low: low, Reason: reason})
	}
	for _, high := range roles {
		if !isPrivilegedRoleLabel(high) {
			continue
		}
		for _, low := range roles {
			if high.Auth.ID == low.Auth.ID || isPrivilegedRoleLabel(low) {
				continue
			}
			addPair(high, low, "role_label_hierarchy")
		}
	}
	for _, a := range roles {
		for _, b := range roles {
			if a.Auth.ID == b.Auth.ID {
				continue
			}
			aStrictlyHigher := false
			bEverHigher := false
			for _, acc := range accessLog {
				if acc.allowed[a.Auth.ID] && acc.denied[b.Auth.ID] && acc.priv {
					aStrictlyHigher = true
				}
				if acc.allowed[b.Auth.ID] && acc.denied[a.Auth.ID] {
					bEverHigher = true
					break
				}
			}
			if aStrictlyHigher && !bEverHigher {
				addPair(a, b, "empirical_access_dominance")
			}
		}
	}

	r.authMatrix = matrix
	if r.emit != nil {
		exclusiveTotal := 0
		for _, ids := range matrix.ExclusiveIDs {
			exclusiveTotal += len(ids)
		}
		_ = r.emit("auth_matrix_built", "Automatic multi-role authorization matrix built", map[string]interface{}{
			"roles":             len(matrix.Roles),
			"probed_endpoints":  matrix.ProbedEndpoints,
			"exclusive_ids":     exclusiveTotal,
			"tenant_identities": len(matrix.IdentityTenants),
			"privilege_pairs":   len(matrix.PrivilegePairs),
		})
	}
	return matrix
}

// AuthMatrixTargets appends concrete path-template/owned-ID ScanTargets for
// discovered GET endpoints so policy-free IDOR and tenant isolation can probe
// them even when no query parameter was discovered.
func (r *Runner) AuthMatrixTargets(targets []ScanTarget) []ScanTarget {
	r.authMatrixMu.Lock()
	m := r.authMatrix
	r.authMatrixMu.Unlock()
	if m == nil || !m.HasExclusiveIDs() {
		return targets
	}
	allExclusive := map[string]struct{}{}
	for _, recs := range m.ExclusiveIDs {
		for _, rec := range recs {
			allExclusive[rec.Value] = struct{}{}
		}
	}

	seen := make(map[string]struct{}, len(targets))
	for _, t := range targets {
		seen[strings.ToUpper(t.Method)+"|"+t.EndpointURL+"|"+t.Parameter] = struct{}{}
	}
	out := make([]ScanTarget, len(targets))
	copy(out, targets)
	for _, t := range targets {
		method := strings.ToUpper(strings.TrimSpace(t.Method))
		if method == "" {
			method = http.MethodGet
		}
		if method != http.MethodGet && method != http.MethodHead {
			continue
		}
		paramName, ok := detectPathIDParam(t.EndpointURL, allExclusive)
		if !ok {
			continue
		}
		key := method + "|" + t.EndpointURL + "|" + paramName
		if _, dup := seen[key]; dup {
			continue
		}
		seen[key] = struct{}{}
		extra := t
		extra.Method = method
		extra.Parameter = paramName
		extra.Location = "path"
		out = append(out, extra)
	}
	return out
}

type ownedCandidate struct {
	owner    resolvedRole
	foreign  resolvedRole
	resource OwnedResourceID
}

func ownedCandidatesForTarget(m *AuthMatrix, target ScanTarget, tenantOnly bool) []ownedCandidate {
	if m == nil || len(m.Roles) < 2 {
		return nil
	}
	targetHint := inferResourceHintFromURL(target.EndpointURL)
	paramLower := strings.ToLower(strings.TrimSpace(target.Parameter))
	wantTenant := tenantOnly || isTenantScopedKey(paramLower) || strings.Contains(strings.ToLower(target.EndpointURL), "/tenant") || strings.Contains(strings.ToLower(target.EndpointURL), "/org")

	type scoredCandidate struct {
		cand  ownedCandidate
		score int
	}
	var scored []scoredCandidate
	for _, owner := range m.Roles {
		recs := m.ExclusiveIDs[owner.Auth.ID]
		if len(recs) == 0 {
			continue
		}
		for _, foreign := range m.Roles {
			if foreign.Auth.ID == owner.Auth.ID {
				continue
			}
			if tenantOnly {
				tOwner := m.IdentityTenants[owner.Auth.ID]
				tForeign := m.IdentityTenants[foreign.Auth.ID]
				if tOwner == "" || tForeign == "" || tOwner == tForeign {
					continue
				}
			}
			for _, rec := range recs {
				if tenantOnly && !rec.IsTenantScope && rec.ResourceHint != targetHint {
					// Still allow exclusive resources owned by a distinct tenant when targeting that tenant's endpoint.
				}
				score := 0
				if wantTenant && rec.IsTenantScope {
					score += 4
				}
				if targetHint != "" && rec.ResourceHint == targetHint {
					score += 3
				}
				if paramLower != "" && strings.EqualFold(rec.KeyName, paramLower) {
					score += 4
				} else if paramLower != "" && strings.HasPrefix(paramLower, rec.ResourceHint) && rec.ResourceHint != "" {
					score += 2
				}
				if strings.Contains(target.EndpointURL, "/"+rec.Value) {
					score += 5
				}
				if score == 0 && tenantOnly {
					continue
				}
				scored = append(scored, scoredCandidate{
					cand:  ownedCandidate{owner: owner, foreign: foreign, resource: rec},
					score: score,
				})
			}
		}
	}
	sort.Slice(scored, func(i, j int) bool {
		if scored[i].score != scored[j].score {
			return scored[i].score > scored[j].score
		}
		if scored[i].cand.owner.Auth.ID != scored[j].cand.owner.Auth.ID {
			return scored[i].cand.owner.Auth.ID < scored[j].cand.owner.Auth.ID
		}
		return scored[i].cand.resource.Value < scored[j].cand.resource.Value
	})
	limit := min(len(scored), maxAutoCandidatesPerCall)
	out := make([]ownedCandidate, 0, limit)
	seen := map[string]struct{}{}
	for _, s := range scored {
		key := s.cand.owner.Auth.ID + "|" + s.cand.foreign.Auth.ID + "|" + s.cand.resource.Value
		if _, dup := seen[key]; dup {
			continue
		}
		seen[key] = struct{}{}
		out = append(out, s.cand)
		if len(out) >= limit {
			break
		}
	}
	return out
}

func (r *Runner) runAutoMultiRoleIDOR(ctx context.Context, target ScanTarget) []ModuleFinding {
	if r.authMatrix == nil || !r.authMatrix.HasExclusiveIDs() {
		return nil
	}
	return r.runAutoOwnershipProof(ctx, target, "idor", "auto_idor", false)
}

func (r *Runner) runAutoTenantIsolation(ctx context.Context, target ScanTarget) []ModuleFinding {
	if r.authMatrix == nil || !r.authMatrix.HasDistinctTenants() {
		return nil
	}
	return r.runAutoOwnershipProof(ctx, target, "tenant_isolation", "auto_tenant_isolation", true)
}

func (r *Runner) runAutoOwnershipProof(ctx context.Context, target ScanTarget, moduleName, dedupeKey string, tenantOnly bool) []ModuleFinding {
	method := strings.ToUpper(strings.TrimSpace(target.Method))
	if method == "" {
		method = http.MethodGet
	}
	if method != http.MethodGet && method != http.MethodHead {
		return nil
	}
	profClient, profOK := r.client.(profiledHTTPDoer)
	anonClient, anonOK := r.client.(sessionlessHTTPDoer)
	if !profOK || !anonOK {
		return nil
	}
	if !r.endpointModuleOnce(dedupeKey, target) {
		return nil
	}
	candidates := ownedCandidatesForTarget(r.authMatrix, target, tenantOnly)
	if len(candidates) == 0 {
		return nil
	}

	for _, cand := range candidates {
		if ctx.Err() != nil {
			break
		}
		probeURL, ok := buildOwnedResourceURL(target, cand.resource.Value)
		if !ok || (r.scope != nil && !r.scope.IsInScope(probeURL)) {
			continue
		}
		owner1, err := profClient.DoWithAuthProfile(ctx, method, probeURL, nil, nil, cand.owner.Auth)
		if err != nil || !successfulResourceResponse(owner1.Response) {
			continue
		}
		bodyLower := strings.ToLower(owner1.Response.Body)
		if !privateAuthResourceEvidence(owner1.Response.Body) && !privateObjectRecordSignal(bodyLower) {
			continue
		}
		foreign1, err := profClient.DoWithAuthProfile(ctx, method, probeURL, nil, nil, cand.foreign.Auth)
		if err != nil || !successfulResourceResponse(foreign1.Response) ||
			!sameResourceFingerprint(owner1.Response.Body, foreign1.Response.Body) {
			continue
		}
		anon, err := anonClient.DoWithoutSession(ctx, method, probeURL, nil, nil)
		if err != nil || anonymousExposesSameResource(anon.Response, owner1.Response) {
			continue
		}
		owner2, err := profClient.DoWithAuthProfile(ctx, method, probeURL, nil, nil, cand.owner.Auth)
		if err != nil || !sameResourceFingerprint(owner1.Response.Body, owner2.Response.Body) {
			continue
		}
		foreign2, err := profClient.DoWithAuthProfile(ctx, method, probeURL, nil, nil, cand.foreign.Auth)
		if err != nil || !sameResourceFingerprint(owner1.Response.Body, foreign2.Response.Body) {
			continue
		}
		negVal := "akca-nonexistent-" + randomProbeToken()
		negURL, negOK := buildOwnedResourceURL(target, negVal)
		if !negOK || (r.scope != nil && !r.scope.IsInScope(negURL)) {
			continue
		}
		neg, err := profClient.DoWithAuthProfile(ctx, method, negURL, nil, nil, cand.foreign.Auth)
		if err != nil || (neg.Response.StatusCode == http.StatusOK &&
			sameResourceFingerprint(neg.Response.Body, owner1.Response.Body)) {
			continue
		}

		signal := "foreign_object_access"
		if tenantOnly {
			signal = "cross_tenant_access_confirmed"
		}
		proofTarget := target
		if proofTarget.Parameter == "" {
			proofTarget.Parameter = cand.resource.KeyName
		}
		payload := defaultPayload(moduleName, signal, cand.resource.Value, signal)
		payload.SelectionReason = "auto_matrix_exclusive_ownership"
		finding := r.verifyAndBuildWithCandidate(ctx, moduleName, proofTarget, payload, anon, foreign1,
			signal, false, false, "", "", func(c *verification.Candidate) {
				c.RequestedProofType = verification.ProofIdentityBoundary
				c.NegativeControlSet = true
				c.NegativeControlOK = true
				c.TypedReplayHits = []bool{true, true}
				c.Observations = append(c.Observations,
					r.identityObservation(moduleName, proofTarget, verification.RoleIdentityA, 1, cand.owner.Auth.ID, owner1),
					r.identityObservation(moduleName, proofTarget, verification.RoleIdentityA, 2, cand.owner.Auth.ID, owner2),
					r.identityObservation(moduleName, proofTarget, verification.RoleIdentityB, 1, cand.foreign.Auth.ID, foreign1),
					r.identityObservation(moduleName, proofTarget, verification.RoleIdentityB, 2, cand.foreign.Auth.ID, foreign2),
					r.identityObservation(moduleName, proofTarget, verification.RoleAnonymousControl, 1, "anonymous", anon),
					r.identityObservation(moduleName, proofTarget, verification.RoleNegativeControl, 1, cand.foreign.Auth.ID, neg),
				)
			})
		if finding == nil {
			continue
		}
		if tenantOnly {
			finding.Title = "Cross-tenant isolation breach (Auto-Matrix): " + cand.foreign.Role.Name + " accessed " + cand.owner.Role.Name + " tenant resource"
			finding.Description = "Automatic multi-role authorization matrix identified an exclusive resource belonging to " + cand.owner.Role.Name +
				" (tenant " + r.authMatrix.IdentityTenants[cand.owner.Auth.ID] + "). Independent replays proved " + cand.foreign.Role.Name +
				" (tenant " + r.authMatrix.IdentityTenants[cand.foreign.Auth.ID] + ") retrieved the exact same private resource while anonymous and nonexistent-ID controls were denied."
			finding.Severity = "Critical"
		} else {
			finding.Title = "IDOR/BOLA (Auto-Matrix): " + cand.foreign.Role.Name + " accessed " + cand.owner.Role.Name + " exclusive resource"
			finding.Description = "Automatic multi-role authorization matrix harvested an identifier exclusively owned by " + cand.owner.Role.Name +
				" and confirmed across independent replays that " + cand.foreign.Role.Name + " retrieved the exact same private resource while anonymous and nonexistent-ID controls were denied."
			finding.Severity = "high"
		}
		var out []ModuleFinding
		r.recordFinding(ctx, &out, finding, moduleName, signal)
		return out
	}
	return nil
}

func (r *Runner) resolvePrivilegePairs() []PrivilegePair {
	if r.authMatrix != nil && len(r.authMatrix.PrivilegePairs) > 0 {
		return r.authMatrix.PrivilegePairs
	}
	roles := r.effectiveRoleProfiles()
	var out []PrivilegePair
	for _, high := range roles {
		if !isPrivilegedRoleLabel(high) {
			continue
		}
		for _, low := range roles {
			if high.Auth.ID == low.Auth.ID || isPrivilegedRoleLabel(low) {
				continue
			}
			out = append(out, PrivilegePair{High: high, Low: low, Reason: "role_label_hierarchy"})
		}
	}
	return out
}

func isPrivilegedRoleLabel(rr resolvedRole) bool {
	label := strings.ToLower(rr.Role.ID + " " + rr.Role.Name + " " + rr.Auth.ID + " " + rr.Auth.Name)
	for _, kw := range []string{"admin", "superadmin", "superuser", "privileged", "high", "owner", "manager", "staff", "moderator", "operator", "root"} {
		if strings.Contains(label, kw) {
			return true
		}
	}
	return false
}

// adminCollectionEvidence checks whether a JSON response on a non-/admin route
// contains clear administrative collection markers.
func adminCollectionEvidence(body string) bool {
	trimmed := strings.TrimSpace(body)
	if trimmed == "" || (!strings.HasPrefix(trimmed, "{") && !strings.HasPrefix(trimmed, "[")) {
		return false
	}
	var doc interface{}
	if json.Unmarshal([]byte(trimmed), &doc) != nil {
		return false
	}
	return hasAdminCollectionValue(doc, 0)
}

func hasAdminCollectionValue(v interface{}, depth int) bool {
	if depth > 4 || v == nil {
		return false
	}
	switch val := v.(type) {
	case map[string]interface{}:
		for k, child := range val {
			lk := strings.ToLower(k)
			switch lk {
			case "permissions", "audit_logs", "audit_log", "api_keys", "all_users",
				"tenants", "organizations", "system_config", "role_bindings":
				return true
			}
			if hasAdminCollectionValue(child, depth+1) {
				return true
			}
		}
	case []interface{}:
		if len(val) >= 2 {
			userRecords := 0
			for _, elem := range val {
				obj, ok := elem.(map[string]interface{})
				if !ok {
					continue
				}
				hasEmail := false
				hasIDOrRole := false
				for k := range obj {
					lk := strings.ToLower(k)
					if lk == "email" || lk == "user_email" {
						hasEmail = true
					}
					if lk == "role" || lk == "id" || lk == "user_id" {
						hasIDOrRole = true
					}
				}
				if hasEmail && hasIDOrRole {
					userRecords++
				}
			}
			if userRecords >= 2 {
				return true
			}
		}
		for _, elem := range val {
			if hasAdminCollectionValue(elem, depth+1) {
				return true
			}
		}
	}
	return false
}

func selectAuthMatrixEndpoints(targets []ScanTarget, sc *scope.Engine, limit int) []string {
	type candidate struct {
		url   string
		score int
	}
	seen := map[string]struct{}{}
	var cands []candidate
	for _, t := range targets {
		raw := strings.TrimSpace(t.EndpointURL)
		if raw == "" || strings.ContainsAny(raw, "{}") || (sc != nil && !sc.IsInScope(raw)) {
			continue
		}
		method := strings.ToUpper(strings.TrimSpace(t.Method))
		if method != "" && method != http.MethodGet && method != http.MethodHead {
			continue
		}
		u, err := url.Parse(raw)
		if err != nil || u.Scheme == "" || u.Host == "" {
			continue
		}
		clean := u.Scheme + "://" + u.Host + u.Path
		if _, dup := seen[clean]; dup {
			continue
		}
		lowerPath := strings.ToLower(u.Path)
		if isPublicAuthExclusionPath(clean) || strings.Contains(lowerPath, "logout") || strings.Contains(lowerPath, "signout") {
			continue
		}
		switch strings.ToLower(path.Ext(lowerPath)) {
		case ".js", ".mjs", ".css", ".png", ".jpg", ".jpeg", ".gif", ".svg", ".ico", ".woff", ".woff2", ".pdf", ".zip":
			continue
		}
		seen[clean] = struct{}{}
		score := scoreAuthMatrixEndpoint(lowerPath)
		if score > 0 {
			cands = append(cands, candidate{url: clean, score: score})
		}
	}
	sort.Slice(cands, func(i, j int) bool {
		if cands[i].score != cands[j].score {
			return cands[i].score > cands[j].score
		}
		return cands[i].url < cands[j].url
	})
	if len(cands) > limit {
		cands = cands[:limit]
	}
	out := make([]string, len(cands))
	for i, c := range cands {
		out[i] = c.url
	}
	return out
}

func scoreAuthMatrixEndpoint(lowerPath string) int {
	score := 0
	for _, kw := range []string{"/me", "/profile", "/account", "/whoami", "/session"} {
		if strings.Contains(lowerPath, kw) {
			score = max(score, 100)
		}
	}
	for _, kw := range []string{"/admin", "/audit", "/roles", "/permissions", "/manage", "/internal", "/staff", "/system", "/settings", "/console"} {
		if strings.Contains(lowerPath, kw) {
			score = max(score, 90)
		}
	}
	for _, kw := range []string{"/orders", "/invoices", "/users", "/documents", "/projects", "/tenants", "/orgs", "/organizations", "/customers", "/accounts", "/tickets", "/reports", "/workspaces", "/members"} {
		if strings.Contains(lowerPath, kw) {
			score = max(score, 80)
		}
	}
	if strings.Contains(lowerPath, "/api/") && score == 0 {
		score = 50
	}
	return score
}

func extractJSONResourceIDs(body, sourceURL, resourceHint string) []OwnedResourceID {
	trimmed := strings.TrimSpace(body)
	if trimmed == "" || (!strings.HasPrefix(trimmed, "{") && !strings.HasPrefix(trimmed, "[")) {
		return nil
	}
	var doc interface{}
	if json.Unmarshal([]byte(trimmed), &doc) != nil {
		return nil
	}
	var out []OwnedResourceID
	seen := map[string]struct{}{}
	walkJSONResourceIDs(doc, 0, sourceURL, resourceHint, seen, &out)
	return out
}

func walkJSONResourceIDs(v interface{}, depth int, sourceURL, resourceHint string, seen map[string]struct{}, out *[]OwnedResourceID) {
	if depth > 4 || v == nil || len(*out) >= 40 {
		return
	}
	switch val := v.(type) {
	case map[string]interface{}:
		for k, child := range val {
			lk := strings.ToLower(k)
			if isHarvestableIDKey(lk) {
				if strVal, ok := scalarIDString(child); ok && !isTrivialIDValue(strVal) {
					key := lk + "|" + strVal
					if _, dup := seen[key]; !dup {
						seen[key] = struct{}{}
						*out = append(*out, OwnedResourceID{
							KeyName:        k,
							Value:          strVal,
							ResourceHint:   resourceHint,
							SourceEndpoint: sourceURL,
							IsTenantScope:  isTenantScopedKey(lk),
						})
					}
				}
			}
			walkJSONResourceIDs(child, depth+1, sourceURL, resourceHint, seen, out)
		}
	case []interface{}:
		for i, elem := range val {
			if i >= 15 {
				break
			}
			walkJSONResourceIDs(elem, depth+1, sourceURL, resourceHint, seen, out)
		}
	}
}

func isHarvestableIDKey(lowerKey string) bool {
	switch lowerKey {
	case "id", "uuid", "slug", "order_number", "invoice_number", "account_number",
		"tenant_id", "org_id", "organization_id", "workspace_id", "company_id",
		"project_id", "team_id", "user_id", "owner_id", "account_id", "customer_id":
		return true
	}
	return strings.HasSuffix(lowerKey, "_id")
}

func isTenantScopedKey(lowerKey string) bool {
	switch lowerKey {
	case "tenant_id", "tenantid", "org_id", "orgid", "organization_id", "organizationid",
		"workspace_id", "workspaceid", "company_id", "companyid":
		return true
	}
	return false
}

func scalarIDString(v interface{}) (string, bool) {
	switch val := v.(type) {
	case string:
		s := strings.TrimSpace(val)
		if s == "" || len(s) > 128 || strings.ContainsAny(s, " \t\r\n/") {
			return "", false
		}
		return s, true
	case float64:
		if val == float64(int64(val)) {
			return strconv.FormatInt(int64(val), 10), true
		}
		return "", false
	}
	return "", false
}

func isTrivialIDValue(val string) bool {
	switch strings.ToLower(strings.TrimSpace(val)) {
	case "", "0", "1", "true", "false", "null", "none", "default", "all", "me", "self", "admin", "user":
		return true
	}
	return len(val) < 2
}

func inferResourceHintFromURL(rawURL string) string {
	u, err := url.Parse(rawURL)
	if err != nil {
		return ""
	}
	parts := strings.Split(strings.Trim(u.Path, "/"), "/")
	for i := len(parts) - 1; i >= 0; i-- {
		seg := strings.ToLower(parts[i])
		if seg == "" || seg == "api" || (len(seg) == 2 && seg[0] == 'v') || strings.HasPrefix(seg, "{") {
			continue
		}
		if _, err := strconv.Atoi(seg); err == nil {
			continue
		}
		return strings.TrimSuffix(seg, "s")
	}
	return ""
}

func detectPathIDParam(rawURL string, exclusiveValues map[string]struct{}) (string, bool) {
	u, err := url.Parse(rawURL)
	if err != nil {
		return "", false
	}
	for _, seg := range strings.Split(strings.Trim(u.Path, "/"), "/") {
		if len(seg) > 2 && seg[0] == '{' && seg[len(seg)-1] == '}' {
			return seg[1 : len(seg)-1], true
		}
		if _, ok := exclusiveValues[seg]; ok {
			return "id", true
		}
	}
	return "", false
}

func buildOwnedResourceURL(target ScanTarget, value string) (string, bool) {
	u, err := url.Parse(target.EndpointURL)
	if err != nil || u.Scheme == "" || u.Host == "" {
		return "", false
	}
	// 1. Path template replacement: /api/orders/{id}
	if strings.Contains(u.Path, "{") && strings.Contains(u.Path, "}") {
		parts := strings.Split(u.Path, "/")
		replaced := false
		for i, seg := range parts {
			if len(seg) > 2 && seg[0] == '{' && seg[len(seg)-1] == '}' {
				if target.Parameter == "" || strings.EqualFold(seg[1:len(seg)-1], target.Parameter) || !replaced {
					parts[i] = value
					replaced = true
				}
			}
		}
		if replaced {
			u.Path = strings.Join(parts, "/")
			return u.String(), true
		}
	}
	// 2. Concrete path ID replacement when Location == "path" or URL already contains an exclusive ID.
	if target.Location == "path" {
		parts := strings.Split(u.Path, "/")
		for i := len(parts) - 1; i >= 0; i-- {
			seg := parts[i]
			if seg == "" || strings.EqualFold(seg, "api") || (len(seg) == 2 && seg[0] == 'v') {
				continue
			}
			parts[i] = value
			u.Path = strings.Join(parts, "/")
			return u.String(), true
		}
	}
	// 3. Query parameter injection / replacement.
	if target.Parameter != "" {
		q := u.Query()
		q.Set(target.Parameter, value)
		u.RawQuery = q.Encode()
		return u.String(), true
	}
	return "", false
}

func firstNonEmptyStr(vals ...string) string {
	for _, v := range vals {
		if strings.TrimSpace(v) != "" {
			return v
		}
	}
	return ""
}
