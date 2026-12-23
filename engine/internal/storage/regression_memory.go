package storage

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/url"
	"regexp"
	"sort"
	"strings"
)

var (
	regDigitsRE = regexp.MustCompile(`^\d+$`)
	regUUIDRE   = regexp.MustCompile(`(?i)^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)
	regHexRE    = regexp.MustCompile(`(?i)^[0-9a-f]{16,}$`)
	regDateRE   = regexp.MustCompile(`^\d{4}-\d{2}-\d{2}$`)
)

type RegressionFindingRef struct {
	Title            string `json:"title"`
	VulnClass        string `json:"vuln_class"`
	Severity         string `json:"severity"`
	Confidence       string `json:"confidence"`
	EndpointURL      string `json:"endpoint_url"`
	Parameter        string `json:"parameter,omitempty"`
	PreviousSeverity string `json:"previous_severity,omitempty"`
}

type ScanRegression struct {
	PreviousScanID     string                 `json:"previous_scan_id"`
	CurrentScanID      string                 `json:"current_scan_id"`
	NewFindings        []RegressionFindingRef `json:"new_findings,omitempty"`
	ResolvedFindings   []RegressionFindingRef `json:"resolved_findings,omitempty"`
	PersistingFindings []RegressionFindingRef `json:"persisting_findings,omitempty"`
	ChangedFindings    []RegressionFindingRef `json:"changed_findings,omitempty"`
	NewCount           int                    `json:"new_count"`
	ResolvedCount      int                    `json:"resolved_count"`
	PersistingCount    int                    `json:"persisting_count"`
	ChangedCount       int                    `json:"changed_count"`
}

// CanonicalFindingFingerprint produces a deterministic cross-scan identity for
// a finding independent of dynamic numeric/UUID/date path values and query values.
func CanonicalFindingFingerprint(vulnClass, endpointURL, parameter string) string {
	normURL := normalizeCanonicalEndpoint(endpointURL)
	raw := strings.ToLower(strings.TrimSpace(vulnClass)) + "|" +
		normURL + "|" +
		strings.ToLower(strings.TrimSpace(parameter))
	sum := sha256.Sum256([]byte(raw))
	return hex.EncodeToString(sum[:12])
}

func normalizeCanonicalEndpoint(rawURL string) string {
	u, err := url.Parse(strings.TrimSpace(rawURL))
	if err != nil || u.Scheme == "" || u.Host == "" {
		return strings.ToLower(strings.TrimSpace(rawURL))
	}
	u.Scheme = strings.ToLower(u.Scheme)
	u.Host = strings.ToLower(u.Host)
	u.Fragment = ""
	segs := strings.Split(u.Path, "/")
	for i, seg := range segs {
		switch {
		case seg == "":
		case regDigitsRE.MatchString(seg):
			segs[i] = "{id}"
		case regUUIDRE.MatchString(seg):
			segs[i] = "{uuid}"
		case regHexRE.MatchString(seg):
			segs[i] = "{hex}"
		case regDateRE.MatchString(seg):
			segs[i] = "{date}"
		}
	}
	base := u.Scheme + "://" + u.Host + strings.Join(segs, "/")
	if u.RawQuery == "" {
		return base
	}
	q := u.Query()
	if len(q) == 0 {
		return base
	}
	keys := make([]string, 0, len(q))
	for k := range q {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return base + "?" + strings.Join(keys, "&")
}

func (db *DB) scanTargetHosts(scanID string) map[string]struct{} {
	hosts := make(map[string]struct{})
	add := func(raw string) {
		if u, err := url.Parse(strings.TrimSpace(raw)); err == nil && u.Host != "" {
			hosts[strings.ToLower(u.Host)] = struct{}{}
		}
	}
	var cfgJSON string
	if err := db.conn.QueryRow(`SELECT COALESCE(config_json,'') FROM scans WHERE id = ?`, scanID).Scan(&cfgJSON); err == nil && cfgJSON != "" {
		var cfg struct {
			Targets []string `json:"targets"`
		}
		if json.Unmarshal([]byte(cfgJSON), &cfg) == nil {
			for _, t := range cfg.Targets {
				add(t)
			}
		}
	}
	if len(hosts) == 0 {
		if rows, err := db.conn.Query(`SELECT DISTINCT url FROM endpoints WHERE scan_id = ? LIMIT 50`, scanID); err == nil {
			for rows.Next() {
				var u string
				if rows.Scan(&u) == nil {
					add(u)
				}
			}
			rows.Close()
		}
	}
	if len(hosts) == 0 {
		if rows, err := db.conn.Query(`SELECT DISTINCT COALESCE(endpoint_url,'') FROM findings WHERE scan_id = ? LIMIT 50`, scanID); err == nil {
			for rows.Next() {
				var u string
				if rows.Scan(&u) == nil {
					add(u)
				}
			}
			rows.Close()
		}
	}
	return hosts
}

// FindPreviousScanForTarget returns the most recent earlier scan sharing at
// least one target host with currScanID.
func (db *DB) FindPreviousScanForTarget(currScanID string) (string, error) {
	currHosts := db.scanTargetHosts(currScanID)
	if len(currHosts) == 0 {
		return "", nil
	}
	rows, err := db.conn.Query(`SELECT id FROM scans WHERE id != ? ORDER BY created_at DESC, rowid DESC LIMIT 50`, currScanID)
	if err != nil {
		return "", err
	}
	var candidates []string
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			rows.Close()
			return "", err
		}
		candidates = append(candidates, id)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return "", err
	}
	for _, candID := range candidates {
		prevHosts := db.scanTargetHosts(candID)
		for h := range currHosts {
			if _, ok := prevHosts[h]; ok {
				return candID, nil
			}
		}
	}
	return "", nil
}

// ComputeScanRegression compares currScanID findings against the most recent
// prior scan for the same target host using canonical finding fingerprints.
func (db *DB) ComputeScanRegression(currScanID string) (*ScanRegression, error) {
	prevScanID, err := db.FindPreviousScanForTarget(currScanID)
	if err != nil || prevScanID == "" {
		return nil, err
	}
	prevMap, err := db.regressionFindingsByFingerprint(prevScanID)
	if err != nil {
		return nil, err
	}
	currMap, err := db.regressionFindingsByFingerprint(currScanID)
	if err != nil {
		return nil, err
	}

	reg := &ScanRegression{
		PreviousScanID: prevScanID,
		CurrentScanID:  currScanID,
	}
	for fp, cur := range currMap {
		prev, exists := prevMap[fp]
		if !exists {
			reg.NewFindings = append(reg.NewFindings, cur)
			continue
		}
		if !strings.EqualFold(prev.Severity, cur.Severity) || !strings.EqualFold(prev.Confidence, cur.Confidence) {
			cur.PreviousSeverity = prev.Severity
			reg.ChangedFindings = append(reg.ChangedFindings, cur)
			continue
		}
		reg.PersistingFindings = append(reg.PersistingFindings, cur)
	}
	for fp, prev := range prevMap {
		if _, exists := currMap[fp]; !exists {
			reg.ResolvedFindings = append(reg.ResolvedFindings, prev)
		}
	}
	sortRegressionRefs(reg.NewFindings)
	sortRegressionRefs(reg.ResolvedFindings)
	sortRegressionRefs(reg.PersistingFindings)
	sortRegressionRefs(reg.ChangedFindings)
	reg.NewCount = len(reg.NewFindings)
	reg.ResolvedCount = len(reg.ResolvedFindings)
	reg.PersistingCount = len(reg.PersistingFindings)
	reg.ChangedCount = len(reg.ChangedFindings)
	return reg, nil
}

func (db *DB) regressionFindingsByFingerprint(scanID string) (map[string]RegressionFindingRef, error) {
	rows, err := db.conn.Query(`SELECT title, vuln_class, severity, confidence, COALESCE(endpoint_url,''), COALESCE(parameter,'')
		FROM findings WHERE scan_id = ? ORDER BY id ASC`, scanID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make(map[string]RegressionFindingRef)
	for rows.Next() {
		var ref RegressionFindingRef
		if err := rows.Scan(&ref.Title, &ref.VulnClass, &ref.Severity, &ref.Confidence, &ref.EndpointURL, &ref.Parameter); err != nil {
			return nil, err
		}
		fp := CanonicalFindingFingerprint(ref.VulnClass, ref.EndpointURL, ref.Parameter)
		if _, exists := out[fp]; !exists {
			out[fp] = ref
		}
	}
	return out, rows.Err()
}

func sortRegressionRefs(items []RegressionFindingRef) {
	rank := func(sev string) int {
		switch strings.ToLower(sev) {
		case "critical":
			return 0
		case "high":
			return 1
		case "medium":
			return 2
		case "low":
			return 3
		default:
			return 4
		}
	}
	sort.Slice(items, func(i, j int) bool {
		ri, rj := rank(items[i].Severity), rank(items[j].Severity)
		if ri != rj {
			return ri < rj
		}
		if items[i].Title != items[j].Title {
			return items[i].Title < items[j].Title
		}
		return items[i].EndpointURL < items[j].EndpointURL
	})
}

// LoadKnownFalsePositiveFingerprints returns canonical finding fingerprints
// previously annotated as false_positive for the given hosts.
func (db *DB) LoadKnownFalsePositiveFingerprints(hosts []string, excludeScanID string) (map[string]string, error) {
	hostSet := make(map[string]struct{}, len(hosts))
	for _, h := range hosts {
		lh := strings.ToLower(strings.TrimSpace(h))
		if lh != "" {
			hostSet[lh] = struct{}{}
		}
	}
	rows, err := db.conn.Query(`
		SELECT f.vuln_class, COALESCE(f.endpoint_url,''), COALESCE(f.parameter,''), COALESCE(a.notes,'')
		FROM user_finding_annotations a
		JOIN findings f ON f.id = a.finding_id
		WHERE LOWER(TRIM(a.annotation_type)) = 'false_positive' AND f.scan_id != ?`, excludeScanID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make(map[string]string)
	for rows.Next() {
		var vulnClass, endpoint, param, notes string
		if err := rows.Scan(&vulnClass, &endpoint, &param, &notes); err != nil {
			return nil, err
		}
		if len(hostSet) > 0 {
			u, err := url.Parse(strings.TrimSpace(endpoint))
			if err != nil || u.Host == "" {
				continue
			}
			if _, match := hostSet[strings.ToLower(u.Host)]; !match {
				continue
			}
		}
		fp := CanonicalFindingFingerprint(vulnClass, endpoint, param)
		out[fp] = notes
	}
	return out, rows.Err()
}
