package storage

import "sort"

type comparisonFindingKey struct {
	class, endpoint, parameter, title string
}

type comparisonFindingState struct {
	severity, confidence string
}

// CompareScansUI and the platform comparison use the same unbounded metadata
// query. Historical comparison rows are audit records, not a live cache.
func (db *DB) CompareScansUI(prevScanID, currScanID string) (ComparisonDiff, error) {
	diff := ComparisonDiff{PreviousScanID: prevScanID, CurrentScanID: currScanID}
	previous, err := db.comparisonFindingStates(prevScanID)
	if err != nil {
		return diff, err
	}
	current, err := db.comparisonFindingStates(currScanID)
	if err != nil {
		return diff, err
	}
	for k, value := range current {
		old, found := previous[k]
		if !found {
			diff.NewFindings = append(diff.NewFindings, k.title)
		} else if old != value {
			diff.ChangedFindings = append(diff.ChangedFindings, k.title)
		}
	}
	for k := range previous {
		if _, found := current[k]; !found {
			diff.ResolvedFindings = append(diff.ResolvedFindings, k.title)
		}
	}
	prevEndpoints, err := db.ListEndpointURLs(prevScanID)
	if err != nil {
		return diff, err
	}
	currEndpoints, err := db.ListEndpointURLs(currScanID)
	if err != nil {
		return diff, err
	}
	oldURLs, newURLs := stringIndex(prevEndpoints), stringIndex(currEndpoints)
	for url := range newURLs {
		if _, found := oldURLs[url]; !found {
			diff.NewEndpoints = append(diff.NewEndpoints, url)
		}
	}
	for url := range oldURLs {
		if _, found := newURLs[url]; !found {
			diff.RemovedEndpoints = append(diff.RemovedEndpoints, url)
		}
	}
	for _, list := range [][]string{diff.NewFindings, diff.ChangedFindings, diff.ResolvedFindings, diff.NewEndpoints, diff.RemovedEndpoints} {
		sort.Strings(list)
	}
	diff.Summary = map[string]interface{}{
		"new_count":         len(diff.NewFindings),
		"changed_count":     len(diff.ChangedFindings),
		"resolved_count":    len(diff.ResolvedFindings),
		"new_endpoints":     len(diff.NewEndpoints),
		"removed_endpoints": len(diff.RemovedEndpoints),
	}
	return diff, nil
}

func (db *DB) comparisonFindingStates(scanID string) (map[comparisonFindingKey]comparisonFindingState, error) {
	// No evidence bodies are read or decrypted just to calculate the diff.
	rows, err := db.conn.Query(`SELECT vuln_class, COALESCE(endpoint_url,''), COALESCE(parameter,''),
		title, severity, confidence FROM findings WHERE scan_id = ? ORDER BY id ASC`, scanID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make(map[comparisonFindingKey]comparisonFindingState)
	for rows.Next() {
		var k comparisonFindingKey
		var value comparisonFindingState
		if err := rows.Scan(&k.class, &k.endpoint, &k.parameter, &k.title, &value.severity, &value.confidence); err != nil {
			return nil, err
		}
		out[k] = value
	}
	return out, rows.Err()
}

func stringIndex(values []string) map[string]struct{} {
	out := make(map[string]struct{}, len(values))
	for _, value := range values {
		out[value] = struct{}{}
	}
	return out
}
