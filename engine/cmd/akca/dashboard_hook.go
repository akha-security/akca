package main

import (
	"time"

	"github.com/akha-security/akca/engine/internal/scanapi"
)

func (cw *ConsoleWriter) liveDashboardSnapshot(scanID string) scanapi.LiveDashboardSnapshot {
	cw.mu.Lock()
	defer cw.mu.Unlock()
	sev := make(map[string]int, len(cw.severityMap))
	total := 0
	for k, v := range cw.severityMap {
		sev[k] = v
		total += v
	}
	status := cw.scanStatus
	if status == "" {
		if cw.scanActive {
			status = "running"
		} else {
			status = "idle"
		}
	}
	elapsed := 0
	if !cw.startTime.IsZero() {
		elapsed = int(time.Since(cw.startTime).Seconds())
	}
	events := make([]string, len(cw.recentEvents))
	copy(events, cw.recentEvents)
	if len(events) == 0 {
		if cw.lastPhase != "" {
			events = append(events, "Phase: "+cw.lastPhase)
		}
		if cw.lastFinished != "" {
			events = append(events, "Finished: "+cw.lastFinished)
		}
		if cw.lastTraffic != "" {
			events = append(events, cw.lastTraffic)
		}
	}
	return scanapi.LiveDashboardSnapshot{
		ScanID:          scanID,
		Target:          cw.target,
		Status:          status,
		Phase:           cw.lastPhase,
		ProgressPercent: cw.progressPercent,
		Requests:        cw.requests,
		Endpoints:       cw.maxDiscovered,
		TotalFindings:   total,
		BySeverity:      sev,
		RequestRate:     cw.requestRate,
		ElapsedSeconds:  elapsed,
		RecentEvents:    events,
		UpdatedAt:       time.Now().UTC().Format(time.RFC3339),
	}
}
