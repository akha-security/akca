package main

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
	"strings"
	"sync"
	"time"
	"unicode"

	"github.com/akha-security/akca/engine/internal/events"
	"github.com/akha-security/akca/engine/internal/findingtext"
)

// ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
//  CONSOLE WRITER — Event-Driven Display Engine
// ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━

type ConsoleWriter struct {
	mu                 sync.Mutex
	renderMu           sync.Mutex
	out                io.Writer
	detected           int
	verified           int
	severityMap        map[string]int
	startTime          time.Time
	lastPhase          string
	lastFinished       string
	lastProgress       string
	maxDiscovered      int
	maxTested          int
	lastSnapshot       time.Time
	lastTraffic        string
	mode               string
	interactive        bool
	target             string
	scanProfile        string
	scanStatus         string
	oastEnabled        bool
	requestRate        float64
	peakRequestRate    float64
	scanActive         bool
	urlLimit           int
	memoryLimitMB      int
	urlsCrawled        int
	crawlerComplete    bool
	parameterCompleted int
	parameterTotal     int
	moduleCompleted    int
	moduleTotal        int
	progressPercent    int
	payloadProbes      int
	processMemoryMB    int
	requests           int
	oastProbes         int
	oastCallbacks      int
	coverageGaps       int
	unsavedFindings    int
	moduleFailures     int
	suppressed         int
	skipped            int
	progressLineOpen   bool
	reportDone         bool
	phaseIndex         int
	phaseStarted       map[string]time.Time
	phaseInterrupted   bool
	oastSeen           map[string]struct{}
	moduleRequests     map[string]int
	inputCoverage      map[string]string
	recentEvents       []string
}

func (cw *ConsoleWriter) recordRecentEventLocked(msg string) {
	msg = strings.TrimSpace(safeTerminalText(msg))
	if msg == "" {
		return
	}
	if len(cw.recentEvents) >= 25 {
		cw.recentEvents = append(cw.recentEvents[1:], msg)
		return
	}
	cw.recentEvents = append(cw.recentEvents, msg)
}

func NewConsoleWriter() *ConsoleWriter {
	return NewConsoleWriterMode("normal")
}

func NewConsoleWriterMode(mode string) *ConsoleWriter {
	now := time.Now()
	return &ConsoleWriter{
		out:            os.Stderr,
		severityMap:    make(map[string]int),
		phaseStarted:   make(map[string]time.Time),
		oastSeen:       make(map[string]struct{}),
		moduleRequests: make(map[string]int),
		startTime:      now,
		lastSnapshot:   now.Add(-10 * time.Second),
		mode:           mode,
		interactive:    interactiveOutput(),
	}
}

func (cw *ConsoleWriter) acceptOASTCallback(payload map[string]interface{}) bool {
	if isOASTHealthCallback(payload) {
		return false
	}
	protocol := strings.ToLower(safeTerminalText(fmt.Sprint(payload["protocol"])))
	module := strings.ToLower(safeTerminalText(fmt.Sprint(payload["vuln_class"])))
	endpoint := strings.ToLower(safeTerminalText(fmt.Sprint(payload["endpoint"])))
	parameter := strings.ToLower(safeTerminalText(fmt.Sprint(payload["parameter"])))
	key := strings.Join([]string{protocol, module, endpoint, parameter}, "|")

	cw.mu.Lock()
	defer cw.mu.Unlock()
	if cw.oastSeen == nil {
		cw.oastSeen = make(map[string]struct{})
	}
	if _, exists := cw.oastSeen[key]; exists {
		return false
	}
	cw.oastSeen[key] = struct{}{}
	cw.oastCallbacks++
	return true
}

func isOASTHealthCallback(payload map[string]interface{}) bool {
	module := strings.ToLower(strings.TrimSpace(safeTerminalText(fmt.Sprint(payload["vuln_class"]))))
	endpoint := strings.ToLower(strings.TrimSpace(safeTerminalText(fmt.Sprint(payload["endpoint"]))))
	return module == "oast_health" || endpoint == "oast://health-check"
}

func oastCallbackPanel(payload map[string]interface{}) string {
	protocol := strings.ToUpper(safeTerminalText(fmt.Sprint(payload["protocol"])))
	if protocol == "" || protocol == "<NIL>" {
		protocol = "OAST"
	}
	module := strings.ToLower(safeTerminalText(fmt.Sprint(payload["vuln_class"])))
	if module == "<nil>" {
		module = ""
	}
	endpoint := safeTerminalText(fmt.Sprint(payload["endpoint"]))
	if endpoint == "<nil>" {
		endpoint = ""
	}
	parameter := safeTerminalText(fmt.Sprint(payload["parameter"]))
	if parameter == "<nil>" {
		parameter = ""
	}

	status, statusColor := "CONFIRMED", bMint
	proof, frameColor := "Correlated OAST interaction received", bMint
	if protocol == "DNS" {
		status, statusColor = "HIGH CONFIDENCE", bAmber
		proof, frameColor = "Server-side DNS resolution observed", bAmber
	}
	title := "Blind Callback"
	if module != "" {
		title = findingtext.HumanTitle(module)
	}

	w := currentUIWidth()
	var out strings.Builder
	out.WriteByte('\n')
	out.WriteString(panelTitle("OAST CALLBACK", status, w, frameColor) + "\n")
	out.WriteString(boxTextWithBorder(fmt.Sprintf(" %s%s CALLBACK%s  %s•%s  %s%s%s",
		statusColor, protocol, rst, cGhost, rst, bCloud, title, rst), w, frameColor) + "\n")
	out.WriteString(panelDivider(w, frameColor) + "\n")

	type detail struct{ label, value, color string }
	details := []detail{{"Status", status, statusColor}}
	if module != "" {
		details = append(details, detail{"Class", strings.ToUpper(module), cSilver})
	}
	if endpoint != "" {
		details = append(details, detail{"URL", endpoint, cIce})
	}
	if parameter != "" {
		details = append(details, detail{"Param", parameter, cFrost})
	}
	details = append(details, detail{"Proof", proof, statusColor})
	for _, item := range details {
		out.WriteString(panelDetailWithBorder(item.label, item.value, w, item.color, frameColor) + "\n")
	}
	out.WriteString(panelBottom(w, frameColor) + "\n")
	return out.String()
}

func quietEvent(eventType string) bool {
	switch eventType {
	case "scan_finished", "scan_stopping", "scan_stopped", "scan_error", "resource_limit_reached",
		"finding_detected", "finding_verified", "oast_callback_received":
		return true
	default:
		return false
	}
}

func payloadInt(payload map[string]interface{}, key string) int {
	value, ok := payload[key]
	if !ok {
		return 0
	}
	switch number := value.(type) {
	case int:
		return number
	case int64:
		return int(number)
	case float64:
		return int(number)
	case json.Number:
		parsed, _ := number.Int64()
		return int(parsed)
	default:
		return 0
	}
}

func (cw *ConsoleWriter) WriteEvent(e events.Event) error {
	cw.renderMu.Lock()
	defer cw.renderMu.Unlock()
	if e.Type == "event_batch" {
		if payload, ok := e.Payload["events"]; ok {
			b, err := json.Marshal(payload)
			if err == nil {
				var evs []events.Event
				if json.Unmarshal(b, &evs) == nil {
					for _, ev := range evs {
						_ = cw.handleEvent(ev)
					}
				}
			}
		}
		return nil
	}
	return cw.handleEvent(e)
}

func (cw *ConsoleWriter) elapsed() string {
	d := time.Since(cw.startTime)
	if d < time.Minute {
		return fmt.Sprintf("%.0fs", d.Seconds())
	}
	return fmt.Sprintf("%dm%ds", int(d.Minutes()), int(d.Seconds())%60)
}

func (cw *ConsoleWriter) acceptTrafficUpdate(text string) bool {
	cw.mu.Lock()
	defer cw.mu.Unlock()
	if cw.lastTraffic == text {
		return false
	}
	cw.lastTraffic = text
	return true
}

func shortDuration(d time.Duration) string {
	if d < time.Second {
		return "<1s"
	}
	if d < time.Minute {
		return fmt.Sprintf("%.1fs", d.Seconds())
	}
	return fmt.Sprintf("%dm%02ds", int(d.Minutes()), int(d.Seconds())%60)
}

func clockDuration(d time.Duration) string {
	if d < 0 {
		d = 0
	}
	totalSeconds := int64(d / time.Second)
	hours := totalSeconds / 3600
	minutes := (totalSeconds % 3600) / 60
	seconds := totalSeconds % 60
	return fmt.Sprintf("%02d:%02d:%02d", hours, minutes, seconds)
}

func scanProgressPercent(phase string, crawled, urlLimit int, crawlerComplete bool, parameterCompleted, parameterTotal, moduleCompleted, moduleTotal int) int {
	clampRatio := func(value, total, span int) int {
		if total <= 0 || value <= 0 {
			return 0
		}
		return min(span, (min(value, total)*span)/total)
	}
	switch {
	case phase == "bootstrap":
		return 1
	case phase == "fingerprinting" || phase == "fingerprint":
		return 3
	case phase == "learning_waf":
		return 6
	case phase == "crawling":
		if crawlerComplete {
			return 30
		}
		return 8 + clampRatio(crawled, urlLimit, 22)
	case phase == "sensor_discovery":
		return 31
	case phase == "js_analysis" || phase == "js_api_crawl" || phase == "shadow_api":
		return 33
	case phase == "parameter_discovery":
		return 35 + clampRatio(parameterCompleted, parameterTotal, 7)
	case phase == "fuzzing":
		return 43
	case phase == "auth_bypass" || phase == "bypass403":
		return 45
	case phase == "reflection":
		return 47
	case strings.HasPrefix(phase, "vuln_module_"):
		return 48 + clampRatio(moduleCompleted, moduleTotal, 47)
	case phase == "oast_drain":
		return 97
	case phase == "report_generation":
		return 99
	default:
		return 0
	}
}

func (cw *ConsoleWriter) updateProgressLocked() {
	candidate := scanProgressPercent(cw.lastPhase, cw.urlsCrawled, cw.urlLimit, cw.crawlerComplete,
		cw.parameterCompleted, cw.parameterTotal, cw.moduleCompleted, cw.moduleTotal)
	if candidate > cw.progressPercent {
		cw.progressPercent = candidate
	}
}

func formattedCount(value int) string {
	digits := fmt.Sprint(value)
	for i := len(digits) - 3; i > 0; i -= 3 {
		digits = digits[:i] + "," + digits[i:]
	}
	return digits
}

func sentenceCase(value string) string {
	if value == "" {
		return value
	}
	runes := []rune(value)
	runes[0] = unicode.ToUpper(runes[0])
	return string(runes)
}

func urlProgress(value, limit int) string {
	if limit <= 0 {
		return fmt.Sprintf("%s pages", formattedCount(value))
	}
	return fmt.Sprintf("%s / %s pages", formattedCount(value), formattedCount(limit))
}

func discoveryProgressVariants(pages, limit, endpoints int) []string {
	full := urlProgress(pages, limit) + fmt.Sprintf(" · %s endpoints", formattedCount(endpoints))
	compactPages := "P:" + formattedCount(pages)
	minimalPages := fmt.Sprintf("%d", pages)
	if limit > 0 {
		compactPages += "/" + formattedCount(limit)
		minimalPages += "/" + fmt.Sprintf("%d", limit)
	}
	return []string{
		full,
		compactPages + " E:" + formattedCount(endpoints),
		minimalPages + "p " + fmt.Sprintf("%d", endpoints) + "e",
	}
}

func memoryUsage(value, limit int) string {
	format := func(mb int) string {
		if mb >= 1024 {
			return fmt.Sprintf("%.1f GB", float64(mb)/1024)
		}
		return fmt.Sprintf("%d MB", mb)
	}
	if limit <= 0 {
		return format(value)
	}
	return fmt.Sprintf("%s / %s", format(value), format(limit))
}

func requestActivity(rate, peak float64) string {
	if rate <= 0 {
		return "Waiting for traffic"
	}
	if peak > rate {
		return fmt.Sprintf("%.1f requests/sec (peak %.1f)", rate, peak)
	}
	return fmt.Sprintf("%.1f requests/sec", rate)
}

func runningPanelTop(status string) string {
	status = sentenceCase(strings.ToLower(strings.TrimSpace(status)))
	return panelTitle("LIVE SCAN", status, currentUIWidth(), cLavender)
}

func statusPair(leftLabel, leftValue string, leftWidth int, rightLabel, rightValue string) string {
	w := currentUIWidth()
	leftWidth = min(leftWidth, max(12, w/2-6))
	leftValue = truncateText(safeTerminalText(leftValue), leftWidth)
	rightWidth := w - 1 - 9 - 2 - leftWidth - 1 - 8 - 2
	if rightWidth < 1 {
		rightWidth = 1
	}
	rightValue = truncateText(safeTerminalText(rightValue), rightWidth)
	return fmt.Sprintf(" %s%-9s%s: %s%-*s%s %s%-8s%s: %s%s%s",
		cSlate, leftLabel, rst, cCloud, leftWidth, leftValue, rst,
		cSlate, rightLabel, rst, cCloud, rightValue, rst)
}

func (cw *ConsoleWriter) runningStatusPanel() string {
	w := currentUIWidth()
	cw.mu.Lock()
	target := cw.target
	profile := cw.scanProfile
	status := cw.scanStatus
	oastEnabled := cw.oastEnabled
	rate := cw.requestRate
	peakRate := cw.peakRequestRate
	urlsCrawled := cw.urlsCrawled
	urlLimit := cw.urlLimit
	endpointsDiscovered := cw.maxDiscovered
	requests := cw.requests
	percent := cw.progressPercent
	processMemoryMB := cw.processMemoryMB
	memoryLimitMB := cw.memoryLimitMB
	started := cw.startTime
	cw.mu.Unlock()

	if target == "" {
		target = "waiting for target"
	}
	if profile == "" || profile == "<nil>" {
		profile = "Full Scan"
	}
	if status == "" {
		status = "RUNNING"
	}
	oast := "Disabled"
	if oastEnabled {
		oast = "Ready and active"
	}
	elapsed := clockDuration(time.Since(started))
	crawled := urlProgress(urlsCrawled, urlLimit)
	memory := memoryUsage(processMemoryMB, memoryLimitMB)

	var b strings.Builder
	b.WriteString(runningPanelTop(status) + "\n")
	b.WriteString(boxText(statusPair("Target", target, 30, "Profile", profile), w) + "\n")
	b.WriteString(boxText(statusPair("Activity", requestActivity(rate, peakRate), 30, "OAST", oast), w) + "\n")
	progress := fmt.Sprintf(" %s%-9s%s: [%s] %s%3d%%%s  %s%-8s%s: %s%s%s",
		cSlate, "Progress", rst, progressBar(percent, 18), bCloud, percent, rst,
		cSlate, "Elapsed", rst, cCloud, elapsed, rst)
	b.WriteString(boxText(progress, w) + "\n")
	b.WriteString(boxText(statusPair("Crawled", crawled, 30, "Endpoints", formattedCount(endpointsDiscovered)), w) + "\n")
	b.WriteString(boxText(statusPair("Requests", formattedCount(requests), 30, "Memory", memory), w) + "\n")
	b.WriteString(panelBottom(w, cLavender))
	return b.String()
}

func (cw *ConsoleWriter) runningStatusLine() string {
	cw.mu.Lock()
	percent := cw.progressPercent
	phase := phaseLabel(cw.lastPhase)
	urls := cw.urlsCrawled
	urlLimit := cw.urlLimit
	endpoints := cw.maxDiscovered
	started := cw.startTime
	cw.mu.Unlock()
	if phase == "" {
		phase = "Preparing scan"
	}
	elapsed := clockDuration(time.Since(started))
	w := currentUIWidth() + 4
	barWidth := 12
	if w < 68 {
		barWidth = 8
	}
	// Discovery totals stay at the left edge. Some Windows terminals report a
	// wider viewport than is actually visible (especially while resizing), so
	// right-aligned counters can still be clipped even when our width math is
	// correct. Phase and elapsed text are expendable; counters are not.
	counts := discoveryProgressVariants(urls, urlLimit, endpoints)[1]
	prefix := fmt.Sprintf("%sSCAN%s  %s  [%s] %s%3d%%%s",
		bLavender, rst, counts, progressBar(percent, barWidth), bCloud, percent, rst)
	separator := fmt.Sprintf("  %s│%s  ", cGhost, rst)
	elapsedSuffix := ""
	const minimumPhaseWidth = 5
	elapsedCandidate := separator + cCloud + "Elapsed " + elapsed + rst
	if w-visibleLen(prefix)-visibleLen(separator)-visibleLen(elapsedCandidate) >= minimumPhaseWidth {
		elapsedSuffix = elapsedCandidate
	}
	phaseWidth := w - visibleLen(prefix) - visibleLen(separator) - visibleLen(elapsedSuffix)
	if phaseWidth < 1 {
		phaseWidth = 1
	}
	line := prefix + separator + cSilver + truncateText(phase, phaseWidth) + rst + elapsedSuffix
	return truncateANSI(line, w)
}

func (cw *ConsoleWriter) closeProgressLine() {
	cw.mu.Lock()
	open := cw.progressLineOpen
	cw.progressLineOpen = false
	cw.mu.Unlock()
	if !open {
		return
	}
	fmt.Fprint(cw.outputWriter(), "\r\033[2K")
}

func (cw *ConsoleWriter) writeProgressLine(line string) {
	if !cw.interactive {
		return
	}
	cw.mu.Lock()
	cw.progressLineOpen = true
	cw.mu.Unlock()
	// Overwrite the entire live row without clearing it first. Padding removes
	// remnants of a longer previous value while avoiding the visible blank
	// frame that made the bar flicker during crawler health snapshots.
	width := currentUIWidth() + 4
	fmt.Fprintf(cw.outputWriter(), "\r%s", padToWidth(line, width))
}

func (cw *ConsoleWriter) writeRunningStatus() {
	cw.mu.Lock()
	active := cw.scanActive
	cw.mu.Unlock()
	if !cw.interactive || !active {
		return
	}
	cw.writeProgressLine(cw.runningStatusLine())
}

func (cw *ConsoleWriter) outputWriter() io.Writer {
	if cw.out != nil {
		return cw.out
	}
	return os.Stderr
}

// Keep preliminary passive lifecycle rows out of the normal console. The later
// discovery-followup pass, findings, errors and persisted events remain intact.
func (cw *ConsoleWriter) hidePreliminaryPhase(e events.Event) bool {
	if cw.mode == "verbose" || (e.Type != "phase_started" && e.Type != "phase_finished") || e.Payload["stage"] != "priority" {
		return false
	}
	phase, _ := e.Payload["phase"].(string)
	switch phase {
	case "vuln_module_security_headers", "vuln_module_cookie_security", "vuln_module_sensitive_data", "vuln_module_secret_exposure", "vuln_module_vulnerable_components", "vuln_module_script_source", "vuln_module_client_ssti":
		return true
	}
	return false
}

func (cw *ConsoleWriter) eventNeedsProgressClose(e events.Event) bool {
	if cw.hidePreliminaryPhase(e) {
		return false
	}
	if !cw.interactive {
		return false
	}
	switch e.Type {
	case "health_snapshot", "parameter_discovery_progress", "report_generation_progress", "finding_verified":
		return false
	case "plugin_skipped", "coverage_gap":
		return cw.mode == "verbose"
	case "crawler_started", "crawler_finished", "oast_started", "oast_probe_sent", "php2shell_assessment", "php2shell_probe":
		return cw.mode == "verbose"
	case "scan_progress":
		msg := safeTerminalText(e.Message)
		return msg != "" && msg != "crawling" && msg != "fuzzing" && msg != "fingerprinting" && msg != "bypass403" && msg != "reflection"
	default:
		return true
	}
}

// summarizeModuleError keeps these two diagnostics in the result summary
// rather than printing them over the live status. Unrelated errors retain
// their immediate output; the event stream itself is not changed.
func (cw *ConsoleWriter) summarizeModuleError(e events.Event) bool {
	if e.Type != "scan_error" || cw.mode == "verbose" {
		return false
	}

	const observationConflict = "finding could not be persisted: finding proof observation already belongs to another finding"
	isConflict := e.Message == observationConflict
	module, _ := e.Payload["module"].(string)
	phase, _ := e.Payload["phase"].(string)
	isModuleSummary := module != "" && phase == "vuln_module_"+module &&
		e.Message == "module "+module+" completed with execution or persistence errors"
	if !isConflict && !isModuleSummary {
		return false
	}

	cw.mu.Lock()
	defer cw.mu.Unlock()
	cw.phaseInterrupted = true
	if isConflict {
		cw.unsavedFindings++
	} else {
		cw.moduleFailures++
	}
	return true
}

func (cw *ConsoleWriter) handleEvent(e events.Event) error {
	// Preflight callbacks prove scanner infrastructure readiness; they are not
	// target vulnerabilities and must not interrupt the live status, render a
	// finding-like card, or inflate the final oast_hits counter.
	if e.Type == "oast_callback_received" && isOASTHealthCallback(e.Payload) {
		return nil
	}
	if cw.mode == "quiet" && !quietEvent(e.Type) {
		return nil
	}
	if cw.summarizeModuleError(e) {
		return nil
	}
	closeProgress := cw.eventNeedsProgressClose(e)
	if closeProgress {
		cw.closeProgressLine()
		defer cw.writeRunningStatus()
	}
	switch e.Type {

	// ── Log messages ────────────────────────────────────────────────────
	case "log":
		if cw.mode != "verbose" {
			return nil
		}
		msg := safeTerminalText(e.Message)
		if strings.Contains(msg, "engine booted") || strings.Contains(msg, "core engine") {
			return nil
		}
		fmt.Fprintf(cw.outputWriter(), "%s%s%s %s%s%s\n",
			cGhost, "╎", rst, cSlate, msg, rst)

	// ── Scan lifecycle ──────────────────────────────────────────────────
	case "scan_started":
		cw.mu.Lock()
		cw.scanActive = true
		cw.scanStatus = "RUNNING"
		cw.target = payloadTargets(e.Payload)
		cw.scanProfile = safeTerminalText(fmt.Sprint(e.Payload["scan_profile"]))
		if cw.scanProfile == "" || cw.scanProfile == "<nil>" || strings.EqualFold(cw.scanProfile, "FullBugBounty") {
			cw.scanProfile = "Full Scan"
		}
		cw.oastEnabled = payloadBool(e.Payload, "oast_enabled")
		cw.requestRate = payloadFloat(e.Payload, "global_rate_limit")
		cw.peakRequestRate = cw.requestRate
		cw.urlLimit = payloadInt(e.Payload, "max_pages")
		cw.memoryLimitMB = payloadInt(e.Payload, "memory_limit_mb")
		cw.mu.Unlock()
		if cw.interactive {
			fmt.Fprint(cw.outputWriter(), scanSessionPanel(e.Payload))
		} else {
			fmt.Fprintln(cw.outputWriter(), scanSessionLine(e.Payload))
		}

	case "scan_resumed":
		cw.mu.Lock()
		cw.scanActive = true
		cw.mu.Unlock()
		phase := ""
		if p, ok := e.Payload["phase"].(string); ok {
			phase = p
		}
		fmt.Fprintf(cw.outputWriter(), "\n%s◈%s  %sResuming scan from checkpoint%s  %sphase: %s%s\n\n",
			cSky, rst, bCloud, rst, cMint, phaseLabel(phase), rst)

	case "scan_finished":
		status, label, color := "COMPLETE", "Scan complete", bMint
		if outcome, _ := e.Payload["status"].(string); outcome == "partial" {
			status, label, color = "PARTIAL", "Scan partial", bAmber
		}
		cw.mu.Lock()
		cw.progressPercent = 100
		cw.scanStatus = status
		if _, ok := e.Payload["requests_sent"]; ok {
			cw.requests = payloadInt(e.Payload, "requests_sent")
		}
		cw.scanActive = false
		cw.mu.Unlock()
		if !cw.interactive {
			fmt.Fprintf(cw.outputWriter(), "SCAN %s duration=%s\n", status, cw.elapsed())
			return nil
		}
		fmt.Fprintf(cw.outputWriter(), "\n%s◉%s  %s%s%s  %s◷ %s%s\n",
			color, rst, color, label, rst, cSlate, cw.elapsed(), rst)

	case "scan_stopping":
		cw.mu.Lock()
		cw.scanStatus = "STOPPING"
		cw.mu.Unlock()
		if !cw.interactive {
			fmt.Fprintln(cw.outputWriter(), "SCAN STOPPING reason=user_interrupt")
		}

	case "scan_stopped":
		cw.mu.Lock()
		cw.scanStatus = "STOPPED"
		cw.scanActive = false
		cw.mu.Unlock()
		if !cw.interactive {
			fmt.Fprintln(cw.outputWriter(), "SCAN STOPPED reason=user_interrupt")
			return nil
		}
		fmt.Fprintf(cw.outputWriter(), "\n")
		fmt.Fprintf(cw.outputWriter(), "%s◈%s  %sScan Aborted by User%s\n",
			cAmber, rst, bAmber, rst)

	case "scan_error":
		cw.mu.Lock()
		cw.phaseInterrupted = true
		cw.recordRecentEventLocked("ERROR: " + e.Message)
		cw.mu.Unlock()
		if !cw.interactive {
			fmt.Fprintf(cw.outputWriter(), "SCAN ERROR message=%s\n", safeTerminalText(e.Message))
			return nil
		}
		fmt.Fprintf(cw.outputWriter(), "%s✖%s  %s%s%s\n",
			cRose, rst, cRose, safeTerminalText(e.Message), rst)

	case "resource_limit_reached":
		cw.mu.Lock()
		cw.phaseInterrupted = true
		cw.mu.Unlock()
		resource := safeTerminalText(fmt.Sprint(e.Payload["resource"]))
		if !cw.interactive {
			fmt.Fprintf(cw.outputWriter(), "RESOURCE LIMIT resource=%s message=%s recoverable=%t\n",
				resource, safeTerminalText(e.Message), payloadBool(e.Payload, "recoverable"))
			return nil
		}
		fmt.Fprintf(cw.outputWriter(), "%s[RESOURCE LIMIT]%s  %s%s%s\n",
			bAmber, rst, cAmber, safeTerminalText(e.Message), rst)

	// ── Phase transitions ───────────────────────────────────────────────
	case "phase_started":
		phase := ""
		if p, ok := e.Payload["phase"].(string); ok {
			phase = p
		}
		cw.mu.Lock()
		cw.recordRecentEventLocked("Phase started: " + phaseEventLabel(phase, e.Payload))
		cw.mu.Unlock()
		if _, ok := e.Payload["skipped"]; ok {
			return nil
		}
		cw.mu.Lock()
		if cw.lastPhase == phase {
			cw.mu.Unlock()
			return nil
		}
		cw.lastPhase = phase
		if moduleIndex := payloadInt(e.Payload, "module_index"); moduleIndex > 0 {
			cw.moduleCompleted = moduleIndex - 1
			cw.moduleTotal = payloadInt(e.Payload, "module_total")
		}
		cw.updateProgressLocked()
		if !cw.hidePreliminaryPhase(e) {
			cw.phaseIndex++
		}
		phaseIndex := cw.phaseIndex
		cw.phaseStarted[phase] = time.Now()
		cw.phaseInterrupted = false
		cw.mu.Unlock()
		if cw.hidePreliminaryPhase(e) {
			return nil
		}

		label := phaseEventLabel(phase, e.Payload)
		icon := phaseIcon(phase)
		if !cw.interactive {
			fmt.Fprintf(cw.outputWriter(), "PHASE START name=%s\n", safeTerminalText(label))
			return nil
		}

		fmt.Fprintf(cw.outputWriter(), "%s%02d%s  %s%s%s  %s%s%s  %sRUNNING%s\n",
			cGhost, phaseIndex, rst, cTeal, icon, rst, bCloud, label, rst, cTeal, rst)

	case "phase_finished":
		if _, ok := e.Payload["skipped"]; ok {
			return nil
		}
		phase := ""
		if p, ok := e.Payload["phase"].(string); ok {
			phase = p
		}
		cw.mu.Lock()
		if cw.lastFinished == phase {
			cw.mu.Unlock()
			return nil
		}
		cw.lastFinished = phase
		if phase == "crawling" {
			cw.crawlerComplete = true
		}
		if moduleIndex := payloadInt(e.Payload, "module_index"); moduleIndex > 0 {
			cw.moduleCompleted = moduleIndex
			cw.moduleTotal = payloadInt(e.Payload, "module_total")
		}
		cw.updateProgressLocked()
		started := cw.phaseStarted[phase]
		phaseIndex := cw.phaseIndex
		interrupted := cw.phaseInterrupted
		coverage := cw.inputCoverage[phase]
		delete(cw.inputCoverage, phase)
		cw.mu.Unlock()
		if cw.hidePreliminaryPhase(e) {
			return nil
		}

		duration := ""
		elapsed := time.Duration(0)
		if !started.IsZero() {
			elapsed = time.Since(started)
			duration = fmt.Sprintf("  %s%s%s", cGhost, shortDuration(elapsed), rst)
		}
		status, _ := e.Payload["status"].(string)
		if status == "" {
			status = "completed"
		}
		reason, _ := e.Payload["reason"].(string)
		// Module coverage diagnostics remain in events/reports and verbose output.
		// Normal output retains the truthful PARTIAL status without per-target noise.
		coverageDiagnostic := strings.HasPrefix(phase, "vuln_module_") && strings.HasPrefix(reason, "module coverage incomplete:")
		if status == "partial" && reason != "" && (cw.mode == "verbose" || !coverageDiagnostic) {
			reason = "  " + safeTerminalText(reason)
		} else {
			reason = ""
		}
		if coverage != "" {
			reason += "  " + coverage
		}
		if !cw.interactive {
			fmt.Fprintf(cw.outputWriter(), "PHASE %s name=%s duration=%s%s\n", strings.ToUpper(status), safeTerminalText(phaseEventLabel(phase, e.Payload)), shortDuration(elapsed), reason)
			return nil
		}
		label := phaseEventLabel(phase, e.Payload)
		if status == "partial" || status == "inconclusive" || status == "skipped" || status == "blocked" {
			fmt.Fprintf(cw.outputWriter(), "\033[1A\r\033[2K%s%02d%s  %s!%s  %s%s%s  %s%s%s%s%s\n",
				cGhost, phaseIndex, rst, cAmber, rst, bCloud, label, rst, bAmber, strings.ToUpper(status), rst, duration, reason)
			return nil
		}
		if status == "failed" {
			fmt.Fprintf(cw.outputWriter(), "\033[1A\r\033[2K%s%02d%s  %s×%s  %s%s%s  %sFAILED%s%s\n",
				cGhost, phaseIndex, rst, cRose, rst, bCloud, label, rst, bRose, rst, duration)
			return nil
		}
		if !interrupted {
			fmt.Fprintf(cw.outputWriter(), "\033[1A\r\033[2K%s%02d%s  %s✓%s  %s%s%s  %sCOMPLETED%s%s%s\n",
				cGhost, phaseIndex, rst, cMint, rst, bCloud, label, rst, bMint, rst, duration, reason)
		} else {
			fmt.Fprintf(cw.outputWriter(), "    %s╰─%s %s✓ COMPLETED%s%s%s\n",
				cGhost, rst, bMint, rst, duration, reason)
		}

	// ── Progress messages ───────────────────────────────────────────────
	case "scan_progress":
		msg := safeTerminalText(e.Message)
		if msg == "crawling" {
			cw.mu.Lock()
			if pages := payloadInt(e.Payload, "pages"); pages > cw.urlsCrawled {
				cw.urlsCrawled = pages
			}
			if discovered := payloadInt(e.Payload, "discovered"); discovered > cw.maxDiscovered {
				cw.maxDiscovered = discovered
			}
			if requests := payloadInt(e.Payload, "requests"); requests > cw.requests {
				cw.requests = requests
			}
			cw.updateProgressLocked()
			cw.mu.Unlock()
			// Crawler progress events are the authoritative live source for all
			// discovery counters. Health snapshots can arrive later (or not at
			// all on short scans), so redraw immediately instead of waiting for an
			// unrelated event to make the new page/endpoint totals visible.
			cw.writeRunningStatus()
			return nil
		}
		if !cw.interactive {
			if cw.mode == "verbose" && msg != "" {
				fmt.Fprintf(cw.outputWriter(), "PROGRESS message=%s\n", msg)
			}
			return nil
		}
		if msg == "" || msg == "crawling" || msg == "fuzzing" || msg == "fingerprinting" || msg == "bypass403" || msg == "reflection" {
			return nil
		}
		cw.mu.Lock()
		if cw.lastProgress == msg {
			cw.mu.Unlock()
			return nil
		}
		cw.lastProgress = msg
		cw.mu.Unlock()
		fmt.Fprintf(cw.outputWriter(), "%s⟳%s  %s%s%s\n",
			cLavender, rst, cSlate, msg, rst)

	// ── Vulnerability detection ─────────────────────────────────────────
	case "finding_detected":
		title, _ := e.Payload["title"].(string)
		severity, _ := e.Payload["severity"].(string)
		endpoint, _ := e.Payload["endpoint_url"].(string)
		cw.mu.Lock()
		cw.recordRecentEventLocked(fmt.Sprintf("[%s] %s (%s)", strings.ToUpper(severity), title, endpoint))
		cw.mu.Unlock()
		vulnClass, _ := e.Payload["vuln_class"].(string)
		signalVal, _ := e.Payload["signal"].(string)
		method, _ := e.Payload["method"].(string)
		payloadStr, _ := e.Payload["payload_str"].(string)
		parameter, _ := e.Payload["parameter"].(string)
		location, _ := e.Payload["location"].(string)
		confidence, _ := e.Payload["confidence"].(string)
		score := payloadFloat(e.Payload, "score")
		title = safeTerminalText(title)
		endpoint = safeTerminalText(endpoint)
		vulnClass = safeTerminalText(vulnClass)
		signalVal = safeTerminalText(signalVal)
		method = safeTerminalText(method)
		payloadStr = safeTerminalText(payloadStr)
		parameter = safeTerminalText(parameter)
		location = safeTerminalText(location)
		confidence = safeTerminalText(confidence)
		if score < 0 {
			score = 0
		} else if score > 1 {
			score = 1
		}
		_, statusLabel, statusCol, confirmed := findingStatus(confidence)

		cw.mu.Lock()
		cw.detected++
		cw.phaseInterrupted = true
		sev := strings.ToLower(severity)
		cw.severityMap[sev]++
		if confirmed {
			cw.verified++
		}
		cw.mu.Unlock()

		sevCol := severityColor(sev)
		if !cw.interactive {
			fmt.Fprintf(cw.outputWriter(), "FINDING severity=%s confidence=%s score=%.2f class=%s method=%s url=%s parameter=%s title=%s\n",
				strings.ToUpper(sev), confidence, score, vulnClass, strings.ToUpper(method), endpoint, parameter, title)
			return nil
		}

		w := currentUIWidth()
		fmt.Fprintln(cw.outputWriter())
		panelName := "SECURITY FINDING"
		if statusLabel == "CANDIDATE" || statusLabel == "MANUAL REVIEW" {
			panelName = "UNVERIFIED LEAD"
		}
		fmt.Fprintln(cw.outputWriter(), panelTitle(panelName, fmt.Sprintf("%s · %.2f", statusLabel, score), w, sevCol))
		badge := severityBadge(sev)
		fmt.Fprintln(cw.outputWriter(), boxTextWithBorder(fmt.Sprintf(" %s  %s%s%s", badge, bCloud, title, rst), w, sevCol))
		fmt.Fprintln(cw.outputWriter(), panelDivider(w, sevCol))

		type detailLine struct {
			label string
			value string
			color string
		}
		var details []detailLine
		if vulnClass != "" {
			details = append(details, detailLine{"Class", formatVulnType(vulnClass, signalVal), cSilver})
		}
		if endpoint != "" {
			request := endpoint
			if method != "" {
				request = strings.ToUpper(method) + "  " + endpoint
			}
			details = append(details, detailLine{"Request", request, cIce})
		}
		if parameter != "" {
			paramValue := parameter
			if location != "" {
				paramValue += "  ·  " + strings.ToUpper(location)
			}
			details = append(details, detailLine{"Parameter", paramValue, cFrost})
		}
		responseStatus := payloadInt(e.Payload, "response_status")
		responseDuration := payloadInt(e.Payload, "response_duration_ms")
		if responseStatus > 0 {
			httpValue := fmt.Sprintf("HTTP %d", responseStatus)
			if responseDuration > 0 {
				httpValue += fmt.Sprintf(" · %dms", responseDuration)
			}
			details = append(details, detailLine{"Response", httpValue, cSilver})
		}
		if proof := safeTerminalText(findingProof(signalVal, e.Payload)); proof != "" {
			details = append(details, detailLine{"Evidence", proof, statusCol})
		}
		if payloadStr != "" {
			details = append(details, detailLine{"Payload", payloadStr, cFrost})
		}

		for _, detail := range details {
			fmt.Fprintln(cw.outputWriter(), panelDetailWithBorder(detail.label, detail.value, w, detail.color, sevCol))
		}
		fmt.Fprintln(cw.outputWriter(), panelBottom(w, sevCol))

	// ── Verified finding ────────────────────────────────────────────────
	case "finding_verified":
		suppressed, _ := e.Payload["suppressed"].(bool)

		if suppressed {
			cw.mu.Lock()
			cw.suppressed++
			cw.mu.Unlock()
			return nil
		}

		// Render only after finding_detected supplies the request, response and
		// proof context. This prevents a manual-review result from appearing as
		// an isolated VERIFIED line.
		return nil

	// ── Crawler events ──────────────────────────────────────────────────
	case "crawler_started":
		if !cw.interactive || cw.mode != "verbose" {
			return nil
		}
		fmt.Fprintf(cw.outputWriter(), "%sTRACE%s  %sCrawler workers started%s\n",
			cGhost, rst, cSlate, rst)

	case "crawler_finished":
		pages := payloadInt(e.Payload, "pages")
		if pages <= 0 {
			pages = payloadInt(e.Payload, "pages_crawled")
		}
		requests := payloadInt(e.Payload, "requests")
		discovered := payloadInt(e.Payload, "discovered")
		cw.mu.Lock()
		cw.requests = max(cw.requests, requests)
		if pages > cw.urlsCrawled {
			cw.urlsCrawled = pages
		}
		if discovered > cw.maxDiscovered {
			cw.maxDiscovered = discovered
		}
		cw.mu.Unlock()
		if !cw.interactive {
			fmt.Fprintf(cw.outputWriter(), "CRAWLER COMPLETE pages=%d endpoints=%d requests=%d\n", pages, discovered, requests)
			return nil
		}
		if cw.mode == "verbose" {
			fmt.Fprintf(cw.outputWriter(), "%sTRACE%s  %sCrawler completed: %d pages crawled, %d endpoints discovered%s\n",
				cGhost, rst, cSlate, pages, discovered, rst)
		}

	case "vuln_module_finished":
		// Crawler progress reports only crawler traffic. Vulnerability modules
		// emit their own aggregate once they finish, so fold those network
		// attempts into the final counter without double-counting retries or
		// duplicate event delivery.
		module := strings.TrimSpace(safeTerminalText(fmt.Sprint(e.Payload["module"])))
		switch module {
		case "xss", "blind_xss", "sqli", "nosql":
			if _, ok := e.Payload["endpoints_eligible"]; ok {
				eligible := payloadInt(e.Payload, "endpoints_eligible")
				attempted := payloadInt(e.Payload, "endpoints_attempted")
				coverage := "no applicable inputs"
				if eligible > 0 {
					coverage = fmt.Sprintf("%d/%d eligible endpoints attempted (%d inputs)", attempted, eligible, payloadInt(e.Payload, "targets_eligible"))
				}
				cw.mu.Lock()
				if cw.inputCoverage == nil {
					cw.inputCoverage = make(map[string]string)
				}
				cw.inputCoverage["vuln_module_"+module] = coverage
				cw.mu.Unlock()
			}
		}
		attempted := payloadInt(e.Payload, "requests_attempted")
		if module != "" && attempted > 0 {
			cw.mu.Lock()
			if cw.moduleRequests == nil {
				cw.moduleRequests = make(map[string]int)
			}
			previous := cw.moduleRequests[module]
			if attempted > previous {
				cw.requests += attempted - previous
				cw.moduleRequests[module] = attempted
			}
			cw.mu.Unlock()
		}

	case "php2shell_probe":
		phase := safeTerminalText(fmt.Sprint(e.Payload["phase"]))
		status := payloadInt(e.Payload, "status")
		bodyBytes := payloadInt(e.Payload, "request_body_bytes")
		sizeMiB := payloadInt(e.Payload, "size_mib")
		parts := payloadInt(e.Payload, "parts")
		cont := payloadBool(e.Payload, "continue")
		statusText := "HTTP 0"
		if status > 0 {
			statusText = fmt.Sprintf("HTTP %d", status)
		}
		details := fmt.Sprintf("phase=%s %s body=%dB continue=%t", phase, statusText, bodyBytes, cont)
		if sizeMiB > 0 {
			details += fmt.Sprintf(" size=%dMiB parts=%d", sizeMiB, parts)
		}
		if stopReason := strings.TrimSpace(safeTerminalText(fmt.Sprint(e.Payload["stop_reason"]))); stopReason != "" && stopReason != "<nil>" {
			details += " stop=" + stopReason
		}
		if errText := strings.TrimSpace(safeTerminalText(fmt.Sprint(e.Payload["error"]))); errText != "" && errText != "<nil>" {
			details += " error=" + errText
		}
		if payloadBool(e.Payload, "request_attempted") {
			cw.mu.Lock()
			if cw.moduleRequests == nil {
				cw.moduleRequests = make(map[string]int)
			}
			cw.moduleRequests["php2shell"]++
			cw.requests++
			cw.mu.Unlock()
		}
		if cw.mode == "verbose" {
			fmt.Fprintf(cw.outputWriter(), "%s[PHP2SHELL PROBE]%s  %s\n", bAmber, rst, details)
		}

	// ── Health snapshots ────────────────────────────────────────────────
	case "oast_started":
		// OAST readiness is shown once in the scan session card. The provider
		// domain is intentionally omitted from normal mode because it is long,
		// transient and previously duplicated the same state above the card.
		if cw.mode == "verbose" {
			selection := safeTerminalText(fmt.Sprint(e.Payload["mode"]))
			if active := strings.TrimSpace(fmt.Sprint(e.Payload["active_server"])); active != "" && active != "<nil>" {
				selection += fmt.Sprintf(" server=%s priority=%d fallback=%t", safeTerminalText(active),
					payloadInt(e.Payload, "selected_priority"), payloadBool(e.Payload, "fallback_used"))
			}
			fmt.Fprintf(cw.outputWriter(), "%s╎%s  %sOAST provider%s  %s%s%s\n",
				cGhost, rst, cSlate, rst, cSilver,
				selection, rst)
		}

	case "oast_failed":
		fmt.Fprintf(cw.outputWriter(), "%s[OAST FAILED]%s  %s%s%s\n", bRose, rst, cRose, safeTerminalText(e.Message), rst)

	case "oast_probe_sent":
		cw.mu.Lock()
		cw.oastProbes++
		cw.mu.Unlock()
		if cw.mode == "verbose" {
			fmt.Fprintf(cw.outputWriter(), "%s[OAST SENT]%s  %s%s %s%s%s\n", cTeal, rst, cSilver,
				safeTerminalText(fmt.Sprint(e.Payload["method"])), cIce,
				safeTerminalText(fmt.Sprint(e.Payload["endpoint"])), rst)
		}

	case "oast_probe_failed":
		method := safeTerminalText(fmt.Sprint(e.Payload["method"]))
		endpoint := safeTerminalText(fmt.Sprint(e.Payload["endpoint"]))
		if method == "<nil>" {
			method = ""
		}
		if endpoint == "<nil>" {
			endpoint = ""
		}
		deliveryTarget := strings.TrimSpace(strings.Join([]string{method, endpoint}, " "))
		if deliveryTarget != "" {
			deliveryTarget += " — "
		}
		fmt.Fprintf(cw.outputWriter(), "%s[OAST DELIVERY GAP]%s  %s%s%s%s\n",
			bAmber, rst, cAmber, deliveryTarget, safeTerminalText(e.Message), rst)

	case "oast_callback_received":
		if !cw.acceptOASTCallback(e.Payload) {
			return nil
		}
		cw.mu.Lock()
		cw.phaseInterrupted = true
		cw.mu.Unlock()
		if !cw.interactive {
			fmt.Fprintf(cw.outputWriter(), "OAST CALLBACK protocol=%s class=%s url=%s parameter=%s\n",
				safeTerminalText(fmt.Sprint(e.Payload["protocol"])),
				safeTerminalText(fmt.Sprint(e.Payload["vuln_class"])),
				safeTerminalText(fmt.Sprint(e.Payload["endpoint"])),
				safeTerminalText(fmt.Sprint(e.Payload["parameter"])))
			return nil
		}
		fmt.Fprint(cw.outputWriter(), oastCallbackPanel(e.Payload))
		return nil

	case "waf_detected":
		cw.mu.Lock()
		cw.phaseInterrupted = true
		cw.recordRecentEventLocked("WAF detected: " + e.Message)
		cw.mu.Unlock()
		vendor := safeTerminalText(e.Message)
		if vendor == "" {
			vendor = "No vendor detected"
		}
		adaptation := sessionWAFPayloadMode(e.Payload)
		if adaptation == "AUTO" {
			if payloadBool(e.Payload, "payload_adaptation_active") {
				adaptation += " (profile)"
			} else {
				adaptation += " (waiting for WAF evidence)"
			}
		}
		fmt.Fprintf(cw.outputWriter(), "%s[WAF]%s  %s%s | Payload adaptation: %s%s\n",
			bAmber, rst, cSilver, vendor, adaptation, rst)

	case "waf_traffic_adjusted":
		trafficText := trafficAdjustmentText(e.Payload)
		if !cw.acceptTrafficUpdate(trafficText) {
			return nil
		}
		cw.mu.Lock()
		cw.phaseInterrupted = true
		cw.mu.Unlock()
		fmt.Fprintf(cw.outputWriter(), "%s[TRAFFIC]%s  %s%s%s\n",
			bAmber, rst, cAmber, trafficText, rst)

	case "php2shell_assessment":
		if cw.mode == "verbose" {
			fmt.Fprintf(cw.outputWriter(), "%s[PHP2SHELL]%s  %s\n", bAmber, rst, safeTerminalText(e.Message))
		}

	case "coverage_gap":
		cw.mu.Lock()
		cw.coverageGaps++
		cw.mu.Unlock()
		if cw.mode == "verbose" {
			fmt.Fprintf(cw.outputWriter(), "%s[COVERAGE]%s  %s%s%s\n", bAmber, rst, cAmber, safeTerminalText(e.Message), rst)
		}

	case "parameter_discovery_progress":
		completed := payloadInt(e.Payload, "completed")
		total := payloadInt(e.Payload, "total")
		if total <= 0 {
			return nil
		}
		cw.mu.Lock()
		cw.parameterCompleted = completed
		cw.parameterTotal = total
		if total > cw.maxDiscovered {
			cw.maxDiscovered = total
		}
		if completed > cw.maxTested {
			cw.maxTested = completed
		}
		cw.updateProgressLocked()
		cw.mu.Unlock()
		cw.writeRunningStatus()

	case "plugin_skipped":
		cw.mu.Lock()
		cw.skipped++
		cw.mu.Unlock()
		if cw.mode == "verbose" {
			fmt.Fprintf(cw.outputWriter(), "%s[SKIP]%s  %s%s%s  %s%s%s\n", cGhost, rst, cSilver,
				safeTerminalText(fmt.Sprint(e.Payload["module"])), rst, cSlate, safeTerminalText(e.Message), rst)
		}

	case "health_snapshot":
		if !cw.interactive {
			return nil
		}
		cw.mu.Lock()
		parameterDiscoveryActive := cw.lastPhase == "parameter_discovery" && cw.lastFinished != "parameter_discovery"
		cw.mu.Unlock()
		if parameterDiscoveryActive {
			return nil
		}
		discoveredVal, _ := e.Payload["endpoints_discovered"].(float64)
		testedVal, _ := e.Payload["endpoints_tested"].(float64)
		discovered := int(discoveredVal)
		tested := int(testedVal)
		requests := payloadInt(e.Payload, "request_count")
		payloadProbes := payloadInt(e.Payload, "payload_probes")
		heapMB := payloadInt(e.Payload, "heap_mb")
		processMemoryMB := payloadInt(e.Payload, "process_memory_mb")
		memoryLimitMB := payloadInt(e.Payload, "memory_limit_mb")
		requestRate := payloadFloat(e.Payload, "request_rate")

		cw.mu.Lock()
		if discovered > cw.maxDiscovered {
			cw.maxDiscovered = discovered
		} else {
			discovered = cw.maxDiscovered
		}
		if tested > cw.maxTested {
			cw.maxTested = tested
		} else {
			tested = cw.maxTested
		}

		cw.requests = max(cw.requests, requests)
		cw.payloadProbes = payloadProbes
		if processMemoryMB > 0 {
			cw.processMemoryMB = processMemoryMB
		} else {
			cw.processMemoryMB = heapMB
		}
		cw.requestRate = requestRate
		if requestRate > cw.peakRequestRate {
			cw.peakRequestRate = requestRate
		}
		if memoryLimitMB > 0 {
			cw.memoryLimitMB = memoryLimitMB
		}

		now := time.Now()
		if now.Sub(cw.lastSnapshot) < time.Second {
			cw.mu.Unlock()
			return nil
		}
		cw.lastSnapshot = now
		cw.updateProgressLocked()
		cw.mu.Unlock()
		cw.writeRunningStatus()

	// ── Report progress ─────────────────────────────────────────────────
	case "report_generation_progress":
		cw.mu.Lock()
		reportDone := cw.reportDone
		cw.mu.Unlock()
		if reportDone {
			return nil
		}
		percent, _ := e.Payload["percent"].(float64)
		section, _ := e.Payload["section"].(string)
		if !cw.interactive {
			return nil
		}
		cw.mu.Lock()
		pages := cw.urlsCrawled
		urlLimit := cw.urlLimit
		endpoints := cw.maxDiscovered
		cw.mu.Unlock()
		counts := discoveryProgressVariants(pages, urlLimit, endpoints)[1]
		bar := progressBar(int(percent), 12)
		line := fmt.Sprintf("%sREPORT%s  %s  [%s] %s%3.0f%%%s  %s│%s  %s%s%s",
			bLavender, rst, counts, bar, bCloud, percent, rst,
			cGhost, rst, cSlate, safeTerminalText(section), rst)
		cw.writeProgressLine(line)
	}

	return nil
}
