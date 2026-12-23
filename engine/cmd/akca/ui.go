package main

import (
	"encoding/json"
	"fmt"
	"io"
	"net/url"
	"os"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/akha-security/akca/engine/internal/branding"
	"github.com/akha-security/akca/engine/internal/config"
	"github.com/charmbracelet/lipgloss"
)

const (
	version    = branding.Version
	uiWidth    = 76
	minUIWidth = 56
	maxUIWidth = 92
)

// Terminal presentation uses a restrained 256-colour palette. Unlike the old
// per-character true-colour gradients, this renders consistently in Windows
// Terminal, common Unix terminals, tmux and remote shells.

const (
	ansiReset     = "\033[0m"
	ansiBold      = "\033[1m"
	ansiDim       = "\033[2m"
	ansiItalic    = "\033[3m"
	ansiUnderline = "\033[4m"

	ansiBlue   = "\033[38;5;75m"
	ansiGreen  = "\033[38;5;78m"
	ansiYellow = "\033[38;5;221m"
	ansiRed    = "\033[38;5;203m"
	ansiCyan   = "\033[38;5;81m"
	ansiOrange = "\033[38;5;209m"
	ansiText   = "\033[38;5;252m"
	ansiMuted  = "\033[38;5;245m"
	ansiFrame  = "\033[38;5;239m"
	ansiBright = "\033[38;5;255m"
	ansiPurple = "\033[38;5;141m"
)

var (
	rst = ansiReset
	bld = ansiBold
	dm  = ansiDim
	itl = ansiItalic
	ul  = ansiUnderline

	cLavender = ansiBlue
	cMint     = ansiGreen
	cAmber    = ansiYellow
	cRose     = ansiRed
	cIce      = ansiCyan
	cPeach    = ansiOrange
	cSilver   = ansiText
	cSlate    = ansiMuted
	cGhost    = ansiFrame
	cCloud    = ansiBright
	cLilac    = ansiPurple
	cTeal     = ansiCyan
	cSky      = ansiBlue
	cCoral    = ansiRed
	cFrost    = ansiCyan

	bLavender = ansiBold + ansiBlue
	bMint     = ansiBold + ansiGreen
	bAmber    = ansiBold + ansiYellow
	bRose     = ansiBold + ansiRed
	bIce      = ansiBold + ansiCyan
	bPeach    = ansiBold + ansiOrange
	bCloud    = ansiBold + ansiBright
	bLilac    = ansiBold + ansiPurple
	bTeal     = ansiBold + ansiCyan
	bCoral    = ansiBold + ansiRed

	activeUIWidth      = uiWidth
	colorOutputEnabled = true
)

func enableColors() {
	colorOutputEnabled = true
	rst, bld, dm, itl, ul = ansiReset, ansiBold, ansiDim, ansiItalic, ansiUnderline
	cLavender, cMint, cAmber, cRose, cIce = ansiBlue, ansiGreen, ansiYellow, ansiRed, ansiCyan
	cPeach, cSilver, cSlate, cGhost, cCloud = ansiOrange, ansiText, ansiMuted, ansiFrame, ansiBright
	cLilac, cTeal, cSky, cCoral, cFrost = ansiPurple, ansiCyan, ansiBlue, ansiRed, ansiCyan
	bLavender, bMint, bAmber = ansiBold+ansiBlue, ansiBold+ansiGreen, ansiBold+ansiYellow
	bRose, bIce, bPeach = ansiBold+ansiRed, ansiBold+ansiCyan, ansiBold+ansiOrange
	bCloud, bLilac, bTeal, bCoral = ansiBold+ansiBright, ansiBold+ansiPurple, ansiBold+ansiCyan, ansiBold+ansiRed
}

func disableColors() {
	colorOutputEnabled = false
	rst, bld, dm, itl, ul = "", "", "", "", ""
	cLavender, cMint, cAmber, cRose, cIce = "", "", "", "", ""
	cPeach, cSilver, cSlate, cGhost, cCloud = "", "", "", "", ""
	cLilac, cTeal, cSky, cCoral, cFrost = "", "", "", "", ""
	bLavender, bMint, bAmber, bRose, bIce = "", "", "", "", ""
	bPeach, bCloud, bLilac, bTeal, bCoral = "", "", "", "", ""
}

func interactiveOutput() bool {
	return isTTY() && os.Getenv("CI") == "" && !strings.EqualFold(os.Getenv("TERM"), "dumb")
}

func configureTerminalStyle() {
	enableColors()
	activeUIWidth = uiWidth
	if columns := terminalColumns(os.Stderr); columns > 0 {
		activeUIWidth = max(minUIWidth, min(maxUIWidth, columns-4))
	}
	_, noColor := os.LookupEnv("NO_COLOR")
	if noColor || !interactiveOutput() || !enableVirtualTerminal(os.Stderr) {
		disableColors()
	}
}

func currentUIWidth() int {
	return max(minUIWidth, min(maxUIWidth, activeUIWidth))
}

// Box drawing primitives shared by every interactive panel.
const (
	boxTL = "╭" // top-left
	boxTR = "╮" // top-right
	boxBL = "╰" // bottom-left
	boxBR = "╯" // bottom-right
	boxH  = "─" // horizontal
	boxV  = "│" // vertical
	boxML = "├" // middle-left
	boxMR = "┤" // middle-right
)

func boxLine(left, fill, right string, width int) string {
	return cGhost + left + strings.Repeat(fill, width+2) + right + rst
}

func boxTextWithBorder(text string, width int, borderColor string) string {
	text = truncateANSI(text, width)
	visLen := visibleLen(text)
	padding := width - visLen
	return borderColor + boxV + rst + " " + text + strings.Repeat(" ", padding) + " " + borderColor + boxV + rst
}

func boxText(text string, width int) string {
	return boxTextWithBorder(text, width, cGhost)
}

func visibleLen(s string) int {
	width := 0
	for i := 0; i < len(s); {
		if s[i] == '\033' {
			i = ansiSequenceEnd(s, i)
			continue
		}
		r, size := utf8.DecodeRuneInString(s[i:])
		if r == utf8.RuneError && size == 1 {
			i++
			width++
			continue
		}
		width += runeDisplayWidth(r)
		i += size
	}
	return width
}

func ansiSequenceEnd(s string, start int) int {
	if start < 0 || start >= len(s) || s[start] != '\033' {
		return start + 1
	}
	if start+1 >= len(s) {
		return len(s)
	}
	switch s[start+1] {
	case '[': // CSI: parameters/intermediates followed by a final byte.
		for i := start + 2; i < len(s); i++ {
			if s[i] >= 0x40 && s[i] <= 0x7e {
				return i + 1
			}
		}
		return len(s)
	case ']', 'P', 'X', '^', '_': // OSC/DCS/SOS/PM/APC: BEL or ST terminates.
		for i := start + 2; i < len(s); i++ {
			if s[i] == '\a' {
				return i + 1
			}
			if s[i] == '\033' && i+1 < len(s) && s[i+1] == '\\' {
				return i + 2
			}
		}
		return len(s)
	default:
		return min(len(s), start+2)
	}
}

func runeDisplayWidth(r rune) int {
	if r == 0 || unicode.IsControl(r) || unicode.In(r, unicode.Mn, unicode.Me, unicode.Cf) {
		return 0
	}
	// Broad East Asian and emoji ranges are rendered as two cells by modern
	// terminals. Keeping this local avoids a heavy UI dependency.
	if r >= 0x1100 && (r <= 0x115f || r == 0x2329 || r == 0x232a ||
		(r >= 0x2e80 && r <= 0xa4cf && r != 0x303f) ||
		(r >= 0xac00 && r <= 0xd7a3) || (r >= 0xf900 && r <= 0xfaff) ||
		(r >= 0xfe10 && r <= 0xfe19) || (r >= 0xfe30 && r <= 0xfe6f) ||
		(r >= 0xff00 && r <= 0xff60) || (r >= 0xffe0 && r <= 0xffe6) ||
		(r >= 0x1f300 && r <= 0x1faff) || (r >= 0x20000 && r <= 0x3fffd)) {
		return 2
	}
	return 1
}

// padToWidth pads a visible string to the given width
func padToWidth(s string, width int) string {
	s = truncateANSI(s, width)
	vl := visibleLen(s)
	if vl >= width {
		return s
	}
	return s + strings.Repeat(" ", width-vl)
}

// safeTerminalText keeps untrusted target data from breaking panels or
// injecting terminal control sequences. Whitespace is collapsed so every
// value stays on the line owned by the renderer.
func safeTerminalText(s string) string {
	var b strings.Builder
	for i := 0; i < len(s); {
		if s[i] == '\033' {
			i = ansiSequenceEnd(s, i)
			continue
		}
		r, size := utf8.DecodeRuneInString(s[i:])
		if r == utf8.RuneError && size == 1 {
			i++
			continue
		}
		i += size
		switch {
		case r == '\n' || r == '\r' || r == '\t':
			b.WriteByte(' ')
		case unicode.IsControl(r) || unicode.In(r, unicode.Cf):
			continue
		default:
			b.WriteRune(r)
		}
	}
	return strings.Join(strings.Fields(b.String()), " ")
}

func truncateText(s string, width int) string {
	if width <= 0 {
		return ""
	}
	if visibleLen(s) <= width {
		return s
	}
	if width == 1 {
		return "…"
	}
	var b strings.Builder
	used := 0
	for _, r := range s {
		rw := runeDisplayWidth(r)
		if used+rw > width-1 {
			break
		}
		b.WriteRune(r)
		used += rw
	}
	return b.String() + "…"
}

func truncateANSI(s string, width int) string {
	if width <= 0 {
		return ""
	}
	if visibleLen(s) <= width {
		return s
	}
	if width == 1 {
		return "…" + rst
	}
	var b strings.Builder
	used := 0
	for i := 0; i < len(s); {
		if s[i] == '\033' {
			end := ansiSequenceEnd(s, i)
			b.WriteString(s[i:end])
			i = end
			continue
		}
		r, size := utf8.DecodeRuneInString(s[i:])
		rw := runeDisplayWidth(r)
		if used+rw > width-1 {
			break
		}
		b.WriteString(s[i : i+size])
		used += rw
		i += size
	}
	b.WriteRune('…')
	b.WriteString(rst)
	return b.String()
}

func isTTY() bool {
	info, err := os.Stderr.Stat()
	return err == nil && info.Mode()&os.ModeCharDevice != 0
}

func panelTitle(title, status string, width int, color string) string {
	title = safeTerminalText(title)
	status = safeTerminalText(status)
	inner := width + 2
	right := ""
	if status != "" {
		right = " " + status + " ─"
	}
	maxTitle := inner - visibleLen(right) - 4
	if maxTitle < 1 {
		maxTitle = 1
	}
	left := "─ " + truncateText(title, maxTitle) + " "
	fill := inner - visibleLen(left) - visibleLen(right)
	if fill < 0 {
		fill = 0
	}
	return color + boxTL + left + strings.Repeat(boxH, fill) + right + boxTR + rst
}

func panelDivider(width int, color string) string {
	return color + boxML + strings.Repeat(boxH, width+2) + boxMR + rst
}

func panelBottom(width int, color string) string {
	return color + boxBL + strings.Repeat(boxH, width+2) + boxBR + rst
}

func panelDetail(label, value string, width int, valueColor string) string {
	return panelDetailWithBorder(label, value, width, valueColor, cGhost)
}

func panelDetailWithBorder(label, value string, width int, valueColor, borderColor string) string {
	label = truncateText(safeTerminalText(label), 10)
	value = safeTerminalText(value)
	return boxTextWithBorder(fmt.Sprintf(" %s%-10s%s  %s%s%s", cSlate, label, rst, valueColor, value, rst), width, borderColor)
}

// BANNER — the original AKCA block wordmark.

var akcaASCII = []string{
	` █████╗ ██╗  ██╗ ██████╗ █████╗ `,
	`██╔══██╗██║ ██╔╝██╔════╝██╔══██╗`,
	`███████║█████╔╝ ██║     ███████║`,
	`██╔══██║██╔═██╗ ██║     ██╔══██║`,
	`██║  ██║██║  ██╗╚██████╗██║  ██║`,
	`╚═╝  ╚═╝╚═╝  ╚═╝ ╚═════╝╚═╝  ╚═╝`,
}

func printASCIIWordmark(w io.Writer) {
	type rgb struct{ r, g, b int }
	lineColors := []rgb{
		{180, 167, 214},
		{165, 175, 212},
		{145, 185, 208},
		{125, 195, 205},
		{110, 200, 200},
		{100, 205, 195},
	}
	for i, line := range akcaASCII {
		c := lineColors[i]
		fmt.Fprintln(w, gradient(line, c.r, c.g, c.b, c.r+30, c.g+15, c.b-10))
	}
}

func gradient(value string, r1, g1, b1, r2, g2, b2 int) string {
	if !colorOutputEnabled {
		return value
	}
	runes := []rune(value)
	if len(runes) <= 1 {
		return fmt.Sprintf("\033[38;2;%d;%d;%dm%s%s", r1, g1, b1, value, rst)
	}
	var b strings.Builder
	for i, ch := range runes {
		t := float64(i) / float64(len(runes)-1)
		r := int(float64(r1) + t*float64(r2-r1))
		g := int(float64(g1) + t*float64(g2-g1))
		blue := int(float64(b1) + t*float64(b2-b1))
		fmt.Fprintf(&b, "\033[38;2;%d;%d;%dm%c", r, g, blue, ch)
	}
	b.WriteString(rst)
	return b.String()
}

func printBanner() {
	w := currentUIWidth()
	fmt.Fprintln(os.Stderr)
	printASCIIWordmark(os.Stderr)
	fmt.Fprintf(os.Stderr, "\n%s◆%s  %s%s%s  %s%s%s\n", bLavender, rst, bCloud, branding.ProductName, rst, cGhost, branding.VersionLabel, rst)
	fmt.Fprintf(os.Stderr, "%s%s%s\n\n", cGhost, strings.Repeat(boxH, w+4), rst)
}

func printCompactBanner() {
	fmt.Fprintln(os.Stderr)
	printASCIIWordmark(os.Stderr)
	fmt.Fprintf(os.Stderr, "%s %s\n", branding.ProductName, branding.VersionLabel)
}

func printVersion() {
	fmt.Fprintln(os.Stderr)
	printASCIIWordmark(os.Stderr)
	fmt.Printf("%s %s\n", branding.ProductName, branding.VersionLabel)
	fmt.Printf("Build %s\n", branding.BuildIdentity())
}

type helpEntry struct {
	flag string
	desc string
}

func wrapText(text string, width int) []string {
	text = safeTerminalText(text)
	if text == "" {
		return []string{""}
	}
	if width < 8 {
		width = 8
	}
	var lines []string
	var line string
	for _, word := range strings.Fields(text) {
		if visibleLen(word) > width {
			if line != "" {
				lines = append(lines, line)
				line = ""
			}
			for visibleLen(word) > width {
				part := truncateText(word, width)
				part = strings.TrimSuffix(part, "…")
				if part == "" {
					break
				}
				lines = append(lines, part)
				word = strings.TrimPrefix(word, part)
			}
		}
		candidate := word
		if line != "" {
			candidate = line + " " + word
		}
		if visibleLen(candidate) > width {
			lines = append(lines, line)
			line = word
		} else {
			line = candidate
		}
	}
	if line != "" {
		lines = append(lines, line)
	}
	return lines
}

func printHelpSection(title string, entries []helpEntry) {
	w := currentUIWidth()
	labelWidth := min(28, max(20, w/3))
	descWidth := max(24, w-labelWidth-4)
	fmt.Fprintf(os.Stderr, "%s%s%s  %s%s%s\n", bLavender, strings.ToUpper(title), rst,
		cGhost, strings.Repeat(boxH, max(2, w-visibleLen(title)-2)), rst)
	for _, entry := range entries {
		wrapped := wrapText(entry.desc, descWidth)
		if visibleLen(entry.flag) > labelWidth {
			fmt.Fprintf(os.Stderr, "  %s%s%s\n", cIce, entry.flag, rst)
			for _, line := range wrapped {
				fmt.Fprintf(os.Stderr, "  %-*s  %s%s%s\n", labelWidth, "", cSilver, line, rst)
			}
			continue
		}
		for i, line := range wrapped {
			label := ""
			if i == 0 {
				label = entry.flag
			}
			fmt.Fprintf(os.Stderr, "  %s%-*s%s  %s%s%s\n", cIce, labelWidth, label, rst, cSilver, line, rst)
		}
	}
	fmt.Fprintln(os.Stderr)
}

// HELP — concise by default, exhaustive with --help.

func printShortUsage() {
	printCompactBanner()
	fmt.Fprintf(os.Stderr, "\n%sUSAGE%s\n", bLavender, rst)
	fmt.Fprintf(os.Stderr, "  %sakca -u <url> [options]%s\n", bCloud, rst)
	fmt.Fprintf(os.Stderr, "  %sakca replay --finding <id>%s\n", bCloud, rst)
	fmt.Fprintf(os.Stderr, "  %sakca benchmark [--strict]%s\n\n", bCloud, rst)

	printHelpSection("Core options", []helpEntry{
		{"-u, --url <url>", "Target base URL (e.g. https://target.com)"},
		{"-m, --mode <mode>", "Scan mode: sql, xss, api, graphql, rce, php2shell, ssrf, auth, passive, full"},
		{"-o, --output <file>", "Report output file path"},
		{"-f, --format <type>", "html, json, markdown, csv or sarif (default: html)"},
		{"-t, --template <kind>", "internal, hackerone (h1), bugcrowd (bc), executive or appendix"},
		{"--ui <addr>", "Start loopback live scan dashboard (e.g. 127.0.0.1:8787)"},
		{"-c, --cookie <str>", "Authentication cookie string"},
		{"-H, --header <hdr>", "Custom HTTP header (repeatable)"},
		{"-p, --proxy <url>", "Upstream HTTP/S proxy (e.g. http://127.0.0.1:8080)"},
		{"-k, --insecure", "Skip TLS/SSL certificate verification"},
		{"-v, --verbose", "Show detailed diagnostic logs and skipped checks"},
		{"-q, --quiet", "Machine-friendly lifecycle and finding lines"},
		{"-h", "Show this concise help"},
		{"--help", "Show the complete command reference"},
	})

	fmt.Fprintf(os.Stderr, "%sExamples%s\n", bLavender, rst)
	fmt.Fprintf(os.Stderr, "  %sakca -u https://example.com -m sql,xss%s\n", cSilver, rst)
	fmt.Fprintf(os.Stderr, "  %sakca replay --finding 42%s\n\n", cSilver, rst)
	fmt.Fprintf(os.Stderr, "%sUse 'akca --help' for every scan budget and advanced option.%s\n\n", cSlate, rst)
}

func printDetailedUsage() {
	if interactiveOutput() {
		printBanner()
	} else {
		printCompactBanner()
	}

	fmt.Fprintf(os.Stderr, "%sUSAGE%s\n", bLavender, rst)
	fmt.Fprintf(os.Stderr, "  %sakca -u <url> [options]%s\n", bCloud, rst)
	fmt.Fprintf(os.Stderr, "  %sakca replay --finding <id>%s\n", bCloud, rst)
	fmt.Fprintf(os.Stderr, "  %sakca benchmark [--strict]%s\n\n", bCloud, rst)

	printHelpSection("Target and authentication", []helpEntry{
		{"-u, --url <url>", "Scan one target URL"},
		{"-r, --resume <id>", "Resume an interrupted scan from its checkpoint"},
		{"-c, --cookie <value>", "Session Cookie header"},
		{"-H, --header <value>", "Custom Name: Value request header; repeatable"},
		{"-p, --proxy <url>", "Route HTTP/S traffic through an upstream proxy"},
		{"-k, --insecure", "Skip target TLS certificate verification"},
		{"--api-spec <path>", "Import OpenAPI 3.1, RAML/ZIP, Postman, HAR, WSDL, GraphQL or protobuf; repeatable"},
	})

	printHelpSection("Scan modes", []helpEntry{
		{"full", "Comprehensive active and passive assessment (default)"},
		{"sql, sqli", "SQL and NoSQL injection"},
		{"xss", "Reflected, DOM, stored and blind XSS"},
		{"api", "REST/JSON, schema, BOLA/IDOR and mass assignment"},
		{"graphql, gql", "GraphQL schema and operation security"},
		{"rce, injection", "Command injection, SSTI and deserialization"},
		{"php2shell", "PHP2Shell passive assessment plus authorized active crash-signal checks"},
		{"ssrf, oast", "SSRF, XXE and out-of-band verification"},
		{"auth, privesc", "Authentication, authorization, CSRF and session checks"},
		{"passive, recon", "Non-mutating reconnaissance and exposure analysis"},
		{"fuzz, discovery", "Path, archive and source-disclosure discovery"},
		{"-m <a,b,c>", "Combine modes with commas"},
	})

	printHelpSection("Traffic and budgets", []helpEntry{
		{"--rate-limit <n>", "Maximum requests per second"},
		{"--per-host-rate <n>", "Maximum requests per second for one host"},
		{"--concurrency <n>", "Maximum concurrent workers"},
		{"--per-host-concurrency <n>", "Maximum concurrent workers for one host"},
		{"--max-pages <n>", "Maximum crawled URLs; 0 means unlimited"},
		{"--max-endpoints <n>", "Maximum retained endpoints; 0 means unlimited"},
		{"--max-depth <n>", "Optional crawl depth cap; 0 means unlimited"},
		{"--crawler-budget <n>", "Discovery request budget; 0 means unlimited"},
		{"--request-budget <n>", "Maximum total requests; 0 means unlimited"},
		{"--requests-per-target <n>", "Optional module budget per discovered URL/method; default 0 means unlimited"},
		{"--time-budget <duration>", "Maximum duration such as 30m or 2h; 0 means unlimited"},
		{"--memory-limit <mb>", "Process memory limit; 0 means automatic"},
		{"--include-linked-api-subdomains", "Also crawl linked API/service subdomains under the same root"},
		{"--scan-id <id>", "Optional deterministic scan identifier for automation; generated automatically by default"},
	})

	printHelpSection("Engine", []helpEntry{
		{"--waf-evasion", "Enable payload adaptation even without a detected WAF (default: auto)"},
		{"--no-waf-evasion", "Disable automatic WAF payload adaptation"},
		{"--waf-bypass-headers", "Opt into additional WAF header/protocol mutations"},
		{"--ssti-sandbox-bypass", "Opt into intrusive SSTI sandbox-bypass probes on fingerprinted stacks"},
		{"--php2shell-active", "Compatibility flag; full scans include the bounded PHP2Shell memory-signature check automatically"},
		{"--force-active-url <url>", "Include an exact static/ambiguous URL in active tests (repeatable; scope and unavailable-resource checks still apply)"},
		{"--no-oast", "Disable DNS/HTTP out-of-band probes"},
		{"--oast-server <urls>", "Custom OAST server APIs in priority order"},
		{"--oast-domain <domain>", "Enable built-in self-hosted OAST listener for this domain"},
		{"--oast-http-addr <addr>", "Self-hosted OAST HTTP bind address (default: :8080)"},
		{"--oast-dns-addr <addr>", "Self-hosted OAST DNS bind address (optional)"},
		{"--oast-wait <seconds>", "Final callback collection window (default: 60)"},
		{"--role-b-cookie <cookie>", "Secondary user cookies for automatic IDOR cross-replay"},
		{"--role-b-header <k:v>", "Secondary user header for automatic IDOR (repeatable)"},
		{"--admin-cookie <cookie>", "Admin cookies for automatic BFLA privilege matrix"},
		{"--admin-header <k:v>", "Admin header for automatic BFLA (repeatable)"},
		{"--no-fuzzing", "Disable path and directory fuzzing"},
		{"--no-js", "Disable JavaScript and AST analysis"},
	})

	printHelpSection("Output", []helpEntry{
		{"-o, --output <path>", "Report destination; use - to write the report to stdout"},
		{"-f, --format <type>", "html, json, markdown, csv or sarif (default: html)"},
		{"-t, --template <kind>", "internal, hackerone (h1), bugcrowd (bc), executive or appendix"},
		{"--ui <addr>", "Start loopback live scan dashboard (e.g. 127.0.0.1:8787)"},
		{"--no-redact", "Export full unmasked data/tokens in reports (always enabled)"},
		{"--redact", "Accepted for compatibility; redaction is disabled"},
		{"--notify-webhook <url>", "Send confirmed finding alerts to a webhook after scan completion"},
		{"--notify-type <kind>", "Webhook format: generic, slack, discord, or telegram"},
		{"--notify-min-severity <lvl>", "Minimum severity for webhook alerts: critical, high, medium, low"},
		{"-v, --verbose", "Detailed diagnostics and skipped checks"},
		{"-q, --quiet", "Stable machine-friendly lifecycle and finding output"},
		{"NO_COLOR=1", "Disable ANSI styling"},
		{"--version", "Print the version"},
		{"-h", "Print concise help"},
		{"--help", "Print this complete reference"},
	})

	printHelpSection("Commands", []helpEntry{
		{"report [--scan-id <id>]", "Export report or --integration payload (jira, github_issues, defectdojo, slack, teams, waf)"},
		{"proxy --target <url>", "Start scope-enforced intercepting proxy recording to the local DB"},
		{"diff <scan1> <scan2>", "Compare findings between two recorded scans"},
		{"history [--limit <n>]", "List recent scans from the local SQLite database"},
		{"replay --finding <id>", "Replay and re-verify stored evidence"},
		{"benchmark [--strict]", "Run the observed quality gate benchmark"},
		{"init [-o akca.yaml]", "Create a starter scan configuration file"},
		{"completion <shell>", "Generate bash, zsh, or powershell completion script"},
		{"help", "Print this command reference"},
		{"version", "Print the version"},
	})

	printHelpSection("Examples", []helpEntry{
		{"akca -u https://target.test", "Full assessment"},
		{"akca -u https://target.test -m sql,xss", "Combined injection modes"},
		{"akca -u target.test -p http://127.0.0.1:8080 -k", "Proxy-routed test"},
	})
}

// ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
//  SEVERITY BADGES — Unicode Badge System
// ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━

func severityBadge(sev string) string {
	switch sev {
	case "critical":
		return fmt.Sprintf("%s ◈ CRITICAL %s", bCoral, rst)
	case "high":
		return fmt.Sprintf("%s ◆ HIGH %s", bRose, rst)
	case "medium":
		return fmt.Sprintf("%s ◇ MEDIUM %s", bAmber, rst)
	case "low":
		return fmt.Sprintf("%s ○ LOW %s", bIce, rst)
	default:
		return fmt.Sprintf("%s · INFO %s", cSlate, rst)
	}
}

func severityColor(sev string) string {
	switch sev {
	case "critical":
		return bCoral
	case "high":
		return bRose
	case "medium":
		return bAmber
	case "low":
		return bIce
	default:
		return cSlate
	}
}

func confidenceColor(conf string) string {
	switch strings.ToLower(conf) {
	case "confirmed":
		return bMint
	case "high", "highconfidence":
		return cMint
	case "potential":
		return cAmber
	case "needsmanualreview":
		return cIce
	default:
		return cSlate
	}
}

func findingStatus(confidence string) (glyph, label, color string, confirmed bool) {
	switch strings.ToLower(strings.TrimSpace(confidence)) {
	case "confirmed":
		return "◆", "CONFIRMED", bMint, true
	case "highconfidence":
		return "◇", "HIGH CONFIDENCE", cMint, false
	case "potential":
		return "◇", "CANDIDATE", cAmber, false
	case "needsmanualreview":
		return "◇", "MANUAL REVIEW", cIce, false
	default:
		return "◇", "DETECTED", cSlate, false
	}
}

func payloadFloat(payload map[string]interface{}, key string) float64 {
	value, ok := payload[key]
	if !ok {
		return 0
	}
	switch number := value.(type) {
	case float64:
		return number
	case float32:
		return float64(number)
	case int:
		return float64(number)
	case int64:
		return float64(number)
	case json.Number:
		parsed, _ := number.Float64()
		return parsed
	default:
		return 0
	}
}

func payloadBool(payload map[string]interface{}, key string) bool {
	value, _ := payload[key].(bool)
	return value
}

func findingProof(signal string, payload map[string]interface{}) string {
	if payloadBool(payload, "oast_confirmed") {
		return "Correlated OAST callback received"
	}
	if payloadBool(payload, "timing_confirmed") {
		return "Paired timing controls passed"
	}
	switch strings.ToLower(signal) {
	case "error_based":
		return "Database error fingerprint reproduced"
	case "boolean_differential", "boolean_length":
		return "Boolean true/false differential reproduced"
	case "union_signal", "stacked_differential":
		return "Typed SQL response differential reproduced"
	case "timing_differential", "stacked_timing", "delayed_timing_confirmed":
		return "Timing signal requires manual reproduction"
	default:
		return strings.ReplaceAll(strings.TrimSpace(signal), "_", " ")
	}
}

func sessionOASTStatus(payload map[string]interface{}) (string, string) {
	if payloadBool(payload, "oast_enabled") {
		return "Ready", bMint
	}
	return "Disabled", cGhost
}

func payloadTargets(payload map[string]interface{}) string {
	var clean []string
	switch targets := payload["targets"].(type) {
	case []string:
		for _, target := range targets {
			if value := safeTerminalText(target); value != "" {
				clean = append(clean, value)
			}
		}
	case []interface{}:
		for _, target := range targets {
			if value := safeTerminalText(fmt.Sprint(target)); value != "" {
				clean = append(clean, value)
			}
		}
	case string:
		if value := safeTerminalText(targets); value != "" {
			return value
		}
	}
	if len(clean) == 1 {
		return clean[0]
	} else if len(clean) > 1 {
		first := clean[0]
		u, err := url.Parse(first)
		if err == nil && u.Hostname() != "" {
			parts := strings.Split(u.Hostname(), ".")
			if len(parts) >= 2 {
				root := parts[len(parts)-2] + "." + parts[len(parts)-1]
				return fmt.Sprintf("*.%s (%d Live Subdomains)", root, len(clean))
			}
		}
		return fmt.Sprintf("%s (+%d Subdomains)", first, len(clean)-1)
	}
	return "unknown target"
}

var (
	sessionBorder = lipgloss.Border{
		Top:         "─",
		Bottom:      "─",
		Left:        "│",
		Right:       "│",
		TopLeft:     "╭",
		TopRight:    "╮",
		BottomLeft:  "╰",
		BottomRight: "╯",
		MiddleLeft:  "├",
		MiddleRight: "┤",
		Middle:      "─",
	}

	sessionColorBorder  = lipgloss.Color("#28333f")
	sessionColorLabel   = lipgloss.Color("#5c6f80")
	sessionColorFact    = lipgloss.Color("#d9e2ea")
	sessionColorConfig  = lipgloss.Color("#2dd4bf")
	sessionColorSuccess = lipgloss.Color("#4ade80")
)

func sessionGridCell(style lipgloss.Style, text string, width int) string {
	text = truncateText(safeTerminalText(text), width)
	return style.Width(width).Render(text)
}

func sessionFramedRow(content string, innerWidth int) string {
	borderStyle := lipgloss.NewStyle().Foreground(sessionColorBorder)
	padded := lipgloss.NewStyle().Width(innerWidth).Render(content)
	return borderStyle.Render(sessionBorder.Left) + " " + padded + " " + borderStyle.Render(sessionBorder.Right)
}

func scanSessionPanel(payload map[string]interface{}) string {
	w := currentUIWidth()
	innerWidth := w

	rate := payloadFloat(payload, "global_rate_limit")
	maxPages := payloadInt(payload, "max_pages")
	maxEndpoints := payloadInt(payload, "max_endpoints")
	maxDepth := payloadInt(payload, "max_depth")
	requestBudget := payloadInt(payload, "request_budget")
	oastStatus, _ := sessionOASTStatus(payload)
	profile := safeTerminalText(fmt.Sprint(payload["scan_profile"]))
	if profile == "" || profile == "<nil>" {
		profile = safeTerminalText(fmt.Sprint(payload["scan_intensity"]))
	}
	if profile == "" || profile == "<nil>" {
		profile = "Full Scan"
	}
	if strings.EqualFold(profile, "FullBugBounty") {
		profile = "Full Scan"
	}

	discovery := sessionDiscoverySummary(maxPages, maxEndpoints, maxDepth)
	traffic := "Adaptive"
	if rate > 0 {
		traffic = fmt.Sprintf("%.0f req/s", rate)
	}
	requests := "Uncapped"
	if requestBudget > 0 {
		requests = shortSessionCount(requestBudget) + " cap"
	}
	memory := sessionMemorySummary(payload)
	engine := sessionEngineSummary(payload)
	auth := "Anonymous"
	if payloadBool(payload, "auth_configured") {
		auth = "Authenticated"
	}
	transport := sessionTransportSummary(payload)
	wafMode := sessionWAFPayloadMode(payload)

	borderStyle := lipgloss.NewStyle().Foreground(sessionColorBorder)
	labelStyle := lipgloss.NewStyle().Foreground(sessionColorLabel).Bold(true)
	factStyle := lipgloss.NewStyle().Foreground(sessionColorFact)
	configStyle := lipgloss.NewStyle().Foreground(sessionColorConfig)
	successStyle := lipgloss.NewStyle().Foreground(sessionColorSuccess)

	// 1. Top border with inset title on the left and status chip on the right
	title := "SCAN SESSION"
	status := "● ACTIVE"
	if elapsed, ok := payload["elapsed"].(string); ok && strings.TrimSpace(elapsed) != "" {
		status = "● ACTIVE " + strings.TrimSpace(elapsed)
	} else if elSec := payloadInt(payload, "elapsed_seconds"); elSec > 0 {
		status = fmt.Sprintf("● ACTIVE %02d:%02d", elSec/60, elSec%60)
	}
	titleRendered := lipgloss.NewStyle().Foreground(sessionColorFact).Bold(true).Render(title)
	statusRendered := successStyle.Bold(true).Render(status)

	topInner := innerWidth + 2
	leftFixed := "─ " + title + " "
	rightFixed := " " + status + " ─"
	fillLen := topInner - lipgloss.Width(leftFixed) - lipgloss.Width(rightFixed)
	if fillLen < 0 {
		fillLen = 0
	}
	topLine := borderStyle.Render(sessionBorder.TopLeft+sessionBorder.Top+" ") +
		titleRendered +
		borderStyle.Render(" "+strings.Repeat(sessionBorder.Top, fillLen)+" ") +
		statusRendered +
		borderStyle.Render(" "+sessionBorder.Top+sessionBorder.TopRight)

	// 2. Hero row: 3px-wide accent bar next to TARGET label and URL
	heroBar := configStyle.Render("▌")
	heroLabel := heroBar + " " + labelStyle.Render("TARGET")
	heroLabelLine := sessionFramedRow(heroLabel, innerWidth)

	maxTargetWidth := innerWidth - 3
	safeTarget := truncateText(safeTerminalText(payloadTargets(payload)), maxTargetWidth)
	heroURL := heroBar + " " + factStyle.Bold(true).Render(safeTarget)
	heroValueLine := sessionFramedRow(heroURL, innerWidth)

	var resolvedLine string
	if resolved, ok := payload["resolved_info"].(string); ok && strings.TrimSpace(resolved) != "" {
		safeResolved := truncateText(safeTerminalText(resolved), maxTargetWidth)
		resolvedContent := "  " + lipgloss.NewStyle().Foreground(sessionColorLabel).Render(safeResolved)
		resolvedLine = sessionFramedRow(resolvedContent, innerWidth)
	}

	// 3. Divider
	divider := borderStyle.Render(sessionBorder.MiddleLeft + strings.Repeat(sessionBorder.Middle, innerWidth+2) + sessionBorder.MiddleRight)

	// 4. 3x3 Grid
	const gap = 2
	avail := max(3, innerWidth-gap*2)
	col1Width := avail / 3
	col2Width := avail / 3
	col3Width := avail - col1Width - col2Width
	spacer := strings.Repeat(" ", gap)

	gridRow := func(c1, c2, c3 string) string {
		return lipgloss.JoinHorizontal(lipgloss.Top, c1, spacer, c2, spacer, c3)
	}

	// Row 1: Profile | Crawl | OAST
	row1Labels := gridRow(
		sessionGridCell(labelStyle, "PROFILE", col1Width),
		sessionGridCell(labelStyle, "CRAWL", col2Width),
		sessionGridCell(labelStyle, "OAST", col3Width),
	)
	row1LabelLine := sessionFramedRow(row1Labels, innerWidth)

	oastValStyle := successStyle
	oastDisplay := "● OAST " + oastStatus
	if oastStatus != "Ready" {
		oastValStyle = lipgloss.NewStyle().Foreground(sessionColorLabel)
		oastDisplay = "○ OAST " + oastStatus
	}
	row1Values := gridRow(
		sessionGridCell(configStyle, profile, col1Width),
		sessionGridCell(configStyle, discovery, col2Width),
		sessionGridCell(oastValStyle, oastDisplay, col3Width),
	)
	row1ValueLine := sessionFramedRow(row1Values, innerWidth)

	// Row 2: Rate | Requests | RAM
	row2Labels := gridRow(
		sessionGridCell(labelStyle, "RATE", col1Width),
		sessionGridCell(labelStyle, "REQUESTS", col2Width),
		sessionGridCell(labelStyle, "RAM", col3Width),
	)
	row2LabelLine := sessionFramedRow(row2Labels, innerWidth)

	row2Values := gridRow(
		sessionGridCell(factStyle, traffic, col1Width),
		sessionGridCell(factStyle, requests, col2Width),
		sessionGridCell(successStyle, memory, col3Width),
	)
	row2ValueLine := sessionFramedRow(row2Values, innerWidth)

	// Row 3: Engine | Auth | Transport
	row3Labels := gridRow(
		sessionGridCell(labelStyle, "ENGINE", col1Width),
		sessionGridCell(labelStyle, "AUTH", col2Width),
		sessionGridCell(labelStyle, "TRANSPORT", col3Width),
	)
	row3LabelLine := sessionFramedRow(row3Labels, innerWidth)

	row3Values := gridRow(
		sessionGridCell(configStyle, engine, col1Width),
		sessionGridCell(factStyle, auth, col2Width),
		sessionGridCell(factStyle, transport, col3Width),
	)
	row3ValueLine := sessionFramedRow(row3Values, innerWidth)

	// 5. Bottom border
	bottomLine := borderStyle.Render(sessionBorder.BottomLeft + strings.Repeat(sessionBorder.Bottom, innerWidth+2) + sessionBorder.BottomRight)

	lines := []string{
		topLine,
		heroLabelLine,
		heroValueLine,
	}
	if resolvedLine != "" {
		lines = append(lines, resolvedLine)
	}
	lines = append(lines,
		divider,
		row1LabelLine,
		row1ValueLine,
		row2LabelLine,
		row2ValueLine,
		row3LabelLine,
		row3ValueLine,
		sessionFramedRow(labelStyle.Render("PAYLOAD ADAPTATION")+"  "+configStyle.Render(wafMode), innerWidth),
		bottomLine,
	)

	return lipgloss.JoinVertical(lipgloss.Left, lines...) + "\n\n"
}

func sessionDiscoverySummary(maxPages, maxEndpoints, maxDepth int) string {
	switch {
	case maxPages <= 0 && maxEndpoints <= 0 && maxDepth <= 0:
		return "Exhaustive"
	case maxPages <= 0 && maxEndpoints <= 0:
		return fmt.Sprintf("Depth %d", maxDepth)
	case maxPages > 0:
		if maxDepth > 0 {
			return fmt.Sprintf("%s pages · depth %d", formattedCount(maxPages), maxDepth)
		}
		return fmt.Sprintf("%s pages", formattedCount(maxPages))
	default:
		return fmt.Sprintf("%s endpoint cap", shortSessionCount(maxEndpoints))
	}
}

func sessionMemorySummary(payload map[string]interface{}) string {
	limit := payloadInt(payload, "memory_limit_mb")
	available := payloadInt(payload, "detected_available_memory_mb")
	total := payloadInt(payload, "detected_total_memory_mb")
	if limit <= 0 {
		if total > 0 {
			return shortMemory(total) + " Total"
		}
		return "System managed"
	}
	if total > 0 {
		return fmt.Sprintf("%s Scan / %s Total", shortMemory(limit), shortMemory(total))
	}
	if available > 0 {
		return fmt.Sprintf("%s Scan / %s free", shortMemory(limit), shortMemory(available))
	}
	if safeTerminalText(fmt.Sprint(payload["memory_limit_source"])) == "manual" {
		return shortMemory(limit) + " Scan max"
	}
	return shortMemory(limit) + " Scan max"
}

func shortMemory(mb int) string {
	if mb >= 1024 {
		return fmt.Sprintf("%.1fG", float64(mb)/1024)
	}
	return fmt.Sprintf("%dM", mb)
}

func sessionEngineSummary(payload map[string]interface{}) string {
	if payloadBool(payload, "passive_mode") {
		return "Passive"
	}
	browser := payloadBool(payload, "browser_enabled")
	js := payloadBool(payload, "js_analysis_enabled")
	switch {
	case browser && js:
		return "Browser + JS"
	case browser:
		return "Browser"
	case js:
		return "HTTP + JS"
	default:
		return "HTTP"
	}
}

func sessionTransportSummary(payload map[string]interface{}) string {
	connection := "Direct"
	if payloadBool(payload, "proxy_enabled") {
		connection = "Proxy"
	}
	tls := "TLS on"
	if payloadBool(payload, "insecure_tls") {
		tls = "TLS off"
	}
	return connection + " · " + tls
}

func shortSessionCount(value int) string {
	switch {
	case value >= 1_000_000:
		return fmt.Sprintf("%.1fM", float64(value)/1_000_000)
	case value >= 1_000 && value%1_000 == 0:
		return fmt.Sprintf("%dK", value/1_000)
	case value >= 1_000:
		return fmt.Sprintf("%.1fK", float64(value)/1_000)
	default:
		return fmt.Sprint(value)
	}
}

func sessionWAFPayloadMode(payload map[string]interface{}) string {
	if payloadBool(payload, "passive_mode") {
		return "OFF"
	}
	mode, _ := payload["waf_payload_mode"].(string)
	if mode == "" {
		mode = string(config.WAFPayloadAuto)
	}
	return strings.ToUpper(safeTerminalText(mode))
}

func scanSessionLine(payload map[string]interface{}) string {
	total := "unlimited"
	if budget := payloadInt(payload, "request_budget"); budget > 0 {
		total = fmt.Sprint(budget)
	}
	payloadBudget := safeTerminalText(fmt.Sprint(payload["payload_budget"]))
	if payloadBudget == "" || payloadBudget == "<nil>" {
		payloadBudget = "unlimited"
	}
	memory := "auto"
	if limit := payloadInt(payload, "memory_limit_mb"); limit > 0 {
		memory = fmt.Sprintf("%dMB", limit)
	}
	urls := limitValue(payloadInt(payload, "max_pages"))
	endpoints := limitValue(payloadInt(payload, "max_endpoints"))
	crawlerRequests := limitValue(payloadInt(payload, "crawler_request_budget"))
	return fmt.Sprintf("SCAN START target=%s profile=%s urls=%s endpoints=%s crawler_requests=%s payloads=%s total_requests=%s memory=%s waf_payload_mode=%s",
		payloadTargets(payload), safeTerminalText(fmt.Sprint(payload["scan_profile"])),
		urls, endpoints, crawlerRequests, payloadBudget, total, memory, strings.ToLower(sessionWAFPayloadMode(payload)))
}

func limitValue(value int) string {
	if value <= 0 {
		return "unlimited"
	}
	return fmt.Sprint(value)
}

func trafficAdjustmentText(payload map[string]interface{}) string {
	return fmt.Sprintf("Rate %v/s  Host %v/s  Workers %v/%v",
		payload["global_rate_limit"], payload["per_host_rate_limit"],
		payload["max_concurrency"], payload["per_host_concurrency"])
}

// ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
//  PHASE DISPLAY — Icons & Labels
// ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━

func moduleFriendlyName(name string) string {
	known := map[string]string{
		"rate_limit":               "Rate Limit",
		"sqli":                     "SQL Injection",
		"xss":                      "Cross-Site Scripting (XSS)",
		"blind_xss":                "Blind XSS",
		"nosql":                    "NoSQL Injection",
		"ssrf":                     "SSRF",
		"xxe":                      "XXE Injection",
		"lfi":                      "LFI / Path Traversal",
		"ssti":                     "Server-Side Template Injection (SSTI)",
		"client_ssti":              "Client-Side Template Injection",
		"csti_detection":           "Client-Side Template Injection",
		"command_injection":        "Command Injection / RCE",
		"react_rsc_rce":            "React RSC RCE",
		"server_side_js_injection": "Server-Side JS Injection",
		"pdf_injection":            "PDF Generation SSRF & Injection",
		"open_redirect":            "Open Redirect",
		"cors":                     "CORS Security",
		"csrf":                     "CSRF Protection",
		"crlf":                     "CRLF Injection",
		"idor":                     "IDOR / Access Control",
		"bfla":                     "Broken Function Level Auth (BFLA)",
		"jwt":                      "JWT Security",
		"oauth":                    "OAuth Security",
		"oauth_flow_audit":         "OAuth & OIDC Flow Audit",
		"route_auth_bypass":        "Route Auth Bypass",
		"broken_auth":              "Broken Authentication",
		"improper_auth":            "Improper Authentication",
		"account_recovery":         "Account Recovery",
		"account_enum":             "Account Enumeration",
		"tenant_isolation":         "Tenant Isolation",
		"webhook_security":         "Webhook Security",
		"parser_differential":      "Parser Differential",
		"mass_assignment":          "Mass Assignment",
		"prototype_pollution":      "Prototype Pollution",
		"hpp":                      "HTTP Parameter Pollution",
		"host_header":              "Host Header Injection",
		"host_poisoning":           "Host Header Poisoning",
		"graphql":                  "GraphQL Security",
		"grpc_scan":                "gRPC Protocol Security",
		"websocket":                "WebSocket Security",
		"ws_cswsh":                 "WebSocket Hijacking (CSWSH)",
		"http_smuggling":           "HTTP Request Smuggling",
		"cpdos":                    "Cache-Poisoned DoS (CPDoS)",
		"proxy_path_confusion":     "Reverse Proxy Path Confusion",
		"race_condition":           "Race Condition",
		"race_condition_sync":      "Synchronized Race Condition",
		"second_order":             "Second-Order Vulnerabilities",
		"cache_poisoning":          "Cache Poisoning",
		"business_logic":           "Business Logic",
		"insecure_deserialization": "Insecure Deserialization",
		"file_upload":              "File Upload Security",
		"ldap":                     "LDAP Injection",
		"xpath":                    "XPath Injection",
		"ldap_xpath_injection":     "LDAP / XPath Injection",
		"security_headers":         "Security Headers",
		"cookie_security":          "Cookie Security",
		"tls_misconfig":            "TLS Misconfiguration",
		"sensitive_data":           "Sensitive Data Exposure",
		"secret_exposure":          "Secret Exposure",
		"vulnerable_components":    "Component Inventory (Passive)",
		"known_cve":                "Known CVEs (Offline Catalog)",
		"php2shell":                "PHP2Shell Exposure Assessment",
		"script_source":            "Script Source Analysis",
		"debug_admin":              "Debug & Admin Exposure",
		"actuator":                 "Spring Actuator Exposure",
		"devops_exposure":          "DevOps Exposure",
		"cicd_exposure":            "CI/CD Exposure",
		"git_recovery":             "Git Recovery Exposure",
		"source_code_disclosure":   "Source Code Disclosure",
		"backup_archives":          "Backup Archives",
		"cloud_storage":            "Cloud Storage Exposure",
		"cloud_takeover":           "Cloud Subdomain Takeover",
		"cloud_posture":            "Cloud Posture",
		"cloud_native_exposure":    "Cloud Native & Container APIs",
		"http_methods":             "HTTP Methods & Verbs",
		"api_versioning":           "API Versioning",
		"api_exposure":             "API Exposure",
		"wordpress_fuzz":           "WordPress Exposure",
		"nginx_alias":              "Nginx Alias Traversal",
		"nextjs_bypass":            "Next.js Middleware & SSRF",
		"framework_debug":          "Framework Debug & DevTools",
		"iis_discovery":            "IIS Shortname Confusion",
		"firebase_misconfig":       "Firebase RTDB & Storage",
		"spring_cloud_jolokia":     "Spring Cloud & Jolokia",
		"saas_exposure":            "SaaS Exposure",
		"jsonp_callback":           "JSONP Callback & XSSI",
		"swagger_exposure":         "Swagger & OpenAPI Exposure",
		"sensitive_file_discovery": "Sensitive Files & Config",
	}
	if title, ok := known[strings.ToLower(name)]; ok {
		return title
	}
	words := strings.Split(name, "_")
	for i, w := range words {
		if len(w) > 0 {
			words[i] = strings.ToUpper(w[:1]) + w[1:]
		}
	}
	return strings.Join(words, " ")
}

func phaseLabel(phase string) string {
	labels := map[string]string{
		"bootstrap":                    "Initializing Scan Engine",
		"fingerprint":                  "Technology & WAF Fingerprinting",
		"fingerprinting":               "Technology & WAF Fingerprinting",
		"learning_waf":                 "WAF Learning & Calibration",
		"crawling":                     "Crawling Application Surface",
		"crawling_extended":            "Extended Application Crawling",
		"js_analysis":                  "JavaScript Analysis",
		"parameter_discovery":          "Hidden Parameter Discovery",
		"parameter_discovery_extended": "Hidden Parameter Discovery",
		"fuzzing":                      "Directory & Path Fuzzing",
		"bypass403":                    "403 Bypass Testing",
		"auth_bypass":                  "403 Bypass Testing",
		"reflection":                   "Reflection Analysis",
		"reflection_extended":          "New Input Reflection Analysis",
		"vuln_modules":                 "Vulnerability Scanning",
		"vuln_modules_a":               "Injection Vulnerability Scanning",
		"vuln_modules_b":               "SSRF, LFI & XXE Scanning",
		"vuln_modules_c":               "Auth & API Security Scanning",
		"vuln_modules_d":               "Config & Exposure Scanning",
		"oast_drain":                   "OAST Callback Collection",
		"report_generation":            "Generating Report",
	}
	if l, ok := labels[phase]; ok {
		return l
	}
	if strings.HasPrefix(phase, "vuln_module_") {
		return moduleFriendlyName(strings.TrimPrefix(phase, "vuln_module_"))
	}
	return safeTerminalText(phase)
}

func phaseEventLabel(phase string, payload map[string]interface{}) string {
	label := phaseLabel(phase)
	if newInputs, _ := payload["new_inputs"].(bool); newInputs {
		return label + " (new inputs)"
	}
	return label
}

func phaseIcon(phase string) string {
	icons := map[string]string{
		"bootstrap":           "◎",
		"fingerprint":         "⌁",
		"fingerprinting":      "⌁",
		"learning_waf":        "⛊",
		"crawling":            "⟁",
		"js_analysis":         "⌗",
		"parameter_discovery": "◇",
		"fuzzing":             "⚔",
		"bypass403":           "⛊",
		"auth_bypass":         "⛊",
		"reflection":          "◉",
		"vuln_modules":        "⚔",
		"vuln_modules_a":      "⟁",
		"vuln_modules_b":      "⌁",
		"vuln_modules_c":      "⛊",
		"vuln_modules_d":      "◎",
		"oast_drain":          "⊙",
		"report_generation":   "▤",
	}
	if i, ok := icons[phase]; ok {
		return i
	}
	if strings.HasPrefix(phase, "vuln_module_") {
		return "⚔"
	}
	return "▸"
}

// ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
//  PROGRESS BAR — Gradient Block Bar
// ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━

func progressBar(percent, width int) string {
	if percent < 0 {
		percent = 0
	}
	if percent > 100 {
		percent = 100
	}
	filled := (percent * width) / 100
	empty := width - filled

	return cMint + strings.Repeat("━", filled) + cGhost + strings.Repeat("─", empty) + rst
}

// ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
//  SUMMARY DASHBOARD — Post-Scan Mini Dashboard
// ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━

func printSummary(cw *ConsoleWriter, outPath string) {
	cw.closeProgressLine()
	cw.mu.Lock()
	det := cw.detected
	ver := cw.verified
	suppressed := cw.suppressed
	skipped := cw.skipped
	requests := cw.requests
	payloadProbes := cw.payloadProbes
	oastProbes := cw.oastProbes
	oastCallbacks := cw.oastCallbacks
	coverageGaps := cw.coverageGaps
	unsavedFindings, moduleFailures := cw.unsavedFindings, cw.moduleFailures
	sev := make(map[string]int)
	for k, v := range cw.severityMap {
		sev[k] = v
	}
	elapsed := cw.elapsed()
	interactive := cw.interactive
	mode := cw.mode
	status := cw.scanStatus
	cw.mu.Unlock()

	if !interactive || mode == "quiet" {
		diagnostics := ""
		if unsavedFindings > 0 || moduleFailures > 0 {
			diagnostics = fmt.Sprintf(" unsaved_findings=%d module_failures=%d", unsavedFindings, moduleFailures)
		}
		fmt.Fprintf(os.Stderr, "RESULT duration=%s status=%s detected=%d confirmed=%d suppressed=%d skipped=%d requests=%d payload_probes=%d oast_hits=%d coverage_warnings=%d%s report=%s\n",
			elapsed, strings.ToLower(status), det, ver, suppressed, skipped, requests, payloadProbes, oastCallbacks, coverageGaps, diagnostics, safeTerminalText(outPath))
		return
	}

	w := currentUIWidth()
	color := cAmber
	if status == "COMPLETE" {
		color = cMint
	}
	fmt.Fprintln(os.Stderr)
	fmt.Fprintln(os.Stderr, panelTitle("SCAN "+status, elapsed, w, color))
	fmt.Fprintln(os.Stderr, boxText(fmt.Sprintf(" %sFindings%s   %s%d confirmed%s  %s•%s  %s%d detected%s  %s•%s  %s%d suppressed%s",
		cSlate, rst, bMint, ver, rst, cGhost, rst, cSilver, det, rst, cGhost, rst, cSlate, suppressed, rst), w))
	fmt.Fprintln(os.Stderr, boxText(fmt.Sprintf(" %sCoverage%s   %s%d requests%s  %s•%s  %s%d payload probes%s  %s•%s  %s%d/%d OAST hits%s",
		cSlate, rst, cSilver, requests, rst, cGhost, rst, cSilver, payloadProbes, rst, cGhost, rst, cMint, oastCallbacks, oastProbes, rst), w))
	if coverageGaps > 0 {
		fmt.Fprintln(os.Stderr, boxText(fmt.Sprintf(" %sGaps%s       %s%d coverage warnings%s", cSlate, rst, cAmber, coverageGaps, rst), w))
	}
	if unsavedFindings > 0 || moduleFailures > 0 {
		var diagnostics []string
		if unsavedFindings > 0 {
			diagnostics = append(diagnostics, fmt.Sprintf("Findings not saved: %d", unsavedFindings))
		}
		if moduleFailures > 0 {
			diagnostics = append(diagnostics, fmt.Sprintf("Module failures: %d", moduleFailures))
		}
		fmt.Fprintln(os.Stderr, boxText(fmt.Sprintf(" %sDiagnostics%s %s%s%s %s(--verbose)%s",
			cSlate, rst, cAmber, strings.Join(diagnostics, " · "), rst, cGhost, rst), w))
	}
	if skipped > 0 {
		fmt.Fprintln(os.Stderr, boxText(fmt.Sprintf(" %sSkipped%s    %s%d module checks%s  %s(use --verbose for details)%s",
			cSlate, rst, cAmber, skipped, rst, cGhost, rst), w))
	}
	fmt.Fprintln(os.Stderr, panelDivider(w, cGhost))
	if det > 0 {
		crit := sev["critical"]
		high := sev["high"]
		med := sev["medium"]
		low := sev["low"]
		info := sev["info"]
		total := max(det, 1)

		type sevEntry struct {
			name  string
			count int
			color string
			dot   string
		}
		entries := []sevEntry{
			{"Critical", crit, cCoral, "●"},
			{"High", high, cRose, "●"},
			{"Medium", med, cAmber, "●"},
			{"Low", low, cIce, "●"},
			{"Info", info, cSlate, "●"},
		}

		barSize := min(24, max(12, w-30))
		for _, entry := range entries {
			if entry.count == 0 {
				continue
			}
			barWidth := (entry.count * barSize) / total
			if barWidth < 1 && entry.count > 0 {
				barWidth = 1
			}
			bar := entry.color + strings.Repeat("━", barWidth) + cGhost + strings.Repeat("─", barSize-barWidth) + rst
			value := fmt.Sprintf("%s %s  %s%d%s", entry.dot, bar, entry.color, entry.count, rst)
			fmt.Fprintln(os.Stderr, panelDetail(entry.name, value, w, entry.color))
		}
	} else if coverageGaps > 0 {
		fmt.Fprintln(os.Stderr, boxText(fmt.Sprintf(" %s!%s  %sNo confirmed findings; coverage is incomplete%s", cAmber, rst, cAmber, rst), w))
	} else {
		fmt.Fprintln(os.Stderr, boxText(fmt.Sprintf(" %sNo findings were observed in the completed checks%s", cSlate, rst), w))
	}
	fmt.Fprintln(os.Stderr, panelDivider(w, cGhost))
	fmt.Fprintln(os.Stderr, panelDetail("Report", outPath, w, cIce))
	fmt.Fprintln(os.Stderr, panelBottom(w, cMint))
	fmt.Fprintln(os.Stderr)
}
