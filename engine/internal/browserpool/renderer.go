package browserpool

import (
	"context"
	"fmt"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
)

// HeadlessRenderer uses an installed Chromium-compatible browser. Dumping the
// post-execution DOM lets XSS verification observe mutations made by JavaScript.
type HeadlessRenderer struct {
	blockedMu        sync.Mutex
	blockedResources []string
	crawlMu          sync.Mutex
	persistent       bool
	interactive      bool
	session          *browserSession
	resourceGuard    func(context.Context, string, string) error
	requestGuard     func(context.Context, string, string) error
	binary           string
	sem              chan struct{}
	proxyURL         string
	insecureTLS      bool
	headers          map[string]string
	cookies          map[string]string
}

func NewHeadlessRenderer() *HeadlessRenderer {
	return NewHeadlessRendererWithProxy("", false)
}

func NewHeadlessRendererWithProxy(proxyURL string, insecureTLS bool) *HeadlessRenderer {
	return NewHeadlessRendererWithPoolSize(proxyURL, insecureTLS, 6)
}

func NewHeadlessRendererWithPoolSize(proxyURL string, insecureTLS bool, poolSize int) *HeadlessRenderer {
	if poolSize <= 0 {
		poolSize = 6
	}
	if path := findBrowserBinary(); path != "" {
		return &HeadlessRenderer{
			binary: path, sem: make(chan struct{}, poolSize),
			proxyURL: browserProxyURL(proxyURL), insecureTLS: insecureTLS,
		}
	}
	return &HeadlessRenderer{proxyURL: browserProxyURL(proxyURL), insecureTLS: insecureTLS}
}

func (r *HeadlessRenderer) SetConcurrency(n int) {
	if r == nil || n <= 0 {
		return
	}
	r.sem = make(chan struct{}, n)
}

// SetPersistent reuses one Chromium process across sequential, isolated page
// documents. Navigation creates a fresh JavaScript realm while avoiding a full
// browser process launch for every proof attempt.
func (r *HeadlessRenderer) SetPersistent(enabled bool) {
	if r == nil {
		return
	}
	r.crawlMu.Lock()
	defer r.crawlMu.Unlock()
	r.persistent = enabled
}

func findBrowserBinary() string {
	// CI installers and managed environments often place Chromium outside the
	// standard executable search path. Honor an explicit path before probing
	// common system locations.
	for _, name := range []string{"CHROME_PATH", "CHROME_BIN"} {
		candidate := strings.TrimSpace(os.Getenv(name))
		if candidate == "" {
			continue
		}
		if info, err := os.Stat(candidate); err == nil && !info.IsDir() {
			return candidate
		}
		if path, err := exec.LookPath(candidate); err == nil {
			return path
		}
	}
	for _, candidate := range windowsBrowserCandidates() {
		if info, err := os.Stat(candidate); err == nil && !info.IsDir() {
			return candidate
		}
	}
	for _, name := range []string{"chromium", "chromium-browser", "google-chrome", "google-chrome-stable", "chrome", "msedge", "brave"} {
		if path, err := exec.LookPath(name); err == nil {
			return path
		}
	}
	return ""
}

// EnsureBrowser returns a usable Chromium-compatible binary. Existing system
// browsers are preferred. If none exists, a portable Chromium build is
// searched or safely skipped.
func EnsureBrowser() (path string, downloaded bool, err error) {
	if path = findBrowserBinary(); path != "" {
		return path, false, nil
	}
	return "", false, fmt.Errorf("no system Chromium browser found (Chrome/Edge/Brave)")
}

func (r *HeadlessRenderer) Available() bool { return r != nil && r.binary != "" }

func (r *HeadlessRenderer) SetSession(headers, cookies map[string]string) {
	r.headers = cloneStrings(headers)
	r.cookies = cloneStrings(cookies)
}

func (r *HeadlessRenderer) Render(ctx context.Context, rawURL string) (string, error) {
	if !r.Available() {
		return "", fmt.Errorf("no Chromium-compatible browser found")
	}
	// Authenticated rendering must use CDP so configured headers and cookies
	// are installed before navigation. Falling back to the CLI dump-DOM path
	// would silently render the anonymous page and could corrupt proof.
	if r.requestGuard != nil || len(r.headers) > 0 || len(r.cookies) > 0 {
		snapshot, err := r.Capture(ctx, rawURL)
		if err != nil {
			return "", err
		}
		if strings.TrimSpace(snapshot.DOM) == "" {
			return "", fmt.Errorf("authenticated browser returned an empty DOM")
		}
		return snapshot.DOM, nil
	}
	if r.sem != nil {
		select {
		case r.sem <- struct{}{}:
			defer func() { <-r.sem }()
		case <-ctx.Done():
			return "", ctx.Err()
		}
	}
	profileDir, err := os.MkdirTemp("", "akca-browser-profile-*")
	if err != nil {
		return "", fmt.Errorf("create isolated browser profile: %w", err)
	}
	defer os.RemoveAll(profileDir)
	cmd := exec.CommandContext(ctx, r.binary, r.commandArgs(rawURL, profileDir)...)
	out, err := cmd.Output()
	if err != nil {
		return "", err
	}
	if strings.TrimSpace(string(out)) == "" {
		return "", fmt.Errorf("browser returned an empty DOM")
	}
	return string(out), nil
}

// RenderHTML renders an exact response body in an isolated local document. It
// is used for browser confirmation of POST/PUT/JSON responses where navigating
// the request URL with GET would test different application behaviour.
func (r *HeadlessRenderer) RenderHTML(ctx context.Context, source string) (string, error) {
	if !r.Available() {
		return "", fmt.Errorf("no Chromium-compatible browser found")
	}
	if r.sem != nil {
		select {
		case r.sem <- struct{}{}:
			defer func() { <-r.sem }()
		case <-ctx.Done():
			return "", ctx.Err()
		}
	}
	profileDir, err := os.MkdirTemp("", "akca-browser-html-profile-*")
	if err != nil {
		return "", fmt.Errorf("create isolated browser profile: %w", err)
	}
	defer os.RemoveAll(profileDir)
	documentPath := filepath.Join(profileDir, "response.html")
	if err := os.WriteFile(documentPath, []byte(source), 0o600); err != nil {
		return "", fmt.Errorf("write isolated response document: %w", err)
	}
	documentURL := (&url.URL{Scheme: "file", Path: filepath.ToSlash(documentPath)}).String()
	cmd := exec.CommandContext(ctx, r.binary, r.commandArgs(documentURL, profileDir)...)
	out, err := cmd.Output()
	if err != nil {
		return "", err
	}
	if strings.TrimSpace(string(out)) == "" {
		return "", fmt.Errorf("browser returned an empty DOM")
	}
	return string(out), nil
}

func cloneStrings(values map[string]string) map[string]string {
	out := make(map[string]string, len(values))
	for key, value := range values {
		out[key] = value
	}
	return out
}

func windowsBrowserCandidates() []string {
	var out []string
	roots := []string{
		`C:\Program Files`, `C:\Program Files (x86)`,
		os.Getenv("ProgramFiles"), os.Getenv("ProgramFiles(x86)"),
		os.Getenv("ProgramW6432"), os.Getenv("LocalAppData"),
		os.Getenv("LOCALAPPDATA"), os.Getenv("PROGRAMFILES"),
		os.Getenv("PROGRAMFILES(X86)"),
	}
	for _, parts := range [][]string{
		{"Google", "Chrome", "Application", "chrome.exe"},
		{"Chromium", "Application", "chrome.exe"},
		{"Microsoft", "Edge", "Application", "msedge.exe"},
		{"BraveSoftware", "Brave-Browser", "Application", "brave.exe"},
	} {
		for _, root := range roots {
			if root == "" {
				continue
			}
			out = append(out, filepath.Join(append([]string{root}, parts...)...))
		}
	}
	return out
}

func (r *HeadlessRenderer) commandArgs(rawURL string, profileDirs ...string) []string {
	args := []string{
		"--headless=new", "--disable-gpu", "--disable-extensions",
		"--disable-background-networking", "--no-first-run", "--no-default-browser-check",
		"--disable-sync", "--disable-component-update", "--disable-default-apps",
		"--disable-features=Translate,BackForwardCache,AcceptCHFrame,MediaRouter,OptimizationHints,WebOTP,MicrosoftAccount,EdgeSignin,Sync",
		"--identity-provider-disabled", "--disable-single-click-autofill", "--disable-autofill",
		"--virtual-time-budget=1500", "--dump-dom",
	}
	if len(profileDirs) > 0 && strings.TrimSpace(profileDirs[0]) != "" {
		args = append(args, "--user-data-dir="+profileDirs[0])
	}
	if r.proxyURL != "" {
		args = append(args, "--proxy-server="+r.proxyURL)
	}
	if r.insecureTLS {
		args = append(args, "--ignore-certificate-errors")
	}
	if os.Getenv("AKCA_BROWSER_DISABLE_SANDBOX") == "1" {
		args = append(args, "--no-sandbox")
	}
	return append(args, rawURL)
}

func browserProxyURL(raw string) string {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || u.Host == "" {
		return ""
	}
	// Chromium's --proxy-server switch does not accept URL userinfo. Core HTTP
	// traffic still supports authenticated proxies; browser rendering falls back
	// to the credential-free endpoint without exposing secrets in process args.
	u.User = nil
	u.Path, u.RawQuery, u.Fragment = "", "", ""
	return u.String()
}
