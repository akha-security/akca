package browserpool

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestFindBrowserBinaryHonorsExplicitChromePath(t *testing.T) {
	path := filepath.Join(t.TempDir(), "chromium")
	if err := os.WriteFile(path, []byte("browser fixture"), 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("CHROME_PATH", path)
	if got := findBrowserBinary(); got != path {
		t.Fatalf("findBrowserBinary() = %q, want explicit path %q", got, path)
	}
}

func TestHeadlessRendererPropagatesProxyAndTLSOptions(t *testing.T) {
	r := &HeadlessRenderer{
		proxyURL:    browserProxyURL("http://user:secret@127.0.0.1:8080"),
		insecureTLS: true,
	}
	args := strings.Join(r.commandArgs("https://example.com/"), " ")
	if !strings.Contains(args, "--proxy-server=http://127.0.0.1:8080") {
		t.Fatalf("browser proxy option missing: %s", args)
	}
	if strings.Contains(args, "secret") || strings.Contains(args, "user:") {
		t.Fatalf("proxy credentials leaked into browser process args: %s", args)
	}
	if !strings.Contains(args, "--ignore-certificate-errors") {
		t.Fatalf("browser TLS override missing: %s", args)
	}
}

func TestHeadlessRendererUsesIsolatedProfile(t *testing.T) {
	r := &HeadlessRenderer{}
	args := strings.Join(r.commandArgs("https://example.com/", `C:\temp\akca-profile`), " ")
	if !strings.Contains(args, `--user-data-dir=C:\temp\akca-profile`) {
		t.Fatalf("isolated browser profile option missing: %s", args)
	}
	if !strings.Contains(args, "--no-first-run") {
		t.Fatalf("first-run suppression missing: %s", args)
	}
}

func TestHeadlessRendererCommandArgsOmitGuestAndHonorSandboxOptIn(t *testing.T) {
	t.Setenv("AKCA_BROWSER_DISABLE_SANDBOX", "")
	r := &HeadlessRenderer{}
	args := strings.Join(r.commandArgs("https://example.com/", "profile"), " ")
	if strings.Contains(args, "--guest") {
		t.Fatalf("--guest flag breaks --dump-dom output: %s", args)
	}
	if strings.Contains(args, "--no-sandbox") {
		t.Fatalf("browser sandbox must remain enabled by default: %s", args)
	}

	t.Setenv("AKCA_BROWSER_DISABLE_SANDBOX", "1")
	args = strings.Join(r.commandArgs("https://example.com/", "profile"), " ")
	if !strings.Contains(args, "--no-sandbox") {
		t.Fatalf("missing --no-sandbox when AKCA_BROWSER_DISABLE_SANDBOX=1: %s", args)
	}
}
