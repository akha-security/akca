package httpclient

import (
	"context"
	"github.com/akha-security/akca/engine/internal/config"
	"github.com/akha-security/akca/engine/internal/scope"
	"net/http"
	"testing"
)

func TestCredentialsAreBoundToTargetOrigin(t *testing.T) {
	cfg := config.DefaultScanConfig()
	cfg.Targets = []string{"https://a.test"}
	cfg.IncludeDomains = []string{"a.test", "b.test"}
	cfg.CustomHeaders = map[string]string{"Authorization": "Bearer fixture", "X-Access-Token": "fixture"}
	cfg.SessionCookies = map[string]string{"sid": "fixture"}
	cfg.TestRoundTripper = fidelityTransport(func(req *http.Request) (*http.Response, error) {
		want := originKey(req.URL) == "https://a.test:443"
		for _, name := range []string{"Authorization", "X-Access-Token", "Cookie"} {
			if (req.Header.Get(name) != "") != want {
				t.Fatalf("credential %s at %s", name, req.URL)
			}
		}
		return fidelityResponse(req, 200, "ok"), nil
	})
	c, err := New(cfg, scope.NewEngine(cfg), nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, raw := range []string{"https://a.test/", "https://b.test/", "http://a.test/", "https://a.test:8443/"} {
		if _, err = c.Do(context.Background(), "GET", raw, nil, nil); err != nil {
			t.Fatal(err)
		}
	}
}

func TestAnonymousStripsAccessToken(t *testing.T) {
	cfg := config.DefaultScanConfig()
	cfg.IncludeDomains = []string{"a.test"}
	cfg.CustomHeaders = map[string]string{"X-Access-Token": "fixture"}
	cfg.TestRoundTripper = fidelityTransport(func(req *http.Request) (*http.Response, error) {
		if req.Header.Get("X-Access-Token") != "" {
			t.Fatal("anonymous credential leak")
		}
		return fidelityResponse(req, 200, "ok"), nil
	})
	c, err := New(cfg, scope.NewEngine(cfg), nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = c.DoWithoutSession(context.Background(), "GET", "https://a.test/", nil, nil); err != nil {
		t.Fatal(err)
	}
}
