package crawler

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/akha-security/akca/engine/internal/config"
	"github.com/akha-security/akca/engine/internal/httpclient"
	"github.com/akha-security/akca/engine/internal/ratelimit"
	"github.com/akha-security/akca/engine/internal/scope"
	"github.com/akha-security/akca/engine/internal/storage"
)

type spaMockBrowser struct {
	baseURL string
}

func (b *spaMockBrowser) Available() bool { return true }

func (b *spaMockBrowser) Fetch(context.Context, string) (string, []DiscoveredEndpoint, error) {
	return "", nil, nil
}

func (b *spaMockBrowser) FetchInstrumented(_ context.Context, rawURL string) (BrowserSnapshot, error) {
	if rawURL != b.baseURL+"/" {
		return BrowserSnapshot{URL: rawURL, DocumentStatus: 200, DOM: `<html><body><h1>SPA view</h1></body></html>`}, nil
	}
	return BrowserSnapshot{
		URL:            rawURL,
		DocumentStatus: 200,
		DOM:            `<html><body><div id="root"><button role="tab">Settings</button></div></body></html>`,
		SPARoutes:      []string{b.baseURL + "/settings/security"},
		StateTransitions: []BrowserStateTransition{
			{
				Action:        "Settings",
				Selector:      `button[role="tab"]`,
				FromURL:       rawURL,
				ToURL:         b.baseURL + "/settings/security",
				DOMChanged:    true,
				NewLinks:      []string{b.baseURL + "/audit-log"},
				TriggeredAPIs: []string{b.baseURL + "/api/v2/settings"},
			},
		},
		NetworkCalls: []DiscoveredEndpoint{
			{
				URL:           b.baseURL + "/api/v2/settings",
				Method:        http.MethodPost,
				NormalizedURL: b.baseURL + "/api/v2/settings",
				Source:        SourceBrowserXHR,
				Confidence:    1.0,
				WhyDiscovered: "observed through Chromium CDP XHR",
				RequestTemplate: &RequestTemplate{
					Method:         http.MethodPost,
					URL:            b.baseURL + "/api/v2/settings",
					ContentType:    "application/json",
					Body:           `{"mfaEnabled":true}`,
					ResponseStatus: 200,
				},
			},
		},
	}, nil
}

func TestStatefulSPACrawlRecordsRoutesTransitionsAndXHRTemplates(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		switch r.URL.Path {
		case "/":
			_, _ = w.Write([]byte(`<html><body><div id="root"></div><script type="module" src="/app.js"></script></body></html>`))
		case "/settings/security", "/audit-log":
			_, _ = w.Write([]byte(`<html><body><h1>Loaded</h1></body></html>`))
		case "/api/v2/settings":
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"ok":true}`))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	cfg := config.DefaultScanConfig()
	cfg.IncludeDomains = []string{"127.0.0.1"}
	cfg.EnableHeadlessCrawler = true
	sc := scope.NewEngine(cfg)
	client, err := httpclient.New(cfg, sc, ratelimit.New(1000, 1000))
	if err != nil {
		t.Fatal(err)
	}
	db, err := storage.Open(t.TempDir() + "/spa.db")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if err := db.Migrate(); err != nil {
		t.Fatal(err)
	}
	if err := db.EnsureScan("spa-scan"); err != nil {
		t.Fatal(err)
	}

	c := New("spa-scan", cfg, client, sc, db, nil)
	c.SetBrowser(&spaMockBrowser{baseURL: srv.URL})
	if err := c.Crawl(context.Background(), []string{srv.URL + "/"}); err != nil {
		t.Fatal(err)
	}

	// Verify ui_click transition was persisted in state_transitions.
	var uiEdges int
	if err := db.Conn().QueryRow(`SELECT COUNT(*) FROM state_transitions WHERE scan_id = ? AND action LIKE 'ui_click:%'`, "spa-scan").Scan(&uiEdges); err != nil {
		t.Fatal(err)
	}
	if uiEdges == 0 {
		t.Fatal("expected state_transitions to contain at least one ui_click: edge")
	}

	// Verify SPA route, revealed link, and captured POST XHR template survived in endpoints.
	for _, want := range []string{"/settings/security", "/audit-log", "/api/v2/settings"} {
		var count int
		if err := db.Conn().QueryRow(`SELECT COUNT(*) FROM endpoints WHERE scan_id = ? AND url LIKE ?`, "spa-scan", "%"+want+"%").Scan(&count); err != nil {
			t.Fatal(err)
		}
		if count == 0 {
			t.Fatalf("expected SPA discovered endpoint %q to be persisted", want)
		}
	}
	var trail string
	if err := db.Conn().QueryRow(`SELECT COALESCE(discovery_trail_json, '') FROM endpoints WHERE scan_id = ? AND url = ? AND method = 'POST'`, "spa-scan", srv.URL+"/api/v2/settings").Scan(&trail); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(trail, "mfaEnabled") {
		t.Fatalf("expected captured POST XHR body template to persist, got %q", trail)
	}
}
