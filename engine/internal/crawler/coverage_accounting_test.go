package crawler

import (
	"context"
	"errors"
	"net"
	"net/url"
	"path/filepath"
	"testing"

	"github.com/akha-security/akca/engine/internal/config"
	"github.com/akha-security/akca/engine/internal/httpclient"
	"github.com/akha-security/akca/engine/internal/scope"
	"github.com/akha-security/akca/engine/internal/storage"
)

// A transport-free fixture, including for unrecognized URLs.
type coverageFixtureDoer struct{}

func (coverageFixtureDoer) Do(_ context.Context, method, raw string, _ []byte, _ map[string]string) (httpclient.RequestResponse, error) {
	u, err := url.Parse(raw)
	if err != nil {
		return httpclient.RequestResponse{}, err
	}
	if u.Hostname() == "unavailable.example.test" {
		return httpclient.RequestResponse{}, &net.DNSError{Err: "fixture failure", Name: u.Hostname()}
	}
	status, body := 404, ""
	if u.Hostname() == "available.example.test" && u.Path == "/" {
		status, body = 200, "<html><body>fixture</body></html>"
	}
	return httpclient.RequestResponse{
		Request:  httpclient.RequestRecord{Method: method, URL: raw},
		Response: httpclient.ResponseRecord{StatusCode: status, Body: body, FinalURL: raw},
	}, nil
}

func TestCoverageMissingOriginDoesNotLookComplete(t *testing.T) {
	cfg := config.DefaultScanConfig()
	cfg.EnableHeadlessCrawler = false
	cfg.IncludeDomains = []string{"available.example.test", "unavailable.example.test"}
	db, err := storage.Open(filepath.Join(t.TempDir(), "coverage.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if err := db.Migrate(); err != nil {
		t.Fatal(err)
	}
	var gaps []map[string]interface{}
	var finished map[string]interface{}
	emit := func(kind, _ string, payload map[string]interface{}) error {
		if kind == "coverage_gap" && payload["target"] != nil {
			gaps = append(gaps, payload)
		}
		if kind == "crawler_finished" {
			finished = payload
		}
		return nil
	}
	c := New("coverage-fixture", cfg, coverageFixtureDoer{}, scope.NewEngine(cfg), db, emit)
	err = c.Crawl(context.Background(), []string{"https://available.example.test/", "https://unavailable.example.test/"})
	if !errors.Is(err, ErrIncomplete) || len(gaps) != 1 {
		t.Fatalf("expected partial coverage and one unavailable origin: err=%v, gaps=%#v", err, gaps)
	}
	gap := gaps[0]
	network, _ := gap["network_error_kinds"].(map[string]int)
	if gap["target"] != "https://unavailable.example.test" || gap["reason"] != "target_transport_error" || network["dns"] != 14 || finished["content_pages"] != 1 {
		t.Fatalf("incorrect coverage or a change in performed requests: gap=%#v, finished=%#v", gap, finished)
	}
	t.Logf("partial coverage; still one usable page and %d synthetic DNS failures; no new requests added", network["dns"])
}

func TestCoverageReasonAndOriginPrivacy(t *testing.T) {
	for _, item := range []struct {
		state originCoverage
		want  string
	}{
		{originCoverage{}, "target_out_of_scope"},
		{originCoverage{inScope: true}, "target_not_attempted"},
		{originCoverage{inScope: true, attempts: 1, firstHTTPStatus: 403}, "target_access_denied"},
		{originCoverage{inScope: true, attempts: 1, firstHTTPStatus: 429}, "target_rate_limited"},
		{originCoverage{inScope: true, attempts: 1, firstHTTPStatus: 503}, "target_http_error"},
		{originCoverage{inScope: true, attempts: 1, firstHTTPStatus: 200}, "target_no_content"},
		{originCoverage{inScope: true, attempts: 1, content: 1}, ""},
	} {
		if got := item.state.reason(); got != item.want {
			t.Fatalf("got %q, want %q", got, item.want)
		}
	}
	if got := DiagnosticOrigin("https://user:secret@fixture.example.test/private?token=secret#secret"); got != "https://fixture.example.test" {
		t.Fatalf("unexpected diagnostic origin: %s", got)
	}
}
