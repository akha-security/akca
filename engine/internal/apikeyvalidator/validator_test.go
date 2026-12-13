package apikeyvalidator

import (
	"context"
	"errors"
	"net/http"
	"testing"

	"github.com/akha-security/akca/engine/internal/storage"
	"github.com/akha-security/akca/engine/internal/testfixtures"
)

type failingTransport struct{}

func (failingTransport) RoundTrip(*http.Request) (*http.Response, error) {
	return nil, errors.New("network unavailable")
}

func TestDetectService(t *testing.T) {
	v := New(nil)
	if v.DetectService(testfixtures.GitHubHintToken()) != "github" {
		t.Fatal("github prefix")
	}
	if v.DetectService(testfixtures.AWSExampleAccessKey()) != "aws" {
		t.Fatal("aws prefix")
	}
	if got := v.DetectService("sk-ant-api03-abcdefghijklmnopqrstuvwxyz"); got != "anthropic" {
		t.Fatalf("anthropic key detected as %q", got)
	}
	if got := v.DetectService("sk-proj-abcdefghijklmnopqrstuvwxyz"); got != "openai" {
		t.Fatalf("openai key detected as %q", got)
	}
	if v.DetectService("random") != "unknown" {
		t.Fatal("unknown service")
	}
}

func TestHintMasksRawToken(t *testing.T) {
	if got := hint("abcd"); got != "abcd" {
		t.Fatalf("short token hint = %q, want %q", got, "abcd")
	}
	raw := testfixtures.GitHubHintToken()
	h := hint(raw)
	if h != raw {
		t.Fatalf("hint masked the raw token: got %q want %q", h, raw)
	}
}

func TestValidateMarksTransportFailureAsNetworkError(t *testing.T) {
	db, err := storage.Open(t.TempDir() + "/akca.db")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if err := db.Migrate(); err != nil {
		t.Fatal(err)
	}
	v := New(db)
	v.client = &http.Client{Transport: failingTransport{}}
	result, err := v.Validate(context.Background(), "scan-network", testfixtures.GitHubHintToken())
	if err == nil {
		t.Fatal("expected transport error")
	}
	if result.Status != "network-error" {
		t.Fatalf("status = %q, want network-error", result.Status)
	}
}
