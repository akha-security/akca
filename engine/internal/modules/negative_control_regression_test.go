package modules

import (
	"context"
	"net/url"
	"strings"
	"testing"

	"github.com/akha-security/akca/engine/internal/config"
	"github.com/akha-security/akca/engine/internal/httpclient"
	"github.com/akha-security/akca/engine/internal/scope"
	"github.com/akha-security/akca/engine/internal/verification"
)

func TestLFINegativeControl404DoesNotSuppressFinding(t *testing.T) {
	client := auditDoer(func(_ context.Context, method, rawURL string, body []byte, headers map[string]string) (httpclient.RequestResponse, error) {
		u, _ := url.Parse(rawURL)
		fileVal := u.Query().Get("file")
		status := 200
		respBody := "Readme file contents"
		switch {
		case fileVal == "readme.txt":
			status = 200
			respBody = "Readme file contents"
		case strings.Contains(fileVal, "etc/passwd"):
			status = 200
			respBody = "root:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\n"
		default:
			status = 404
			respBody = "File not found"
		}
		return httpclient.RequestResponse{
			Request:  httpclient.RequestRecord{Method: method, URL: rawURL, Body: string(body), Headers: headers},
			Response: httpclient.ResponseRecord{StatusCode: status, Body: respBody, Headers: map[string]string{"Content-Type": "text/plain"}},
		}, nil
	})

	cfg := config.DefaultScanConfig()
	cfg.ScanIntensity = "fast"
	cfg.EnableOAST = false
	r := NewRunner("scan-lfi-404", client, scope.NewEngine(cfg), nil, verification.NewEngine(nil, nil), nil,
		func(string, string, map[string]interface{}) error { return nil }, cfg)
	defer r.Close()

	target := ScanTarget{
		EndpointURL: "http://lab.test/pt/read?file=readme.txt",
		Method:      "GET",
		Parameter:   "file",
		Location:    "query",
	}
	findings := r.runLFI(context.Background(), target)
	if len(findings) == 0 {
		t.Fatal("expected LFI finding when negative control returns 404 Not Found")
	}
	if findings[0].Confidence == verification.Suppressed || !findings[0].Evidence.Verification.ProofSatisfied {
		t.Fatalf("LFI finding must be verified and unsuppressed, got %+v", findings[0])
	}
}

func TestOpenRedirectNon3xxNegativeControlDoesNotSuppressFinding(t *testing.T) {
	for _, controlStatus := range []int{200, 400} {
		name := "status_200"
		if controlStatus == 400 {
			name = "status_400"
		}
		t.Run(name, func(t *testing.T) {
			client := auditDoer(func(_ context.Context, method, rawURL string, body []byte, headers map[string]string) (httpclient.RequestResponse, error) {
				u, _ := url.Parse(rawURL)
				targetParam := u.Query().Get("url")
				status := controlStatus
				respHeaders := map[string]string{"Content-Type": "text/html"}
				respBody := "Invalid redirect target"
				switch {
				case targetParam == "/":
					status = 302
					respHeaders["Location"] = "/"
					respBody = ""
				case strings.Contains(targetParam, "evil.example"):
					status = 302
					respHeaders["Location"] = "https://evil.example/akca"
					respBody = ""
				}
				return httpclient.RequestResponse{
					Request:  httpclient.RequestRecord{Method: method, URL: rawURL, Body: string(body), Headers: headers},
					Response: httpclient.ResponseRecord{StatusCode: status, Body: respBody, Headers: respHeaders},
				}, nil
			})

			cfg := config.DefaultScanConfig()
			cfg.EnableOAST = false
			r := NewRunner("scan-redir", client, scope.NewEngine(cfg), nil, verification.NewEngine(nil, nil), nil,
				func(string, string, map[string]interface{}) error { return nil }, cfg)
			defer r.Close()

			target := ScanTarget{
				EndpointURL: "http://lab.test/redirect/goto?url=/",
				Method:      "GET",
				Parameter:   "url",
				Location:    "query",
			}
			findings := r.runOpenRedirect(context.Background(), target)
			if len(findings) == 0 {
				t.Fatalf("expected Open Redirect finding when negative control returns %d", controlStatus)
			}
			if findings[0].Confidence == verification.Suppressed || !findings[0].Evidence.Verification.ProofSatisfied {
				t.Fatalf("Open Redirect finding must be verified and unsuppressed, got %+v", findings[0])
			}
		})
	}
}
