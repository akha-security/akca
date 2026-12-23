package main

import (
	"testing"

	"github.com/akha-security/akca/engine/internal/config"
)

func TestApplyCLISelfHostedOAST_DefaultHTTPAddr(t *testing.T) {
	cfg := config.DefaultScanConfig()
	cfg.Targets = []string{"https://app.example.test"}

	if err := applyCLISelfHostedOAST(&cfg, false, "", "oast.mycorp.test", "", ""); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if cfg.OASTSelfHosted == nil || cfg.OASTSelfHosted.Domain != "oast.mycorp.test" || cfg.OASTSelfHosted.HTTPAddr != ":8080" {
		t.Fatalf("unexpected OASTSelfHosted: %+v", cfg.OASTSelfHosted)
	}
	if err := cfg.Validate(); err != nil {
		t.Fatalf("cfg.Validate() failed: %v", err)
	}
}

func TestApplyCLISelfHostedOAST_CustomHTTPAndDNS(t *testing.T) {
	cfg := config.DefaultScanConfig()
	cfg.Targets = []string{"https://app.example.test"}

	if err := applyCLISelfHostedOAST(&cfg, false, "", "oast.mycorp.test", "127.0.0.1:18080", "127.0.0.1:15353"); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if cfg.OASTSelfHosted.HTTPAddr != "127.0.0.1:18080" || cfg.OASTSelfHosted.DNSAddr != "127.0.0.1:15353" {
		t.Fatalf("unexpected addresses: %+v", cfg.OASTSelfHosted)
	}
	if err := cfg.Validate(); err != nil {
		t.Fatalf("cfg.Validate() failed: %v", err)
	}
}

func TestApplyCLISelfHostedOAST_ValidationErrors(t *testing.T) {
	cfg := config.DefaultScanConfig()
	if err := applyCLISelfHostedOAST(&cfg, true, "", "oast.mycorp.test", "", ""); err == nil {
		t.Fatal("expected conflict error when --no-oast and --oast-domain are both set")
	}
	if err := applyCLISelfHostedOAST(&cfg, false, "oast.pro", "oast.mycorp.test", "", ""); err == nil {
		t.Fatal("expected conflict error when --oast-server and --oast-domain are both set")
	}
	if err := applyCLISelfHostedOAST(&cfg, false, "", "", ":8080", ""); err == nil {
		t.Fatal("expected error when --oast-http-addr is set without --oast-domain")
	}
}
