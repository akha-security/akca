package main

import (
	"fmt"
	"strings"

	"github.com/akha-security/akca/engine/internal/config"
)

// applyCLISelfHostedOAST wires single-flag self-hosted OAST options
// (--oast-domain, --oast-http-addr, --oast-dns-addr) into cfg.OASTSelfHosted.
func applyCLISelfHostedOAST(cfg *config.ScanConfig, noOAST bool, oastServer, domain, httpAddr, dnsAddr string) error {
	oastServer = strings.TrimSpace(oastServer)
	domain = strings.TrimSpace(domain)
	httpAddr = strings.TrimSpace(httpAddr)
	dnsAddr = strings.TrimSpace(dnsAddr)
	if domain == "" {
		if httpAddr != "" || dnsAddr != "" {
			return fmt.Errorf("--oast-http-addr and --oast-dns-addr require --oast-domain")
		}
		return nil
	}
	if noOAST {
		return fmt.Errorf("--no-oast and --oast-domain cannot be used together")
	}
	if oastServer != "" {
		return fmt.Errorf("--oast-server and --oast-domain cannot be used together")
	}
	if httpAddr == "" && dnsAddr == "" {
		httpAddr = ":8080"
	}
	cfg.EnableOAST = true
	cfg.OASTSelfHosted = &config.SelfHostedOASTConfig{
		Domain:   domain,
		HTTPAddr: httpAddr,
		DNSAddr:  dnsAddr,
	}
	return nil
}
