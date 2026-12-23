package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net"
	"os"
	"os/signal"
	"strings"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/akha-security/akca/engine/internal/config"
	"github.com/akha-security/akca/engine/internal/proxy"
	"github.com/akha-security/akca/engine/internal/scope"
	"github.com/akha-security/akca/engine/internal/storage"
)

func isLoopbackAddr(addr string) bool {
	host, _, err := net.SplitHostPort(strings.TrimSpace(addr))
	if err != nil {
		return false
	}
	host = strings.Trim(host, "[]")
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

func runProxyCommand(args []string) int {
	fs := flag.NewFlagSet("akca proxy", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	var listenAddr string
	var targets sliceFlag
	var scanID string
	var help bool

	fs.StringVar(&listenAddr, "listen", "127.0.0.1:8081", "")
	fs.StringVar(&listenAddr, "l", "127.0.0.1:8081", "")
	fs.Var(&targets, "target", "")
	fs.Var(&targets, "u", "")
	fs.Var(&targets, "url", "")
	fs.StringVar(&scanID, "scan-id", "", "")
	fs.BoolVar(&help, "help", false, "")
	fs.BoolVar(&help, "h", false, "")

	if err := fs.Parse(args); err != nil {
		printCLIError(fmt.Errorf("proxy: %w", err))
		return 2
	}
	if help {
		fmt.Fprintln(os.Stderr, "Usage: akca proxy --target <url> [--listen 127.0.0.1:8081] [--scan-id <id>]")
		fmt.Fprintln(os.Stderr, "Starts a scope-enforced intercepting proxy that records in-scope traffic into the local scan database.")
		return 0
	}
	if len(targets) == 0 {
		printCLIError(fmt.Errorf("proxy requires at least one --target / -u URL to enforce scope"))
		return 2
	}
	listenAddr = strings.TrimSpace(listenAddr)
	if listenAddr == "" {
		listenAddr = "127.0.0.1:8081"
	}
	if !isLoopbackAddr(listenAddr) {
		printCLIStatus("warning", fmt.Sprintf("Proxy listen address %s is non-loopback; restrict access with a firewall", listenAddr))
	}

	if strings.TrimSpace(scanID) == "" {
		scanID = fmt.Sprintf("proxy-%d", time.Now().Unix())
	}

	cfg := config.DefaultScanConfig()
	cfg.Targets = append([]string(nil), targets...)
	scopeEngine := scope.NewEngine(cfg)

	if _, err := storage.BootstrapDataDir(); err != nil {
		printCLIError(fmt.Errorf("proxy data directory: %w", err))
		return 1
	}
	dbPath, err := storage.DefaultDBPath()
	if err != nil {
		printCLIError(fmt.Errorf("proxy database path: %w", err))
		return 1
	}
	db, err := storage.Open(dbPath)
	if err != nil {
		printCLIError(fmt.Errorf("proxy database open: %w", err))
		return 1
	}
	defer db.Close()
	if err := db.Migrate(); err != nil {
		printCLIError(fmt.Errorf("proxy database migrate: %w", err))
		return 1
	}
	if err := db.EnsureScan(scanID); err != nil {
		printCLIError(fmt.Errorf("proxy scan init: %w", err))
		return 1
	}
	if cfgBytes, mErr := json.Marshal(cfg); mErr == nil {
		_ = db.UpdateScanConfig(scanID, string(cfgBytes))
	}

	srv := proxy.NewInterceptServer(db, scopeEngine, scanID)
	var captured atomic.Int64
	srv.SetOnCapture(func(rec proxy.TrafficRecord) {
		n := captured.Add(1)
		fmt.Fprintf(os.Stderr, "PROXY  [%d] %s %s -> %d\n", n, rec.Method, safeTerminalText(rec.URL), rec.StatusCode)
	})
	if err := srv.Start(listenAddr); err != nil {
		printCLIError(fmt.Errorf("proxy failed to start on %s: %w", listenAddr, err))
		return 1
	}
	printCLIStatus("info", fmt.Sprintf("AKCA intercepting proxy listening on http://%s", listenAddr))
	printCLIStatus("info", fmt.Sprintf("Scan ID: %s | Scope: %s", scanID, strings.Join(targets, ", ")))
	printCLIStatus("info", "Configure your browser proxy and press Ctrl+C when finished.")

	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, os.Interrupt, syscall.SIGTERM)
	defer signal.Stop(sigCh)
	<-sigCh

	_ = srv.Stop()
	printCLIStatus("info", fmt.Sprintf("Proxy stopped (%d in-scope request(s) captured). Export via: akca report --scan-id %s", captured.Load(), scanID))
	return 0
}
