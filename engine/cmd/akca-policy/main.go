package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/akha-security/akca/engine/internal/policy"
	"github.com/akha-security/akca/engine/internal/storage"
)

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

func run(args []string, stdout, stderr io.Writer) int {
	var current, previous, configPath, failOn, dbPath string
	fs := flag.NewFlagSet("akca-policy", flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.StringVar(&current, "current", "", "current scan id")
	fs.StringVar(&previous, "previous", "", "optional baseline scan id")
	fs.StringVar(&configPath, "config", "", "optional policy JSON file")
	fs.StringVar(&failOn, "fail-on-new", "", "comma-separated severity override")
	fs.StringVar(&dbPath, "db", "", "optional database path")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if strings.TrimSpace(current) == "" || fs.NArg() > 0 {
		fmt.Fprintln(stderr, "usage: akca-policy --current <scan-id> [--previous <scan-id>] [--config policy.json] [--db path]")
		return 2
	}
	cfg := policy.DefaultConfig()
	if configPath != "" {
		raw, err := os.ReadFile(configPath)
		if err != nil {
			printPolicyError(stderr, err)
			return 1
		}
		decoderConfig := policy.DefaultConfig()
		if err := json.Unmarshal(raw, &decoderConfig); err != nil {
			printPolicyError(stderr, fmt.Errorf("invalid policy config: %w", err))
			return 1
		}
		cfg = decoderConfig
	}
	if failOn != "" {
		cfg.FailOnNewSeverities = nil
		for _, severity := range strings.Split(failOn, ",") {
			if value := strings.ToLower(strings.TrimSpace(severity)); value != "" {
				cfg.FailOnNewSeverities = append(cfg.FailOnNewSeverities, value)
			}
		}
	}
	path := strings.TrimSpace(dbPath)
	if path == "" {
		var err error
		path, err = storage.DefaultDBPath()
		if err != nil {
			printPolicyError(stderr, err)
			return 1
		}
	}
	db, err := storage.Open(path)
	if err != nil {
		printPolicyError(stderr, err)
		return 1
	}
	defer db.Close()
	if err := db.Migrate(); err != nil {
		printPolicyError(stderr, err)
		return 1
	}
	evaluation, err := policy.Evaluate(db, current, previous, cfg)
	if err != nil {
		printPolicyError(stderr, err)
		return 1
	}
	raw, _ := json.MarshalIndent(evaluation, "", "  ")
	fmt.Fprintln(stdout, string(raw))
	if !evaluation.Passed {
		return 3
	}
	return 0
}

func printPolicyError(stderr io.Writer, err error) {
	fmt.Fprintln(stderr, "akca-policy:", err)
}
