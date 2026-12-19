package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/NullPunktsystems/syubil/pkg/config"
	"github.com/NullPunktsystems/syubil/pkg/elfcheck"
)

func runBinaryAudit(args []string) int {
	fs := flag.NewFlagSet("syubil binary-audit", flag.ContinueOnError)
	configPath := fs.String("config", "", "path to syubil.toml configuration file")
	pkgFlag := fs.String("pkg", "", "single Go package to build and audit (overrides [[binary]] targets)")
	trimpath := fs.Bool("trimpath", true, "pass -trimpath when auditing --pkg")
	checkHome := fs.Bool("check-home-path", true, "check for leaked user home paths when auditing --pkg")
	timeout := fs.Duration("timeout", 2*time.Minute, "per-target build timeout")
	jsonOut := fs.Bool("json", false, "emit JSON output")
	if err := fs.Parse(args); err != nil {
		return 2
	}

	dir := "."
	if fs.NArg() > 0 {
		dir = fs.Arg(0)
	}

	cfg, err := loadV07Config(dir, *configPath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "syubil binary-audit: %v\n", err)
		return 2
	}

	baCfg := cfg.BinaryAudit
	if *timeout > 0 && baCfg.TimeoutSec <= 0 {
		baCfg.TimeoutSec = int(timeout.Seconds())
	}
	if strings.TrimSpace(*pkgFlag) != "" {
		cgoFalse := false
		baCfg.Targets = []elfcheck.Target{{
			Name:          strings.TrimSpace(*pkgFlag),
			Pkg:           strings.TrimSpace(*pkgFlag),
			Trimpath:      *trimpath,
			CGOEnabled:    &cgoFalse,
			CheckHomePath: *checkHome,
		}}
	}

	if len(baCfg.Targets) == 0 {
		if *jsonOut {
			_ = json.NewEncoder(os.Stdout).Encode(elfcheck.AuditResult{Passed: true})
		} else {
			fmt.Println("PASS binary-audit: 0 [[binary]] targets configured")
		}
		return 0
	}

	ctx, cancel := context.WithTimeout(context.Background(), *timeout*time.Duration(len(baCfg.Targets)))
	defer cancel()

	res := elfcheck.Audit(ctx, dir, baCfg)

	if *jsonOut {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(res)
		if !res.Passed {
			return 1
		}
		return 0
	}

	for _, tr := range res.Targets {
		status := "PASS"
		if !tr.Passed {
			status = "FAIL"
		}
		fmt.Printf("%-4s %-20s %-26s %7.1f KB  build=%.1fms scan=%.1fms\n",
			status, tr.Name, tr.Pkg, float64(tr.BinarySizeBytes)/1024.0, tr.BuildDurationMs, tr.ScanDurationMs)
		for _, v := range tr.Violations {
			fmt.Fprintf(os.Stderr, "  - [%s] %s\n", v.Kind, v.Message)
		}
	}

	if res.Passed {
		fmt.Printf("PASS binary-audit: %d target(s) clean in %.1f ms\n", len(res.Targets), res.ElapsedMs)
		return 0
	}
	fmt.Printf("FAIL binary-audit: %d violation(s) across %d target(s) in %.1f ms\n", res.TotalViolations, len(res.Targets), res.ElapsedMs)
	return 1
}

func loadV07Config(dir, configPath string) (*config.Config, error) {
	if strings.TrimSpace(configPath) != "" {
		return config.LoadFile(configPath)
	}
	cfg, _, err := config.Discover(dir)
	if err != nil {
		return nil, err
	}
	return cfg, nil
}
