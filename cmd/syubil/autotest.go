// SPDX-License-Identifier: Apache-2.0

package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"time"

	"github.com/NullPunktsystems/syubil/pkg/autotest"
	"github.com/NullPunktsystems/syubil/pkg/config"
)

func runAutoTest(args []string) int {
	fs := flag.NewFlagSet("syubil auto-test", flag.ContinueOnError)
	dryRun := fs.Bool("dry-run", false, "print synthesized properties and case counts without executing")
	race := fs.Bool("race", true, "run synthesized tests with Go -race detector")
	timeout := fs.Duration("timeout", 10*time.Second, "per-package execution timeout")
	maxCases := fs.Int("max-cases", 32, "maximum synthesized cases per function")
	cacheDir := fs.String("cache-dir", "", "directory for incremental auto-test result cache")
	noCache := fs.Bool("no-cache", false, "disable incremental auto-test result cache")
	noInline := fs.Bool("no-inline", false, "disable inline //syubil:case/table/prop evaluation")
	jsonOut := fs.Bool("json", false, "emit JSON report")
	if err := fs.Parse(args); err != nil {
		return 2
	}

	wd, err := os.Getwd()
	if err != nil {
		fmt.Fprintf(os.Stderr, "syubil auto-test: %v\n", err)
		return 2
	}
	patterns := fs.Args()
	if len(patterns) == 0 {
		patterns = []string{"./..."}
	}

	var opts autotest.Options
	if cfg, _, cfgErr := config.Discover(wd); cfgErr == nil && cfg != nil {
		opts = autotest.OptionsFromConfig(wd, patterns, autotest.ConfigInput{
			Enabled:   cfg.Autotest.Enabled,
			Race:      cfg.Autotest.Race,
			MaxCases:  cfg.Autotest.MaxCasesPerFunc,
			TimeoutMS: cfg.Autotest.TimeoutSec * 1000,
			CacheDir:  cfg.CacheDir,
			NoCache:   cfg.NoCache || !cfg.Autotest.Cache,
		})
	} else {
		opts = autotest.Options{WorkDir: wd, Patterns: patterns}
	}
	opts.DryRun = *dryRun
	opts.Race = *race
	opts.Timeout = *timeout
	opts.MaxCases = *maxCases
	if *cacheDir != "" {
		opts.CacheDir = *cacheDir
	}
	if *noCache {
		opts.NoCache = true
	}
	opts.NoInline = *noInline

	rep, err := autotest.Run(opts)
	if err != nil {
		fmt.Fprintf(os.Stderr, "syubil auto-test: %v\n", err)
		return 2
	}

	if *jsonOut {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(rep)
		if len(rep.Failures) > 0 {
			return 1
		}
		return 0
	}

	if *dryRun {
		fmt.Printf("DRY-RUN auto-test: %d packages, %d synthesized cases\n", len(rep.Packages), rep.TotalCases)
		for _, p := range rep.Packages {
			fmt.Printf("  %-20s funcs=%d props=%d lifecycles=%d inline=%d cases=%d\n",
				p.PkgName, p.BoundaryFuncs, len(p.Properties), len(p.LifecycleTypes), p.InlineDirectives, p.TotalCases)
		}
		return 0
	}

	for _, f := range rep.Failures {
		fmt.Printf("FAIL [%s] %s.%s: %s\n  Repro: %s\n", f.Kind, f.Package, f.Function, f.Message, f.Repro)
	}
	if len(rep.Failures) == 0 {
		fmt.Printf("PASS auto-test: %d packages (%d cached), %d cases (%d fasteval, race=%v) in %.2f ms\n",
			len(rep.Packages), rep.CachedPackages, rep.TotalCases, rep.FastEvalCases, rep.Race, rep.ElapsedMs)
		return 0
	}
	fmt.Printf("FAIL auto-test: %d failures across %d packages (%d cases, race=%v) in %.2f ms\n",
		len(rep.Failures), len(rep.Packages), rep.TotalCases, rep.Race, rep.ElapsedMs)
	return 1
}
