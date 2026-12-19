package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/NullPunktsystems/syubil/pkg/fuzzgen"
	"github.com/NullPunktsystems/syubil/pkg/workspace"
)

func runFuzz(args []string) int {
	fs := flag.NewFlagSet("syubil fuzz", flag.ContinueOnError)
	dryRun := fs.Bool("dry-run", true, "print generated fuzz tests without writing files (default)")
	writeFiles := fs.Bool("write", false, "write syubil_fuzz_test.go into target packages")
	runNow := fs.Bool("run", false, "discover and execute native Go fuzz targets concurrently via go test -fuzz")
	fuzzTime := fs.Duration("fuzztime", 2*time.Second, "duration per fuzz target for --run (e.g. 2s, 500ms)")
	workers := fs.Int("workers", 0, "maximum concurrent fuzz processes for --run (0 = auto)")
	parallel := fs.Int("parallel", 1, "value passed to go test -parallel=<n> for --run")
	timeout := fs.Duration("timeout", 10*time.Minute, "overall timeout for --run burst execution")
	jsonOut := fs.Bool("json", false, "emit JSON output for --run")
	contractedOnly := fs.Bool("contracted-only", false, "only generate fuzz targets for functions with //syubil:* contracts")
	maxSeeds := fs.Int("max-seeds", 24, "maximum f.Add seed tuples per fuzz target")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if *writeFiles || *runNow {
		*dryRun = false
	}

	paths := fs.Args()

	// If --write is requested (or synthesis dry-run mode without --run), synthesize syubil_fuzz_test.go.
	if *writeFiles || !*runNow {
		genPaths := paths
		if len(genPaths) == 0 {
			genPaths = []string{"./..."}
		}
		ws, err := workspace.Load(genPaths, workspace.Options{})
		if err != nil {
			fmt.Fprintf(os.Stderr, "syubil fuzz: %v\n", err)
			return 2
		}

		totalTargets := 0
		for _, pkg := range ws.Packages {
			out, err := fuzzgen.GenerateDir(pkg.Dir, fuzzgen.Options{
				ContractedOnly: *contractedOnly,
				MaxSeeds:       *maxSeeds,
			})
			if err != nil {
				fmt.Fprintf(os.Stderr, "syubil fuzz: %v\n", err)
				return 2
			}
			if out == nil || len(out.Targets) == 0 {
				continue
			}
			totalTargets += len(out.Targets)
			if *dryRun {
				fmt.Printf("// === %s (%d fuzz target(s)) ===\n", out.OutFile, len(out.Targets))
				fmt.Print(string(out.Source))
				continue
			}
			if err := os.WriteFile(out.OutFile, out.Source, 0o644); err != nil {
				fmt.Fprintf(os.Stderr, "syubil fuzz: write %s: %v\n", out.OutFile, err)
				return 2
			}
			fmt.Printf("GENERATED %s (%d fuzz target(s))\n", out.OutFile, len(out.Targets))
		}

		if !*runNow {
			if totalTargets == 0 {
				fmt.Println("No fuzzable exported/contracted functions found.")
				return 0
			}
			if *dryRun {
				fmt.Printf("Planned %d fuzz target(s). Re-run with --write (or --run) to emit syubil_fuzz_test.go.\n", totalTargets)
			}
			return 0
		}
	}

	// Execute discovered native Go fuzz targets in parallel bursts.
	rootDir := "."
	if len(paths) > 0 {
		rootDir = strings.TrimSuffix(paths[0], "/...")
		if rootDir == "" {
			rootDir = "."
		}
	}

	ctx, cancel := context.WithTimeout(context.Background(), *timeout)
	defer cancel()

	rep, err := fuzzgen.RunBurst(ctx, rootDir, fuzzgen.BurstOptions{
		FuzzTime: *fuzzTime,
		Workers:  *workers,
		Parallel: *parallel,
	})
	if err != nil {
		fmt.Fprintf(os.Stderr, "syubil fuzz: %v\n", err)
		return 2
	}

	if *jsonOut {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(rep)
		if !rep.OK() {
			return 1
		}
		return 0
	}

	if len(rep.Results) == 0 {
		fmt.Printf("PASS fuzz burst: 0 native fuzz targets found in %s\n", filepath.Clean(rootDir))
		return 0
	}

	for _, r := range rep.Results {
		status := "PASS"
		if !r.Passed {
			status = "FAIL"
		}
		fmt.Printf("%-4s %-24s %-28s %8.1f ms\n", status, r.Target.RelDir, r.Target.FuncName, float64(r.Duration.Microseconds())/1000.0)
		if !r.Passed && r.Output != "" {
			fmt.Fprintf(os.Stderr, "  output: %s\n", r.Output)
		}
	}

	totalMs := float64(rep.Duration.Microseconds()) / 1000.0
	if rep.OK() {
		fmt.Printf("PASS fuzz burst: %d/%d targets passed (fuzztime=%s) in %.1f ms\n", rep.Passed, len(rep.Results), rep.FuzzTime, totalMs)
		return 0
	}
	fmt.Printf("FAIL fuzz burst: %d/%d targets failed (fuzztime=%s) in %.1f ms\n", rep.Failed, len(rep.Results), rep.FuzzTime, totalMs)
	return 1
}
