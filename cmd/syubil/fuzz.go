package main

import (
	"flag"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"

	"github.com/NullPunktsystems/syubil/pkg/fuzzgen"
	"github.com/NullPunktsystems/syubil/pkg/workspace"
)

func runFuzz(args []string) int {
	fs := flag.NewFlagSet("syubil fuzz", flag.ContinueOnError)
	dryRun := fs.Bool("dry-run", true, "print generated fuzz tests without writing files (default)")
	writeFiles := fs.Bool("write", false, "write syubil_fuzz_test.go into target packages")
	runNow := fs.Bool("run", false, "write and execute generated fuzz seed corpus with go test")
	contractedOnly := fs.Bool("contracted-only", false, "only generate fuzz targets for functions with //syubil:* contracts")
	maxSeeds := fs.Int("max-seeds", 24, "maximum f.Add seed tuples per fuzz target")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if *writeFiles || *runNow {
		*dryRun = false
	}

	paths := fs.Args()
	if len(paths) == 0 {
		paths = []string{"./..."}
	}

	ws, err := workspace.Load(paths, workspace.Options{})
	if err != nil {
		fmt.Fprintf(os.Stderr, "syubil fuzz: %v\n", err)
		return 2
	}

	totalTargets := 0
	var writtenDirs []string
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
		writtenDirs = append(writtenDirs, pkg.Dir)
		fmt.Printf("GENERATED %s (%d fuzz target(s))\n", out.OutFile, len(out.Targets))
	}

	if totalTargets == 0 {
		fmt.Println("No fuzzable exported/contracted functions found.")
		return 0
	}
	if *dryRun {
		fmt.Printf("Planned %d fuzz target(s). Re-run with --write (or --run) to emit syubil_fuzz_test.go.\n", totalTargets)
		return 0
	}

	if *runNow {
		for _, dir := range writtenDirs {
			cmd := exec.Command("go", "test", "-count=1", "-run=^FuzzSyubil", ".")
			cmd.Dir = dir
			outBytes, err := cmd.CombinedOutput()
			if err != nil {
				fmt.Fprintf(os.Stderr, "FAIL fuzz seed corpus in %s:\n%s\n", filepath.Base(dir), strings.TrimSpace(string(outBytes)))
				return 1
			}
			fmt.Printf("PASS fuzz seed corpus in %s\n", dir)
		}
	}
	return 0
}
