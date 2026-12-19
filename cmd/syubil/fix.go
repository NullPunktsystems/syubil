package main

import (
	"flag"
	"fmt"
	"os"
	"sort"
	"strings"

	"github.com/NullPunktsystems/syubil/pkg/fixer"
	"github.com/NullPunktsystems/syubil/pkg/report"
)

func runFix(args []string) int {
	fs := flag.NewFlagSet("syubil fix", flag.ContinueOnError)
	var cf checkFlags
	bindCheckFlags(fs, &cf, false)
	dryRun := fs.Bool("dry-run", true, "print unified diffs without modifying files (default)")
	writeFiles := fs.Bool("write", false, "apply safe fixes directly to source files")
	rulesFlag := fs.String("rules", "", "comma-separated fixable rules (default: SYUBIL003,SYUBIL006,SYUBIL009)")
	limitExpr := fs.String("limit", "10<<20", "byte limit expression for SYUBIL009 io.LimitReader")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if *writeFiles {
		*dryRun = false
	}

	rep, _, wd, err := executeCheck(fs.Args(), cf)
	if err != nil {
		fmt.Fprintf(os.Stderr, "syubil fix: %v\n", err)
		return 2
	}

	opts := fixer.Options{LimitExpr: *limitExpr}
	if *rulesFlag != "" {
		opts.Rules = make(map[string]bool)
		for _, r := range splitCSV(*rulesFlag) {
			opts.Rules[strings.ToUpper(r)] = true
		}
	}

	byFile := make(map[string][]report.Finding)
	for _, f := range rep.Findings {
		if f.File == "" || f.Status == report.StatusProved {
			continue
		}
		byFile[f.File] = append(byFile[f.File], f)
	}

	files := make([]string, 0, len(byFile))
	for fp := range byFile {
		files = append(files, fp)
	}
	sort.Strings(files)

	var patches []*fixer.FilePatch
	totalFixes := 0
	for _, fp := range files {
		src, err := os.ReadFile(fp)
		if err != nil {
			fmt.Fprintf(os.Stderr, "syubil fix: read %s: %v\n", fp, err)
			continue
		}
		patch, err := fixer.PlanFile(fp, relToWD(fp, wd), src, byFile[fp], opts)
		if err != nil {
			fmt.Fprintf(os.Stderr, "syubil fix: %v\n", err)
			continue
		}
		if patch != nil {
			patches = append(patches, patch)
			totalFixes += len(patch.Fixes)
		}
	}

	if len(patches) == 0 {
		fmt.Println("No auto-fixable findings (SYUBIL003, SYUBIL006, SYUBIL009).")
		return 0
	}

	if *dryRun {
		for _, p := range patches {
			fmt.Print(p.Diff)
		}
		fmt.Printf("\nPlanned %d fix(es) across %d file(s). Re-run with --write to apply.\n", totalFixes, len(patches))
		return 0
	}

	if err := fixer.ApplyPatches(patches); err != nil {
		fmt.Fprintf(os.Stderr, "syubil fix: %v\n", err)
		return 2
	}
	for _, p := range patches {
		fmt.Printf("FIXED %s (%d change(s))\n", p.DisplayPath, len(p.Fixes))
		for _, fx := range p.Fixes {
			fmt.Printf("  - [%s] line %d: %s\n", fx.RuleID, fx.Line, fx.Description)
		}
	}
	fmt.Printf("Applied %d fix(es) across %d file(s).\n", totalFixes, len(patches))
	return 0
}
