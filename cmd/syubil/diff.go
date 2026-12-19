package main

import (
	"flag"
	"fmt"
	"os"
	"strings"

	"github.com/NullPunktsystems/syubil/pkg/diff"
	"github.com/NullPunktsystems/syubil/pkg/report"
)

func runDiff(args []string) int {
	fs := flag.NewFlagSet("syubil diff", flag.ContinueOnError)
	var cf checkFlags
	bindCheckFlags(fs, &cf, false)
	baseRef := fs.String("base", "origin/main", "git base ref to diff against (e.g. origin/main, HEAD~1)")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if fs.NArg() > 0 {
		*baseRef = fs.Arg(0)
	}

	wd, err := os.Getwd()
	if err != nil {
		fmt.Fprintf(os.Stderr, "syubil diff: %v\n", err)
		return 2
	}

	changed, repoRoot, err := diff.GitChangedLines(wd, *baseRef)
	if err != nil {
		fmt.Fprintf(os.Stderr, "syubil diff: %v\n", err)
		return 2
	}
	scope, err := diff.ComputeImpact(repoRoot, *baseRef, changed)
	if err != nil {
		fmt.Fprintf(os.Stderr, "syubil diff: %v\n", err)
		return 2
	}

	if len(scope.ImpactedPkgDirs) == 0 {
		fmt.Printf("PR READY (PASS): 0 changed Go packages since %s\n", *baseRef)
		return 0
	}

	rep, cfg, _, err := executeCheck(scope.ImpactedPkgDirs, cf)
	if err != nil {
		fmt.Fprintf(os.Stderr, "syubil diff: %v\n", err)
		return 2
	}

	// Filter findings down to touched lines/functions + transitive callers.
	filtered := report.New(version)
	filtered.Summary.Packages = len(scope.ImpactedPkgDirs)
	filtered.Summary.Functions = scope.TouchedFuncCount + scope.CallerFuncCount
	filtered.Summary.ElapsedMs = rep.Summary.ElapsedMs
	for _, f := range scope.FilterFindings(rep.Findings) {
		filtered.Add(f)
	}
	filtered.Normalize()

	switch {
	case cf.sarifOut:
		if err := report.WriteSARIF(os.Stdout, filtered, report.SARIFOptions{
			BaseDir:     repoRoot,
			ToolName:    "Syubil",
			ToolVersion: version,
			Indent:      true,
		}); err != nil {
			fmt.Fprintf(os.Stderr, "syubil diff: sarif: %v\n", err)
			return 2
		}
	case cf.jsonOut:
		if err := report.WriteJSON(os.Stdout, filtered, true); err != nil {
			fmt.Fprintf(os.Stderr, "syubil diff: json: %v\n", err)
			return 2
		}
	default:
		_ = report.WriteTerminal(os.Stdout, filtered, report.TerminalOptions{
			ShowProved:   cf.verbose,
			ShowSnippets: true,
			BaseDir:      repoRoot,
		})
		verdict := "PASS"
		failOnWarn := strings.EqualFold(cfg.FailOn, "warning")
		if filtered.Summary.Failed > 0 || (failOnWarn && filtered.Summary.Warnings > 0) {
			verdict = "FAIL"
		}
		fmt.Printf("\nPR Verdict: %s (base=%s, touched_funcs=%d, transitive_callers=%d, contract_coverage=%.1f%%, failed=%d, warnings=%d)\n",
			verdict, *baseRef, scope.TouchedFuncCount, scope.CallerFuncCount, scope.ContractCoveragePct,
			filtered.Summary.Failed, filtered.Summary.Warnings)
	}

	if strings.EqualFold(cfg.FailOn, "warning") {
		if filtered.Summary.Failed > 0 || filtered.Summary.Warnings > 0 {
			return 1
		}
		return 0
	}
	if filtered.Summary.Failed > 0 {
		return 1
	}
	return 0
}
