// Command syubil is an ultra-fast pure-Go static formal contract verifier,
// deadlock prover, and automatic contract inference tool.
package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/NullPunktsystems/syubil/pkg/infer"
	"github.com/NullPunktsystems/syubil/pkg/lockcheck"
	"github.com/NullPunktsystems/syubil/pkg/prover"
	"github.com/NullPunktsystems/syubil/pkg/report"
)

const version = "0.10.0"

func main() {
	os.Exit(run(os.Args[1:]))
}

func run(args []string) int {
	if len(args) > 0 {
		switch args[0] {
		case "check":
			return runCheck(args[1:])
		case "verify":
			return runVerify(args[1:])
		case "hook":
			return runHook(args[1:])
		case "binary-audit":
			return runBinaryAudit(args[1:])
		case "test":
			return runTest(args[1:])
		case "auto-test":
			return runAutoTest(args[1:])
		case "test-audit":
			return runTestAudit(args[1:])
		case "fix":
			return runFix(args[1:])
		case "watch":
			return runWatch(args[1:])
		case "doctor":
			return runDoctor(args[1:])
		case "mutate":
			return runMutate(args[1:])
		case "diff":
			return runDiff(args[1:])
		case "fuzz":
			return runFuzz(args[1:])
		case "lsp":
			return runLSP(args[1:])
		case "explain":
			return runExplain(args[1:])
		case "policy":
			return runPolicy(args[1:])
		case "config":
			return runConfig(args[1:])
		case "bench":
			return runBench(args[1:])
		case "compat":
			return runCompat(args[1:])
		case "cov":
			return runCov(args[1:])
		case "init":
			return runInitV2(args[1:])
		case "baseline":
			return runBaseline(args[1:])
		case "lockcheck":
			return runLockcheck(args[1:])
		case "infer":
			return runInfer(args[1:])
		}
	}
	return runProve(args)
}

func runProve(args []string) int {
	fs := flag.NewFlagSet("syubil", flag.ContinueOnError)
	jsonOut := fs.Bool("json", false, "emit machine-readable JSON verification report")
	sarifOut := fs.Bool("sarif", false, "emit GitHub Code Scanning SARIF 2.1.0 report")
	verbose := fs.Bool("v", false, "print every proved function")
	showVersion := fs.Bool("version", false, "print syubil version and exit")
	fs.Usage = func() {
		fmt.Fprintf(os.Stderr, "Usage:\n  syubil verify [--mode pre-commit|verify|full|release] [flags] [dir]\n  syubil hook <pre-commit|pre-push> [flags]\n  syubil config <show|validate|schema|profiles|diff> [flags]\n  syubil policy <validate|check|explain|schema|init> [flags]\n  syubil binary-audit [--config syubil.toml] [--pkg ./cmd/...] [--json] [dir]\n  syubil check [flags] [paths...]\n  syubil test [--inline-only] [--no-manual] [--auto-test] [--replace-report] [flags] [paths...]\n  syubil auto-test [--dry-run] [--race] [--timeout 10s] [--max-cases 32] [--json] [paths...]\n  syubil test-audit [--emit-directives] [--migrate] [--verify] [--write] [--json] [paths...]\n  syubil fix [--dry-run|--write] [flags] [paths...]\n  syubil watch [--interval 250ms] [flags] [paths...]\n  syubil doctor [--install] [--strict] [dir]\n  syubil mutate [--static-only] [--min-score N] [dir]\n  syubil diff [--base origin/main] [--equiv] [flags] [base]\n  syubil fuzz [--dry-run|--write|--run] [--fuzztime 2s] [paths...]\n  syubil explain [--list] [--category CAT] [--json] [RULE_ID]\n  syubil bench [--baseline a.txt] [--current b.txt] [--policy syubil.toml]\n  syubil compat [--json] <old-dir> <new-dir>\n  syubil cov [--profile coverage.out] [--badge syubil-badge.svg] [--min N] [paths...]\n  syubil lsp [--config syubil.toml]\n  syubil init [--profile P] [--rules-v3] [--preset P] [--zero-test] [--ci] [--force] [dir]\n  syubil baseline [flags] [paths...]\n  syubil [flags] [packages or .go files]\n  syubil lockcheck [flags] [dirs...]\n  syubil infer [flags] [paths...]\n\nFlags:\n")
		fs.PrintDefaults()
	}

	if err := fs.Parse(args); err != nil {
		return 2
	}
	if *showVersion {
		fmt.Printf("syubil v%s\n", version)
		return 0
	}

	patterns := fs.Args()
	if len(patterns) == 0 {
		patterns = []string{"./..."}
	}

	wd, err := os.Getwd()
	if err != nil {
		fmt.Fprintf(os.Stderr, "syubil: %v\n", err)
		return 2
	}

	rep, err := prover.VerifyPackages(patterns, wd)
	if err != nil {
		fmt.Fprintf(os.Stderr, "syubil: %v\n", err)
		return 2
	}

	if *sarifOut {
		unified := proverToReport(rep)
		if err := report.WriteSARIF(os.Stdout, unified, report.SARIFOptions{
			BaseDir:     wd,
			ToolName:    "Syubil",
			ToolVersion: version,
			Indent:      true,
		}); err != nil {
			fmt.Fprintf(os.Stderr, "syubil: sarif: %v\n", err)
			return 2
		}
		if !rep.OK() {
			return 1
		}
		return 0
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

	if *verbose {
		for _, pkg := range rep.Packages {
			for _, fn := range pkg.Functions {
				if fn.Proved {
					fmt.Printf("PROVED %s:%d: %s (%d checks)\n", fn.File, fn.Line, fn.FuncName, fn.Checks)
				}
			}
		}
	}

	for _, finding := range rep.Findings() {
		fmt.Println(finding.String())
	}

	ms := float64(rep.Duration.Microseconds()) / 1000.0
	if rep.OK() {
		fmt.Printf("PROVED %d contracts across %d packages in %.2f ms\n",
			rep.ProvedContracts, len(rep.Packages), ms)
		return 0
	}

	fmt.Printf("FAILED %d/%d contracts across %d packages in %.2f ms\n",
		rep.FailedContracts, rep.TotalContracts, len(rep.Packages), ms)
	return 1
}

func runLockcheck(args []string) int {
	fs := flag.NewFlagSet("syubil lockcheck", flag.ContinueOnError)
	jsonOut := fs.Bool("json", false, "emit JSON output")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	dirs := fs.Args()
	if len(dirs) == 0 {
		dirs = []string{"."}
	}

	start := time.Now()
	var allFindings []lockcheck.Finding
	totalFuncs := 0
	for _, d := range dirs {
		clean := strings.TrimSuffix(d, "/...")
		if clean == "" {
			clean = "."
		}
		rep, err := lockcheck.CheckDir(clean)
		if err != nil {
			fmt.Fprintf(os.Stderr, "syubil lockcheck: %v\n", err)
			return 2
		}
		totalFuncs += rep.Functions
		allFindings = append(allFindings, rep.Findings...)
	}
	elapsed := time.Since(start)

	if *jsonOut {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(map[string]any{
			"functions_analyzed": totalFuncs,
			"findings":           allFindings,
			"duration_ms":        float64(elapsed.Microseconds()) / 1000.0,
		})
		if len(allFindings) > 0 {
			return 1
		}
		return 0
	}

	for _, f := range allFindings {
		fmt.Println(f.String())
	}
	ms := float64(elapsed.Microseconds()) / 1000.0
	if len(allFindings) == 0 {
		fmt.Printf("PROVED 0 deadlocks across %d functions in %.2f ms\n", totalFuncs, ms)
		return 0
	}
	fmt.Printf("FAILED %d lock hazards across %d functions in %.2f ms\n", len(allFindings), totalFuncs, ms)
	return 1
}

func runInfer(args []string) int {
	fs := flag.NewFlagSet("syubil infer", flag.ContinueOnError)
	jsonOut := fs.Bool("json", false, "emit deterministic JSON report")
	sarifOut := fs.Bool("sarif", false, "emit SARIF 2.1.0 report")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	paths := fs.Args()
	if len(paths) == 0 {
		paths = []string{"./..."}
	}

	res, err := infer.AnalyzePaths(paths, infer.Options{})
	if err != nil {
		fmt.Fprintf(os.Stderr, "syubil infer: %v\n", err)
		return 2
	}

	rep := res.ToReport(version)
	wd, _ := os.Getwd()
	switch {
	case *sarifOut:
		if err := report.WriteSARIF(os.Stdout, rep, report.SARIFOptions{
			BaseDir:     wd,
			ToolName:    "Syubil",
			ToolVersion: version,
			Indent:      true,
		}); err != nil {
			fmt.Fprintf(os.Stderr, "syubil infer: %v\n", err)
			return 2
		}
	case *jsonOut:
		if err := report.WriteJSON(os.Stdout, rep, true); err != nil {
			fmt.Fprintf(os.Stderr, "syubil infer: %v\n", err)
			return 2
		}
	default:
		if err := report.WriteTerminal(os.Stdout, rep, report.TerminalOptions{}); err != nil {
			fmt.Fprintf(os.Stderr, "syubil infer: %v\n", err)
			return 2
		}
	}
	return 0
}

func proverToReport(rep *prover.Report) *report.Report {
	out := report.New(version)
	out.Summary.Packages = len(rep.Packages)
	out.Summary.Functions = rep.TotalContracts
	out.Summary.ElapsedMs = float64(rep.Duration.Microseconds()) / 1000.0
	for _, pkg := range rep.Packages {
		for _, fn := range pkg.Functions {
			if fn.Proved {
				out.Add(report.Finding{
					RuleID:   "SYUBIL_CONTRACT",
					Kind:     "contract",
					Status:   report.StatusProved,
					Severity: report.SeverityNote,
					Package:  pkg.PkgPath,
					Function: fn.FuncName,
					File:     filepath.Clean(fn.File),
					Line:     fn.Line,
					Message:  fmt.Sprintf("proved %d contract checks", fn.Checks),
				})
				continue
			}
			for _, f := range fn.Findings {
				ce := map[string]string{}
				if f.Counterexample != "" {
					ce["witness"] = f.Counterexample
				}
				out.Add(report.Finding{
					RuleID:         "SYUBIL_" + strings.ToUpper(f.Kind),
					Kind:           f.Kind,
					Status:         report.StatusFailed,
					Severity:       report.SeverityError,
					Package:        pkg.PkgPath,
					Function:       f.FuncName,
					File:           filepath.Clean(f.File),
					Line:           f.Line,
					Col:            f.Col,
					Message:        f.Message,
					Counterexample: ce,
				})
			}
		}
	}
	return out
}
