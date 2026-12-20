package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"go/ast"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/NullPunktsystems/syubil/pkg/autotest"
	"github.com/NullPunktsystems/syubil/pkg/cache"
	"github.com/NullPunktsystems/syubil/pkg/concurrency"
	"github.com/NullPunktsystems/syubil/pkg/fasteval"
	"github.com/NullPunktsystems/syubil/pkg/report"
	"github.com/NullPunktsystems/syubil/pkg/security"
	"github.com/NullPunktsystems/syubil/pkg/testaudit"
	"github.com/NullPunktsystems/syubil/pkg/testengine"
	"github.com/NullPunktsystems/syubil/pkg/workspace"
)

func runTest(args []string) int {
	fs := flag.NewFlagSet("syubil test", flag.ContinueOnError)
	var cf checkFlags
	fs.StringVar(&cf.configPath, "config", "", "path to syubil.toml configuration file")
	fs.StringVar(&cf.profile, "profile", "", "verification profile: strict|balanced|fast|ci|security")
	fs.StringVar(&cf.enableRules, "enable", "", "comma-separated rule IDs to enable")
	fs.StringVar(&cf.disableRules, "disable", "", "comma-separated rule IDs to disable")
	fs.StringVar(&cf.excludeGlobs, "exclude", "", "comma-separated exclude path globs")
	fs.StringVar(&cf.cacheDir, "cache-dir", "", "directory for incremental proof & test cache")
	fs.BoolVar(&cf.noCache, "no-cache", false, "disable incremental disk cache")
	fs.IntVar(&cf.workers, "workers", 0, "number of parallel workers (0 = auto)")
	fs.BoolVar(&cf.includeTests, "include-tests", false, "include *_test.go files in static stage")

	raceFlag := fs.Bool("race", false, "enable Go race detector (-race)")
	noRaceFlag := fs.Bool("no-race", false, "disable Go race detector even if enabled in syubil.toml")
	repeatFlag := fs.Int("repeat", 0, "repeat test suite N times for flake detection (0 = config default)")
	proptestFlag := fs.Bool("proptest", false, "generate and run contract-guided boundary property tests")
	noProptestFlag := fs.Bool("no-proptest", false, "disable property tests even if enabled in syubil.toml")
	keepPropTests := fs.Bool("keep-proptests", false, "keep generated *_syubil_gen_test.go files on disk")
	failFastFlag := fs.Bool("fail-fast-static", false, "abort before go test when Stage 1 static provers fail")
	noFailFastFlag := fs.Bool("no-fail-fast", false, "run Stage 4 go test even if Stage 1 has static failures")
	skipStatic := fs.Bool("skip-static", false, "skip Stage 1 static provers")
	skipGoTest := fs.Bool("skip-go-test", false, "skip Stage 4 manual go test execution")
	inlineOnly := fs.Bool("inline-only", false, "run Stage 2 FastEval inline //syubil:* specs only (microsecond mode)")
	noManual := fs.Bool("no-manual", false, "skip Stage 4 manual *_test.go execution (Static + FastEval + AutoTest v2)")
	autoTestFlag := fs.Bool("auto-test", false, "run Stage 3 batched cached AutoTest v2")
	replaceReport := fs.Bool("replace-report", false, "print *_test.go replaceability summary via testaudit")
	changedOnly := fs.Bool("changed-only", false, "skip Stage 4 go test for packages cached as PASS")
	runPattern := fs.String("run", "", "pass -run pattern to go test")
	fuzzPattern := fs.String("fuzz", "", "pass -fuzz pattern to go test")
	fuzzTime := fs.Duration("fuzztime", 0, "pass -fuzztime duration to go test")
	timeout := fs.Duration("timeout", 5*time.Minute, "overall timeout for test execution")
	jsonOut := fs.Bool("json", false, "emit deterministic JSON test report")
	sarifOut := fs.Bool("sarif", false, "emit SARIF 2.1.0 report")
	junitOut := fs.Bool("junit", false, "emit JUnit XML report to stdout")
	junitFile := fs.String("junit-out", "", "also write JUnit XML report to file path")

	if err := fs.Parse(args); err != nil {
		return 2
	}

	wd, err := os.Getwd()
	if err != nil {
		fmt.Fprintf(os.Stderr, "syubil test: %v\n", err)
		return 2
	}
	paths := fs.Args()
	if len(paths) == 0 {
		paths = []string{"./..."}
	}

	// Fast path: --inline-only runs Stage 2 FastEval inline specs directly in microseconds.
	if *inlineOnly {
		return runInlineOnly(wd, paths, *jsonOut)
	}

	cfg, err := resolveConfig(wd, cf)
	if err != nil {
		fmt.Fprintf(os.Stderr, "syubil test: %v\n", err)
		return 2
	}

	useRace := cfg.Test.Race
	if *raceFlag {
		useRace = true
	}
	if *noRaceFlag {
		useRace = false
	}

	usePropTest := cfg.Test.Proptest
	if *proptestFlag {
		usePropTest = true
	}
	if *noProptestFlag {
		usePropTest = false
	}

	useFailFast := cfg.Test.FailFastStatic
	if *failFastFlag {
		useFailFast = true
	}
	if *noFailFastFlag {
		useFailFast = false
	}

	repeat := cfg.Test.Repeat
	if repeat <= 0 {
		repeat = 1
	}
	if *repeatFlag > 0 {
		repeat = *repeatFlag
	}

	var store *cache.Store
	if !cfg.NoCache && cfg.CacheDir != "" {
		store, err = cache.Open(cfg.CacheDir)
		if err != nil {
			fmt.Fprintf(os.Stderr, "syubil test: %v\n", err)
			return 2
		}
	} else {
		store, _ = cache.Open("")
	}

	secOpts := securityOptionsFromConfig(cfg)
	concOpts := concurrencyOptionsFromConfig(cfg)

	opts := testengine.DefaultRunOptions()
	opts.Paths = paths
	opts.WorkDir = wd
	opts.Workers = cfg.MaxWorkers
	opts.Race = useRace
	opts.Repeat = repeat
	opts.PropTest = usePropTest
	opts.KeepPropTests = *keepPropTests
	opts.FailFastStatic = useFailFast
	opts.SkipStatic = *skipStatic
	opts.SkipGoTest = *skipGoTest || *noManual
	opts.ChangedOnly = *changedOnly
	opts.RunPattern = *runPattern
	opts.Fuzz = *fuzzPattern
	opts.FuzzTime = *fuzzTime
	opts.Timeout = *timeout
	opts.CacheStore = store
	opts.ConfigHash = cfg.ConfigHash()
	opts.IncludeTestsStatic = cfg.IncludeTests
	opts.ExcludeGlobs = cfg.Exclude
	opts.SafetyOpts = safetyOptionsFromConfig(cfg)
	opts.ToolVersion = version
	opts.ExtraStaticCheckers = []testengine.StaticChecker{
		{
			Name: "security",
			Check: func(pkg *workspace.Package) []report.Finding {
				allAST := make([]*ast.File, 0, len(pkg.Syntax)+len(pkg.TestSyntax))
				allAST = append(allAST, pkg.Syntax...)
				allAST = append(allAST, pkg.TestSyntax...)
				if len(allAST) == 0 {
					return nil
				}
				var out []report.Finding
				for _, f := range security.CheckFiles(pkg.Fset, pkg.ImportPath, allAST, secOpts) {
					if f, ok := applyRuleConfig(f, wd, cfg); ok {
						out = append(out, f)
					}
				}
				return out
			},
		},
		{
			Name: "concurrency",
			Check: func(pkg *workspace.Package) []report.Finding {
				allAST := make([]*ast.File, 0, len(pkg.Syntax)+len(pkg.TestSyntax))
				allAST = append(allAST, pkg.Syntax...)
				allAST = append(allAST, pkg.TestSyntax...)
				if len(allAST) == 0 {
					return nil
				}
				var out []report.Finding
				for _, f := range concurrency.CheckFiles(pkg.Fset, pkg.ImportPath, allAST, concOpts) {
					if f, ok := applyRuleConfig(f, wd, cfg); ok {
						out = append(out, f)
					}
				}
				return out
			},
		},
	}

	// Stage 2: FastEval inline //syubil:* specs across target directories.
	feReports, feFailed, feFallbacks := runFastEvalStage(wd, paths)

	// Stage 3: Batched Cached AutoTest v2 (runs when --auto-test, --no-manual, or FastEval had fallbacks).
	var autoRep *autotest.Report
	if *autoTestFlag || *noManual || feFallbacks > 0 {
		autoOpts := autotest.OptionsFromConfig(wd, paths, autotest.ConfigInput{
			Enabled:   cfg.Autotest.Enabled,
			Race:      useRace,
			MaxCases:  cfg.Autotest.MaxCasesPerFunc,
			TimeoutMS: cfg.Autotest.TimeoutSec * 1000,
			NoCache:   cfg.NoCache || !cfg.Autotest.Cache,
		})
		if autoOpts.CacheDir == "" && !cfg.NoCache && cfg.CacheDir != "" {
			autoOpts.CacheDir = filepath.Join(cfg.CacheDir, "autotest")
		}
		if autoOpts.Timeout <= 0 {
			autoOpts.Timeout = 15 * time.Second
		}
		var aerr error
		autoRep, aerr = autotest.Run(autoOpts)
		if aerr != nil {
			fmt.Fprintf(os.Stderr, "syubil test: auto-test stage: %v\n", aerr)
		}
	}

	// Stage 1 (Static) + Stage 4 (Manual *_test.go) via testengine.
	ctx := context.Background()
	if *timeout > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, *timeout)
		defer cancel()
	}

	res, err := testengine.Run(ctx, opts)
	if err != nil {
		fmt.Fprintf(os.Stderr, "syubil test: %v\n", err)
		return 2
	}

	if *junitFile != "" {
		f, err := os.Create(*junitFile)
		if err != nil {
			fmt.Fprintf(os.Stderr, "syubil test: junit-out: %v\n", err)
			return 2
		}
		if err := testengine.WriteJUnit(f, res); err != nil {
			_ = f.Close()
			fmt.Fprintf(os.Stderr, "syubil test: junit-out: %v\n", err)
			return 2
		}
		if err := f.Close(); err != nil {
			fmt.Fprintf(os.Stderr, "syubil test: junit-out: %v\n", err)
			return 2
		}
	}

	switch {
	case *junitOut:
		if err := testengine.WriteJUnit(os.Stdout, res); err != nil {
			fmt.Fprintf(os.Stderr, "syubil test: junit: %v\n", err)
			return 2
		}
	case *sarifOut:
		if err := res.WriteSARIF(os.Stdout, report.SARIFOptions{
			BaseDir:     wd,
			ToolName:    "Syubil",
			ToolVersion: version,
			Indent:      true,
		}); err != nil {
			fmt.Fprintf(os.Stderr, "syubil test: sarif: %v\n", err)
			return 2
		}
	case *jsonOut:
		if err := res.WriteJSON(os.Stdout, true); err != nil {
			fmt.Fprintf(os.Stderr, "syubil test: json: %v\n", err)
			return 2
		}
	default:
		if err := res.WriteTerminal(os.Stdout, wd); err != nil {
			fmt.Fprintf(os.Stderr, "syubil test: %v\n", err)
			return 2
		}
		printUnifiedStagesSummary(feReports, autoRep)
		if *replaceReport {
			if auditRep, aerr := testaudit.Run(testaudit.Options{WorkDir: wd, Patterns: paths}); aerr == nil {
				fmt.Printf("\nTest Replaceability: %.1f%% tests (%d/%d), %.1f%% files (%d/%d) [static=%d auto=%d inline=%d manual=%d]\n",
					auditRep.ReplaceableTestsPct,
					auditRep.ProvedStatic+auditRep.CoveredAutoTest+auditRep.ConvertibleInline, auditRep.TotalTests,
					auditRep.ReplaceableFilesPct, auditRep.ReplaceableFiles, auditRep.TotalFiles,
					auditRep.ProvedStatic, auditRep.CoveredAutoTest, auditRep.ConvertibleInline, auditRep.KeepManual)
			}
		}
	}

	if feFailed > 0 {
		return 1
	}
	if autoRep != nil && len(autoRep.Failures) > 0 {
		return 1
	}
	if !res.Success() {
		return 1
	}
	if strings.EqualFold(cfg.FailOn, "warning") && res.Stage1.Warnings > 0 {
		return 1
	}
	return 0
}

func runInlineOnly(wd string, paths []string, jsonOut bool) int {
	start := time.Now()
	reports, failed, fallbacks := runFastEvalStage(wd, paths)
	passed, totalCases := 0, 0
	for _, r := range reports {
		passed += r.Passed
		totalCases += r.TotalCases
	}
	elapsedMs := float64(time.Since(start).Microseconds()) / 1000.0
	if jsonOut {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(reports)
	} else {
		for _, r := range reports {
			for _, cr := range r.Results {
				if cr.Status == fasteval.StatusFail {
					fmt.Printf("FAIL [fasteval] %s:%d %s: %s\n", cr.Directive.File, cr.Directive.Line, cr.Directive.Raw, cr.Message)
				}
			}
		}
		status := "PASS"
		if failed > 0 {
			status = "FAIL"
		}
		fmt.Printf("%s inline-only: %d passed, %d failed, %d fallbacks (%d cases) in %.2f ms\n",
			status, passed, failed, fallbacks, totalCases, elapsedMs)
	}
	if failed > 0 {
		return 1
	}
	return 0
}

func runFastEvalStage(wd string, paths []string) ([]*fasteval.PackageReport, int, int) {
	dirs := collectGoDirs(wd, paths)
	var reports []*fasteval.PackageReport
	totalFailed, totalFallbacks := 0, 0
	opts := fasteval.DefaultOptions()
	for _, d := range dirs {
		rep, err := fasteval.RunDir(d, opts)
		if err != nil || len(rep.Results) == 0 {
			continue
		}
		reports = append(reports, rep)
		totalFailed += rep.Failed
		totalFallbacks += rep.Fallbacks
	}
	return reports, totalFailed, totalFallbacks
}

func printUnifiedStagesSummary(feReports []*fasteval.PackageReport, autoRep *autotest.Report) {
	if len(feReports) > 0 {
		passed, failed, fallbacks, cases := 0, 0, 0, 0
		var ms float64
		for _, r := range feReports {
			passed += r.Passed
			failed += r.Failed
			fallbacks += r.Fallbacks
			cases += r.TotalCases
			ms += r.ElapsedMs
			for _, cr := range r.Results {
				if cr.Status == fasteval.StatusFail {
					fmt.Printf("FAIL [fasteval] %s:%d %s: %s\n", cr.Directive.File, cr.Directive.Line, cr.Directive.Raw, cr.Message)
				}
			}
		}
		fmt.Printf("Stage 2 (FastEval Inline): %d passed, %d failed, %d fallbacks (%d cases) in %.2f ms\n",
			passed, failed, fallbacks, cases, ms)
	}
	if autoRep != nil {
		for _, f := range autoRep.Failures {
			fmt.Printf("FAIL [auto-test:%s] %s.%s: %s\n  Repro: %s\n", f.Kind, f.Package, f.Function, f.Message, f.Repro)
		}
		fmt.Printf("Stage 3 (AutoTest v2): %d packages (%d cached), %d cases (%d fasteval), %d failures in %.2f ms\n",
			len(autoRep.Packages), autoRep.CachedPackages, autoRep.TotalCases, autoRep.FastEvalCases, len(autoRep.Failures), autoRep.ElapsedMs)
	}
}

func collectGoDirs(wd string, patterns []string) []string {
	seen := make(map[string]bool)
	var out []string
	add := func(d string) {
		abs, err := filepath.Abs(d)
		if err != nil || seen[abs] {
			return
		}
		entries, err := os.ReadDir(abs)
		if err != nil {
			return
		}
		for _, e := range entries {
			if !e.IsDir() && strings.HasSuffix(e.Name(), ".go") && !strings.HasSuffix(e.Name(), "_test.go") {
				seen[abs] = true
				out = append(out, abs)
				return
			}
		}
	}
	for _, pat := range patterns {
		recursive := strings.HasSuffix(pat, "/...") || pat == "..."
		base := strings.TrimSuffix(pat, "/...")
		if base == "..." || base == "" {
			base = "."
		}
		if !filepath.IsAbs(base) {
			base = filepath.Join(wd, base)
		}
		if !recursive {
			add(base)
			continue
		}
		_ = filepath.WalkDir(base, func(p string, d os.DirEntry, err error) error {
			if err != nil || !d.IsDir() {
				return nil
			}
			name := d.Name()
			if p != base && (strings.HasPrefix(name, ".") || name == "vendor" || name == "testdata" || name == "node_modules") {
				return filepath.SkipDir
			}
			add(p)
			return nil
		})
	}
	return out
}
