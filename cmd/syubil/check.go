package main

import (
	"flag"
	"fmt"
	"go/ast"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/NullPunktsystems/syubil/pkg/alloccheck"
	"github.com/NullPunktsystems/syubil/pkg/bullshit"
	"github.com/NullPunktsystems/syubil/pkg/cache"
	"github.com/NullPunktsystems/syubil/pkg/complexity"
	"github.com/NullPunktsystems/syubil/pkg/concurrency"
	"github.com/NullPunktsystems/syubil/pkg/config"
	"github.com/NullPunktsystems/syubil/pkg/cryptocheck"
	"github.com/NullPunktsystems/syubil/pkg/deadcode"
	"github.com/NullPunktsystems/syubil/pkg/htmlreport"
	"github.com/NullPunktsystems/syubil/pkg/hygiene"
	"github.com/NullPunktsystems/syubil/pkg/infer"
	"github.com/NullPunktsystems/syubil/pkg/lockcheck"
	"github.com/NullPunktsystems/syubil/pkg/netcheck"
	"github.com/NullPunktsystems/syubil/pkg/prover"
	"github.com/NullPunktsystems/syubil/pkg/racecheck"
	"github.com/NullPunktsystems/syubil/pkg/report"
	"github.com/NullPunktsystems/syubil/pkg/scaffold"
	"github.com/NullPunktsystems/syubil/pkg/security"
	"github.com/NullPunktsystems/syubil/pkg/sqlcheck"
	"github.com/NullPunktsystems/syubil/pkg/workspace"
)

type checkFlags struct {
	configPath   string
	profile      string
	enableRules  string
	disableRules string
	excludeGlobs string
	cacheDir     string
	noCache      bool
	baselinePath string
	jsonOut      bool
	sarifOut     bool
	htmlOut      bool
	formatFlag   string
	ghaOut       bool
	junitOut     bool
	summaryOut   bool
	verbose      bool
	includeTests bool
	workers      int
	failOn       string
	outPath      string
}

func bindCheckFlags(fs *flag.FlagSet, cf *checkFlags, forBaseline bool) {
	fs.StringVar(&cf.configPath, "config", "", "path to syubil.toml configuration file")
	fs.StringVar(&cf.profile, "profile", "", "verification profile: strict|balanced|fast|ci|security")
	fs.StringVar(&cf.enableRules, "enable", "", "comma-separated rule IDs to enable (e.g. SYUBIL001,SYUBIL006)")
	fs.StringVar(&cf.disableRules, "disable", "", "comma-separated rule IDs to disable")
	fs.StringVar(&cf.excludeGlobs, "exclude", "", "comma-separated exclude path globs")
	fs.StringVar(&cf.cacheDir, "cache-dir", "", "directory for incremental proof cache")
	fs.BoolVar(&cf.noCache, "no-cache", false, "disable incremental disk cache")
	fs.StringVar(&cf.baselinePath, "baseline", "", "path to baseline JSON file for suppressing known findings")
	fs.BoolVar(&cf.jsonOut, "json", false, "emit deterministic JSON report")
	fs.BoolVar(&cf.sarifOut, "sarif", false, "emit GitHub Code Scanning SARIF 2.1.0 report")
	fs.BoolVar(&cf.htmlOut, "html", false, "emit standalone Precision-Dark interactive HTML audit report")
	fs.StringVar(&cf.formatFlag, "format", "", "output format: terminal|json|sarif|html|junit|summary|github-actions")
	fs.BoolVar(&cf.ghaOut, "github-actions", false, "emit GitHub Actions workflow annotations")
	fs.BoolVar(&cf.junitOut, "junit", false, "emit JUnit XML report")
	fs.BoolVar(&cf.summaryOut, "summary", false, "emit per-rule ASCII summary table")
	fs.BoolVar(&cf.verbose, "v", false, "show proved checks in terminal output")
	fs.BoolVar(&cf.includeTests, "include-tests", false, "include *_test.go files in analysis")
	fs.IntVar(&cf.workers, "workers", 0, "number of parallel workers (0 = auto)")
	fs.StringVar(&cf.failOn, "fail-on", "", "exit non-zero on severity: error|warning")
	if forBaseline {
		fs.StringVar(&cf.outPath, "out", ".syubil-baseline.json", "output baseline file path ('-' for stdout)")
	}
}

func runInit(args []string) int {
	fs := flag.NewFlagSet("syubil init", flag.ContinueOnError)
	force := fs.Bool("force", false, "overwrite existing syubil.toml (and CI workflow)")
	withCI := fs.Bool("ci", false, "also generate .github/workflows/syubil.yml SARIF CI gate")
	profile := fs.String("profile", "ci", "profile to use in generated GitHub Actions workflow")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if *withCI {
		dir := "."
		if fs.NArg() > 0 {
			dir = fs.Arg(0)
		}
		res, err := scaffold.Init(scaffold.Options{
			Dir:       dir,
			Profile:   *profile,
			IncludeCI: true,
			Force:     *force,
		})
		if err != nil {
			fmt.Fprintf(os.Stderr, "syubil init: %v\n", err)
			return 2
		}
		for _, p := range res.Written {
			fmt.Printf("Created %s\n", p)
		}
		for _, p := range res.Skipped {
			fmt.Printf("Skipped %s (already exists; pass --force to overwrite)\n", p)
		}
		return 0
	}
	target := "syubil.toml"
	if fs.NArg() > 0 {
		target = fs.Arg(0)
	}
	if err := config.WriteTemplate(target, *force); err != nil {
		fmt.Fprintf(os.Stderr, "syubil init: %v\n", err)
		return 2
	}
	fmt.Printf("Created %s\n", target)
	return 0
}

func runCheck(args []string) int {
	fs := flag.NewFlagSet("syubil check", flag.ContinueOnError)
	var cf checkFlags
	bindCheckFlags(fs, &cf, false)
	if err := fs.Parse(args); err != nil {
		return 2
	}

	rep, cfg, wd, err := executeCheck(fs.Args(), cf)
	if err != nil {
		fmt.Fprintf(os.Stderr, "syubil check: %v\n", err)
		return 2
	}

	switch strings.ToLower(strings.TrimSpace(cf.formatFlag)) {
	case "html":
		cf.htmlOut = true
	case "json":
		cf.jsonOut = true
	case "sarif":
		cf.sarifOut = true
	case "junit":
		cf.junitOut = true
	case "summary":
		cf.summaryOut = true
	case "github-actions", "gha":
		cf.ghaOut = true
	}

	switch {
	case cf.htmlOut:
		if err := htmlreport.Render(os.Stdout, "Syubil v"+version+" Audit Report", nil, rep.Findings); err != nil {
			fmt.Fprintf(os.Stderr, "syubil check: html: %v\n", err)
			return 2
		}
	case cf.sarifOut:
		if err := report.WriteSARIF(os.Stdout, rep, report.SARIFOptions{
			BaseDir:     wd,
			ToolName:    "Syubil",
			ToolVersion: version,
			Indent:      true,
		}); err != nil {
			fmt.Fprintf(os.Stderr, "syubil check: sarif: %v\n", err)
			return 2
		}
	case cf.jsonOut:
		if err := report.WriteJSON(os.Stdout, rep, true); err != nil {
			fmt.Fprintf(os.Stderr, "syubil check: json: %v\n", err)
			return 2
		}
	case cf.ghaOut:
		if err := report.WriteGitHubActions(os.Stdout, rep, wd); err != nil {
			fmt.Fprintf(os.Stderr, "syubil check: github-actions: %v\n", err)
			return 2
		}
	case cf.junitOut:
		if err := report.WriteJUnit(os.Stdout, rep, report.JUnitOptions{
			SuiteName:     "syubil-check",
			BaseDir:       wd,
			FailOnWarning: strings.EqualFold(cfg.FailOn, "warning"),
		}); err != nil {
			fmt.Fprintf(os.Stderr, "syubil check: junit: %v\n", err)
			return 2
		}
	case cf.summaryOut:
		if err := report.WriteSummaryTable(os.Stdout, rep, report.SummaryTableOptions{
			IncludeProved: cf.verbose,
		}); err != nil {
			fmt.Fprintf(os.Stderr, "syubil check: summary: %v\n", err)
			return 2
		}
	default:
		if err := report.WriteTerminal(os.Stdout, rep, report.TerminalOptions{
			ShowProved:   cf.verbose,
			ShowSnippets: true,
			BaseDir:      wd,
		}); err != nil {
			fmt.Fprintf(os.Stderr, "syubil check: %v\n", err)
			return 2
		}
	}

	failOn := strings.ToLower(cfg.FailOn)
	if failOn == "warning" {
		if rep.Summary.Failed > 0 || rep.Summary.Warnings > 0 {
			return 1
		}
		return 0
	}
	if rep.Summary.Failed > 0 {
		return 1
	}
	return 0
}

func runBaseline(args []string) int {
	fs := flag.NewFlagSet("syubil baseline", flag.ContinueOnError)
	var cf checkFlags
	bindCheckFlags(fs, &cf, true)
	if err := fs.Parse(args); err != nil {
		return 2
	}
	// Baseline generation ignores any existing baseline filter so it captures current state.
	cf.baselinePath = ""

	rep, _, wd, err := executeCheck(fs.Args(), cf)
	if err != nil {
		fmt.Fprintf(os.Stderr, "syubil baseline: %v\n", err)
		return 2
	}
	base := report.BuildBaseline(rep, wd)

	if cf.outPath == "-" {
		if err := report.WriteBaseline(os.Stdout, base); err != nil {
			fmt.Fprintf(os.Stderr, "syubil baseline: %v\n", err)
			return 2
		}
		return 0
	}
	f, err := os.Create(cf.outPath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "syubil baseline: %v\n", err)
		return 2
	}
	if err := report.WriteBaseline(f, base); err != nil {
		_ = f.Close()
		fmt.Fprintf(os.Stderr, "syubil baseline: %v\n", err)
		return 2
	}
	if err := f.Close(); err != nil {
		fmt.Fprintf(os.Stderr, "syubil baseline: %v\n", err)
		return 2
	}
	fmt.Printf("Wrote %d baseline entries to %s\n", len(base.Entries), cf.outPath)
	return 0
}

func resolveConfig(wd string, cf checkFlags) (*config.Config, error) {
	var cfg *config.Config
	var err error

	switch {
	case cf.configPath != "":
		cfg, err = config.LoadFile(cf.configPath)
	case cf.profile != "":
		cfg, err = config.ForProfile(cf.profile)
	default:
		cfg, _, err = config.Discover(wd)
	}
	if err != nil {
		return nil, err
	}

	if cf.profile != "" && cf.configPath != "" {
		profCfg, err := config.ForProfile(cf.profile)
		if err != nil {
			return nil, err
		}
		cfg.Profile = profCfg.Profile
		cfg.Rules = profCfg.Rules
	}
	if cf.enableRules != "" {
		for _, id := range splitCSV(cf.enableRules) {
			u := strings.ToUpper(id)
			rc := cfg.Rules[u]
			t := true
			rc.Enabled = &t
			if rc.Severity == "" || rc.Severity == "off" {
				rc.Severity = "error"
			}
			cfg.Rules[u] = rc
		}
	}
	if cf.disableRules != "" {
		for _, id := range splitCSV(cf.disableRules) {
			u := strings.ToUpper(id)
			rc := cfg.Rules[u]
			f := false
			rc.Enabled = &f
			rc.Severity = "off"
			cfg.Rules[u] = rc
		}
	}
	if cf.excludeGlobs != "" {
		cfg.Exclude = append(cfg.Exclude, splitCSV(cf.excludeGlobs)...)
	}
	if cf.cacheDir != "" {
		cfg.CacheDir = cf.cacheDir
	}
	if cf.noCache {
		cfg.NoCache = true
	}
	if cf.baselinePath != "" {
		cfg.Baseline = cf.baselinePath
	}
	if cf.includeTests {
		cfg.IncludeTests = true
	}
	if cf.workers > 0 {
		cfg.MaxWorkers = cf.workers
	}
	if cf.failOn != "" {
		cfg.FailOn = strings.ToLower(strings.TrimSpace(cf.failOn))
	}
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	return cfg, nil
}

type cachedPkgResult struct {
	Functions int              `json:"functions"`
	Findings  []report.Finding `json:"findings"`
}

func executeCheck(paths []string, cf checkFlags) (*report.Report, *config.Config, string, error) {
	start := time.Now()
	wd, err := os.Getwd()
	if err != nil {
		return nil, nil, "", err
	}
	cfg, err := resolveConfig(wd, cf)
	if err != nil {
		return nil, nil, "", err
	}
	if len(paths) == 0 {
		paths = []string{"./..."}
	}

	workers := cfg.MaxWorkers
	if workers <= 0 {
		workers = runtime.GOMAXPROCS(0)
		if workers < 1 {
			workers = 1
		}
	}

	var store *cache.Store
	if !cfg.NoCache && cfg.CacheDir != "" {
		store, err = cache.Open(cfg.CacheDir)
		if err != nil {
			return nil, nil, "", err
		}
	} else {
		store, _ = cache.Open("")
	}
	cfgHash := cfg.ConfigHash()

	// Fast path: discover package directories and check content-addressed cache
	// before parsing ASTs on warm runs.
	ws, err := workspace.Load(paths, workspace.Options{
		IncludeTests: cfg.IncludeTests,
		ExcludeGlobs: cfg.Exclude,
		Workers:      workers,
	})
	if err != nil {
		return nil, nil, "", err
	}

	bOpts := bullshitOptionsFromConfig(cfg)
	secOpts := securityOptionsFromConfig(cfg)
	concOpts := concurrencyOptionsFromConfig(cfg)
	compOpts := complexityOptionsFromConfig(cfg)
	hygOpts := hygieneOptionsFromConfig(cfg)
	cryptoOpts := cryptoOptionsFromConfig(cfg)
	deadOpts := deadcodeOptionsFromConfig(cfg)
	raceOpts := racecheckOptionsFromConfig(cfg)
	allocOpts := alloccheckOptionsFromConfig(cfg)
	sqlOpts := sqlOptionsFromConfig(cfg)
	netOpts := netOptionsFromConfig(cfg)
	type pkgOutcome struct {
		funcs    int
		findings []report.Finding
	}
	outcomes := make([]pkgOutcome, len(ws.Packages))

	jobs := make(chan int, len(ws.Packages))
	for i := range ws.Packages {
		jobs <- i
	}
	close(jobs)

	nWorkers := workers
	if nWorkers > len(ws.Packages) && len(ws.Packages) > 0 {
		nWorkers = len(ws.Packages)
	}
	var wg sync.WaitGroup
	for w := 0; w < nWorkers; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for idx := range jobs {
				pkg := ws.Packages[idx]
				outcomes[idx] = checkOnePackage(pkg, wd, cfg, bOpts, secOpts, concOpts, compOpts, hygOpts, cryptoOpts, deadOpts, raceOpts, allocOpts, sqlOpts, netOpts, store, cfgHash)
			}
		}()
	}
	wg.Wait()

	rep := report.New(version)
	rep.Summary.Packages = len(ws.Packages)
	for _, oc := range outcomes {
		rep.Summary.Functions += oc.funcs
		for _, f := range oc.findings {
			rep.Add(f)
		}
	}
	rep.Summary.ElapsedMs = float64(time.Since(start).Microseconds()) / 1000.0
	rep.Normalize()

	if cfg.Baseline != "" {
		base, err := report.LoadBaseline(cfg.Baseline)
		if err != nil {
			return nil, nil, "", err
		}
		rep.FilterBaseline(base, wd)
	}
	return rep, cfg, wd, nil
}

func checkOnePackage(
	pkg *workspace.Package,
	wd string,
	cfg *config.Config,
	bOpts bullshit.Options,
	secOpts security.Options,
	concOpts concurrency.Options,
	compOpts complexity.Options,
	hygOpts hygiene.Options,
	cryptoOpts cryptocheck.Options,
	deadOpts deadcode.Options,
	raceOpts racecheck.Options,
	allocOpts alloccheck.Options,
	sqlOpts sqlcheck.Options,
	netOpts netcheck.Options,
	store *cache.Store,
	cfgHash string,
) struct {
	funcs    int
	findings []report.Finding
} {
	var cacheKey string
	if store.Enabled() {
		fileBytes := make(map[string][]byte, len(pkg.GoFiles)+len(pkg.TestFiles))
		for _, p := range pkg.GoFiles {
			if data, err := os.ReadFile(p); err == nil {
				fileBytes[filepath.Base(p)] = data
			}
		}
		for _, p := range pkg.TestFiles {
			if data, err := os.ReadFile(p); err == nil {
				fileBytes[filepath.Base(p)] = data
			}
		}
		cacheKey = cache.KeyForPackage(fileBytes, "v0.6-check:"+cfgHash)
		var cached cachedPkgResult
		if store.Get(cacheKey, &cached) {
			return struct {
				funcs    int
				findings []report.Finding
			}{funcs: cached.Functions, findings: cached.Findings}
		}
	}

	var findings []report.Finding

	// 1. Formal contract prover + SMT solver (only for packages without CGo parse blocks;
	// VerifyDirCached gracefully skips non-contract functions).
	if len(pkg.Syntax) > 0 {
		if pres, err := prover.VerifyDirCached(pkg.Dir, store, cfgHash); err == nil && pres != nil {
			for _, fn := range pres.Functions {
				if fn.Proved {
					findings = append(findings, report.Finding{
						RuleID:   "SYUBIL-CONTRACT",
						Kind:     "contract",
						Status:   report.StatusProved,
						Severity: report.SeverityNote,
						Package:  pkg.ImportPath,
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
					findings = append(findings, report.Finding{
						RuleID:         "SYUBIL-CONTRACT",
						Kind:           f.Kind,
						Status:         report.StatusFailed,
						Severity:       report.SeverityError,
						Package:        pkg.ImportPath,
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
	}

	// 2. Static mutex deadlock & lock-leak prover.
	if len(pkg.Syntax) > 0 {
		if lcRep := lockcheck.CheckFiles(pkg.Fset, pkg.ImportPath, pkg.Syntax, nil); lcRep != nil {
			for _, f := range lcRep.ToReportFindings() {
				if f.File != "" && !cfg.IsExcluded(relToWD(f.File, wd)) {
					findings = append(findings, f)
				}
			}
		}
	}

	// 3. Automatic hazard scan (SYUBIL001..SYUBIL005) on already-parsed ASTs.
	for i, f := range pkg.Syntax {
		filePath := pkg.GoFiles[i]
		rel := relToWD(filePath, wd)
		if cfg.IsExcluded(rel) {
			continue
		}
		_, hazards := infer.AnalyzeParsedFile(pkg.Fset, f, filePath)
		for _, h := range hazards {
			if !cfg.RuleEnabled(h.RuleID, rel) {
				continue
			}
			sev := mapSeverity(cfg.RuleSeverity(h.RuleID, rel))
			st := report.StatusWarning
			if sev == report.SeverityError {
				st = report.StatusFailed
			}
			findings = append(findings, report.Finding{
				RuleID:     h.RuleID,
				Kind:       string(h.Kind),
				Status:     st,
				Severity:   sev,
				Package:    pkg.ImportPath,
				Function:   h.Function,
				File:       h.File,
				Line:       h.Line,
				Col:        h.Col,
				Message:    h.Message,
				Suggestion: h.Suggestion,
			})
		}
	}

	// 4. Static leak/aliasing/flaky-test/overflow/panic/no_alloc provers (SYUBIL006..SYUBIL011).
	allAST := make([]*ast.File, 0, len(pkg.Syntax)+len(pkg.TestSyntax))
	allAST = append(allAST, pkg.Syntax...)
	allAST = append(allAST, pkg.TestSyntax...)
	if len(allAST) > 0 {
		for _, f := range bullshit.CheckFiles(pkg.Fset, pkg.ImportPath, allAST, bOpts) {
			if f, ok := applyRuleConfig(f, wd, cfg); ok {
				findings = append(findings, f)
			}
		}
	}

	// 5. Static security provers (SYUBIL012..SYUBIL016).
	if len(allAST) > 0 {
		for _, f := range security.CheckFiles(pkg.Fset, pkg.ImportPath, allAST, secOpts) {
			if f, ok := applyRuleConfig(f, wd, cfg); ok {
				findings = append(findings, f)
			}
		}
	}

	// 6. Static concurrency provers (SYUBIL017..SYUBIL020).
	if len(allAST) > 0 {
		for _, f := range concurrency.CheckFiles(pkg.Fset, pkg.ImportPath, allAST, concOpts) {
			if f, ok := applyRuleConfig(f, wd, cfg); ok {
				findings = append(findings, f)
			}
		}
	}

	// 7. Static complexity & hot-loop prover (SYUBIL021) + Go hygiene prover (SYUBIL022).
	if len(allAST) > 0 {
		for _, f := range complexity.CheckFiles(pkg.Fset, pkg.ImportPath, allAST, compOpts) {
			if f, ok := applyRuleConfig(f, wd, cfg); ok {
				findings = append(findings, f)
			}
		}
		for _, f := range hygiene.CheckFiles(pkg.Fset, pkg.ImportPath, allAST, hygOpts) {
			if f, ok := applyRuleConfig(f, wd, cfg); ok {
				findings = append(findings, f)
			}
		}
		for _, f := range cryptocheck.CheckFiles(pkg.Fset, pkg.ImportPath, allAST, cryptoOpts) {
			if f, ok := applyRuleConfig(f, wd, cfg); ok {
				findings = append(findings, f)
			}
		}
		for _, f := range deadcode.CheckFiles(pkg.Fset, pkg.ImportPath, allAST, deadOpts) {
			if f, ok := applyRuleConfig(f, wd, cfg); ok {
				findings = append(findings, f)
			}
		}
		for _, f := range racecheck.CheckFiles(pkg.Fset, pkg.ImportPath, allAST, raceOpts) {
			if f, ok := applyRuleConfig(f, wd, cfg); ok {
				findings = append(findings, f)
			}
		}
		for _, f := range alloccheck.CheckFiles(pkg.Fset, pkg.ImportPath, allAST, allocOpts) {
			if f, ok := applyRuleConfig(f, wd, cfg); ok {
				findings = append(findings, f)
			}
		}
		for _, f := range sqlcheck.CheckFiles(pkg.Fset, pkg.ImportPath, allAST, sqlOpts) {
			if f, ok := applyRuleConfig(f, wd, cfg); ok {
				findings = append(findings, f)
			}
		}
		for _, f := range netcheck.CheckFiles(pkg.Fset, pkg.ImportPath, allAST, netOpts) {
			if f, ok := applyRuleConfig(f, wd, cfg); ok {
				findings = append(findings, f)
			}
		}
	}

	funcCount := 0
	for _, f := range allAST {
		for _, d := range f.Decls {
			if fn, ok := d.(*ast.FuncDecl); ok && fn.Body != nil {
				funcCount++
			}
		}
	}

	if store.Enabled() && cacheKey != "" {
		_ = store.Put(cacheKey, cachedPkgResult{
			Functions: funcCount,
			Findings:  findings,
		})
	}
	return struct {
		funcs    int
		findings []report.Finding
	}{funcs: funcCount, findings: findings}
}

func applyRuleConfig(f report.Finding, wd string, cfg *config.Config) (report.Finding, bool) {
	rel := relToWD(f.File, wd)
	if cfg.IsExcluded(rel) || !cfg.RuleEnabled(f.RuleID, rel) {
		return f, false
	}
	sev := mapSeverity(cfg.RuleSeverity(f.RuleID, rel))
	f.Severity = sev
	if sev == report.SeverityError {
		f.Status = report.StatusFailed
	} else {
		f.Status = report.StatusWarning
	}
	return f, true
}

func bullshitOptionsFromConfig(cfg *config.Config) bullshit.Options {
	enabled := make(map[string]bool)
	disabled := make(map[string]bool)
	for _, id := range bullshit.AllRuleIDs() {
		if cfg.RuleEnabled(id, "") {
			enabled[id] = true
		} else {
			disabled[id] = true
		}
	}
	return bullshit.Options{Enabled: enabled, Disabled: disabled}
}

func securityOptionsFromConfig(cfg *config.Config) security.Options {
	enabled := make(map[string]bool)
	disabled := make(map[string]bool)
	for _, id := range security.AllRuleIDs() {
		if cfg.RuleEnabled(id, "") {
			enabled[id] = true
		} else {
			disabled[id] = true
		}
	}
	return security.Options{Enabled: enabled, Disabled: disabled}
}

func concurrencyOptionsFromConfig(cfg *config.Config) concurrency.Options {
	enabled := make(map[string]bool)
	disabled := make(map[string]bool)
	for _, id := range concurrency.AllRuleIDs() {
		if cfg.RuleEnabled(id, "") {
			enabled[id] = true
		} else {
			disabled[id] = true
		}
	}
	return concurrency.Options{Enabled: enabled, Disabled: disabled}
}

func complexityOptionsFromConfig(cfg *config.Config) complexity.Options {
	enabled := make(map[string]bool)
	disabled := make(map[string]bool)
	for _, id := range complexity.AllRuleIDs() {
		if cfg.RuleEnabled(id, "") {
			enabled[id] = true
		} else {
			disabled[id] = true
		}
	}
	return complexity.Options{Enabled: enabled, Disabled: disabled}
}

func hygieneOptionsFromConfig(cfg *config.Config) hygiene.Options {
	enabled := make(map[string]bool)
	disabled := make(map[string]bool)
	for _, id := range hygiene.AllRuleIDs() {
		if cfg.RuleEnabled(id, "") {
			enabled[id] = true
		} else {
			disabled[id] = true
		}
	}
	return hygiene.Options{Enabled: enabled, Disabled: disabled}
}

func cryptoOptionsFromConfig(cfg *config.Config) cryptocheck.Options {
	enabled := make(map[string]bool)
	disabled := make(map[string]bool)
	for _, id := range cryptocheck.AllRuleIDs() {
		if cfg.RuleEnabled(id, "") {
			enabled[id] = true
		} else {
			disabled[id] = true
		}
	}
	return cryptocheck.Options{Enabled: enabled, Disabled: disabled}
}

func deadcodeOptionsFromConfig(cfg *config.Config) deadcode.Options {
	opts := deadcode.DefaultOptions()
	opts.Enabled = make(map[string]bool)
	opts.Disabled = make(map[string]bool)
	for _, id := range deadcode.AllRuleIDs() {
		if cfg.RuleEnabled(id, "") {
			opts.Enabled[id] = true
		} else {
			opts.Disabled[id] = true
		}
	}
	return opts
}

func racecheckOptionsFromConfig(cfg *config.Config) racecheck.Options {
	enabled := make(map[string]bool)
	disabled := make(map[string]bool)
	for _, id := range racecheck.AllRuleIDs() {
		if cfg.RuleEnabled(id, "") {
			enabled[id] = true
		} else {
			disabled[id] = true
		}
	}
	return racecheck.Options{Enabled: enabled, Disabled: disabled}
}

func alloccheckOptionsFromConfig(cfg *config.Config) alloccheck.Options {
	enabled := make(map[string]bool)
	disabled := make(map[string]bool)
	for _, id := range alloccheck.AllRuleIDs() {
		if cfg.RuleEnabled(id, "") {
			enabled[id] = true
		} else {
			disabled[id] = true
		}
	}
	return alloccheck.Options{Enabled: enabled, Disabled: disabled}
}

func sqlOptionsFromConfig(cfg *config.Config) sqlcheck.Options {
	enabled := make(map[string]bool)
	disabled := make(map[string]bool)
	for _, id := range sqlcheck.AllRuleIDs() {
		if cfg.RuleEnabled(id, "") {
			enabled[id] = true
		} else {
			disabled[id] = true
		}
	}
	return sqlcheck.Options{Enabled: enabled, Disabled: disabled}
}

func netOptionsFromConfig(cfg *config.Config) netcheck.Options {
	enabled := make(map[string]bool)
	disabled := make(map[string]bool)
	for _, id := range netcheck.AllRuleIDs() {
		if cfg.RuleEnabled(id, "") {
			enabled[id] = true
		} else {
			disabled[id] = true
		}
	}
	return netcheck.Options{Enabled: enabled, Disabled: disabled}
}

func mapSeverity(s string) report.Severity {
	switch strings.ToLower(s) {
	case "error":
		return report.SeverityError
	case "note":
		return report.SeverityNote
	default:
		return report.SeverityWarning
	}
}

func relToWD(path, wd string) string {
	if wd == "" || path == "" {
		return path
	}
	if rel, err := filepath.Rel(wd, path); err == nil && !strings.HasPrefix(rel, "..") {
		return filepath.ToSlash(rel)
	}
	return filepath.ToSlash(path)
}

func splitCSV(s string) []string {
	var out []string
	for _, part := range strings.Split(s, ",") {
		part = strings.TrimSpace(part)
		if part != "" {
			out = append(out, part)
		}
	}
	sort.Strings(out)
	return out
}
