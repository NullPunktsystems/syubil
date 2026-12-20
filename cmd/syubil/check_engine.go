// SPDX-License-Identifier: Apache-2.0

package main

import (
	"fmt"
	"go/ast"
	"go/token"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/NullPunktsystems/syubil/pkg/alloccheck"
	"github.com/NullPunktsystems/syubil/pkg/cache"
	"github.com/NullPunktsystems/syubil/pkg/cgocheck"
	"github.com/NullPunktsystems/syubil/pkg/complexity"
	"github.com/NullPunktsystems/syubil/pkg/concurrency"
	"github.com/NullPunktsystems/syubil/pkg/config"
	"github.com/NullPunktsystems/syubil/pkg/cryptocheck"
	"github.com/NullPunktsystems/syubil/pkg/deadcode"
	"github.com/NullPunktsystems/syubil/pkg/errcheck"
	"github.com/NullPunktsystems/syubil/pkg/fastparse"
	"github.com/NullPunktsystems/syubil/pkg/hygiene"
	"github.com/NullPunktsystems/syubil/pkg/infer"
	"github.com/NullPunktsystems/syubil/pkg/lifecycle"
	"github.com/NullPunktsystems/syubil/pkg/lockcheck"
	"github.com/NullPunktsystems/syubil/pkg/netcheck"
	"github.com/NullPunktsystems/syubil/pkg/nilflow"
	"github.com/NullPunktsystems/syubil/pkg/policy"
	"github.com/NullPunktsystems/syubil/pkg/prover"
	"github.com/NullPunktsystems/syubil/pkg/racecheck"
	"github.com/NullPunktsystems/syubil/pkg/report"
	"github.com/NullPunktsystems/syubil/pkg/safety"
	"github.com/NullPunktsystems/syubil/pkg/security"
	"github.com/NullPunktsystems/syubil/pkg/sqlcheck"
	"github.com/NullPunktsystems/syubil/pkg/structcheck"
	"github.com/NullPunktsystems/syubil/pkg/typecheck"
	"github.com/NullPunktsystems/syubil/pkg/workspace"
)

type proverBundle struct {
	safety     safety.Options
	security   security.Options
	conc       concurrency.Options
	comp       complexity.Options
	hyg        hygiene.Options
	crypto     cryptocheck.Options
	dead       deadcode.Options
	race       racecheck.Options
	alloc      alloccheck.Options
	sql        sqlcheck.Options
	net        netcheck.Options
	cgo        cgocheck.Options
	errchk       errcheck.Options
	nilfl        nilflow.Options
	structchk    structcheck.Options
	life         lifecycle.Options
	typed        bool
	typeAnalyzer *typecheck.Analyzer
}

type pkgOutcome struct {
	funcs    int
	findings []report.Finding
}

func buildProverBundle(cfg *config.Config) proverBundle {
	return proverBundle{
		safety:    safetyOptionsFromConfig(cfg),
		security:  securityOptionsFromConfig(cfg),
		conc:      concurrencyOptionsFromConfig(cfg),
		comp:      complexityOptionsFromConfig(cfg),
		hyg:       hygieneOptionsFromConfig(cfg),
		crypto:    cryptoOptionsFromConfig(cfg),
		dead:      deadcodeOptionsFromConfig(cfg),
		race:      racecheckOptionsFromConfig(cfg),
		alloc:     alloccheckOptionsFromConfig(cfg),
		sql:       sqlOptionsFromConfig(cfg),
		net:       netOptionsFromConfig(cfg),
		cgo:       cgocheckOptionsFromConfig(cfg),
		errchk:    errcheckOptionsFromConfig(cfg),
		nilfl:     nilflowOptionsFromConfig(cfg),
		structchk: structcheckOptionsFromConfig(cfg),
		life:      lifecycleOptionsFromConfig(cfg),
	}
}

func executeCheck(paths []string, cf checkFlags) (*report.Report, *config.Config, string, error) {
	wd, err := os.Getwd()
	if err != nil {
		return nil, nil, "", err
	}
	return executeCheckInDir(wd, paths, cf, nil)
}

func executeCheckInDir(wd string, paths []string, cf checkFlags, shared *fastparse.ParsedWorkspace) (*report.Report, *config.Config, string, error) {
	start := time.Now()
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
	checkCfgHash := "v0.10-check:" + cfgHash
	if cf.typed {
		checkCfgHash += ":typed"
	}
	bundle := buildProverBundle(cfg)
	bundle.typed = cf.typed
	if cf.typed {
		bundle.typeAnalyzer = typecheck.NewAnalyzer()
	}

	fpOpts := fastparse.Options{
		IncludeTests: cfg.IncludeTests,
		ExcludeGlobs: cfg.Exclude,
		Workers:      workers,
	}

	var (
		pkgCount int
		outcomes []pkgOutcome
	)

	if shared != nil && len(paths) == 1 && (paths[0] == "./..." || paths[0] == "...") {
		pkgCount = len(shared.Discovered)
		outcomes = runFastPackages(shared.Discovered, shared, wd, cfg, bundle, store, cfgHash, checkCfgHash, fpOpts, workers)
	} else if discovered, ok := discoverFastPackages(paths, wd, fpOpts); ok {
		pkgCount = len(discovered)
		outcomes = runFastPackages(discovered, shared, wd, cfg, bundle, store, cfgHash, checkCfgHash, fpOpts, workers)
	} else {
		ws, err := workspace.Load(paths, workspace.Options{
			IncludeTests: cfg.IncludeTests,
			ExcludeGlobs: cfg.Exclude,
			Workers:      workers,
		})
		if err != nil {
			return nil, nil, "", err
		}
		pkgCount = len(ws.Packages)
		outcomes = runWorkspacePackages(ws.Packages, wd, cfg, bundle, store, cfgHash, checkCfgHash, workers)
	}

	if store.Enabled() {
		_ = store.Flush()
	}

	rep := report.New(version)
	rep.Summary.Packages = pkgCount
	for _, oc := range outcomes {
		rep.Summary.Functions += oc.funcs
		for _, f := range oc.findings {
			rep.Add(f)
		}
	}

	// Automatic syubil.rules.json project-wide policy enforcement (SYUBIL032).
	if cfg.RuleEnabled(policy.RulePolicy, "") {
		if pol, polErr := policy.LoadDir(wd); polErr != nil {
			return nil, nil, "", polErr
		} else if pol != nil {
			polFindings, polCheckErr := policy.CheckDir(wd, pol)
			if polCheckErr != nil {
				return nil, nil, "", polCheckErr
			}
			for _, f := range polFindings {
				rel := relToWD(f.File, wd)
				if !cfg.IsExcluded(rel) && cfg.RuleEnabled(f.RuleID, rel) {
					rep.Add(f)
				}
			}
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

// discoverFastPackages resolves directory and dir/... patterns via fastparse
// without reading or parsing any Go source files. Returns (nil, false) if any
// path is a single .go file so executeCheck falls back to workspace.Load.
func discoverFastPackages(paths []string, wd string, opts fastparse.Options) ([]fastparse.PackageFileList, bool) {
	seen := make(map[string]bool)
	var out []fastparse.PackageFileList

	for _, raw := range paths {
		p := strings.TrimSpace(raw)
		if p == "" || strings.HasSuffix(p, ".go") {
			return nil, false
		}
		recursive := false
		if p == "..." || p == "./..." {
			p = "."
			recursive = true
		} else if strings.HasSuffix(p, "/...") {
			p = strings.TrimSuffix(p, "/...")
			recursive = true
		}
		target := p
		if !filepath.IsAbs(target) {
			target = filepath.Join(wd, target)
		}
		absTarget, err := filepath.Abs(target)
		if err != nil {
			return nil, false
		}
		st, err := os.Stat(absTarget)
		if err != nil || !st.IsDir() {
			return nil, false
		}

		pkgs, err := fastparse.DiscoverPackages(absTarget, opts)
		if err != nil {
			return nil, false
		}
		for _, pkg := range pkgs {
			if !recursive && pkg.Dir != absTarget {
				continue
			}
			if seen[pkg.Dir] {
				continue
			}
			seen[pkg.Dir] = true
			out = append(out, pkg)
		}
	}

	sort.Slice(out, func(i, j int) bool {
		return out[i].Dir < out[j].Dir
	})
	return out, true
}

func runFastPackages(
	discovered []fastparse.PackageFileList,
	shared *fastparse.ParsedWorkspace,
	wd string,
	cfg *config.Config,
	bundle proverBundle,
	store *cache.Store,
	cfgHash, checkCfgHash string,
	fpOpts fastparse.Options,
	workers int,
) []pkgOutcome {
	outcomes := make([]pkgOutcome, len(discovered))
	if len(discovered) == 0 {
		return outcomes
	}

	var missedIdx []int
	var missedPkgs []fastparse.PackageFileList

	if store.Enabled() {
		probes := make([]cache.PackageProbe, len(discovered))
		for i, d := range discovered {
			probes[i] = cache.PackageProbe{
				PkgKey:   d.Dir,
				Dir:      d.Dir,
				RelFiles: d.RelFiles,
			}
		}
		hits := store.LookupPackagesFast(probes, checkCfgHash, workers)
		store.ExpandInvalidatedHits(probes, hits)
		for i, hit := range hits {
			if hit.Hit && hit.Result != nil {
				outcomes[i] = pkgOutcome{
					funcs:    int(hit.Result.Functions),
					findings: cachedFindingsToReport(hit.Result.Findings),
				}
			} else {
				missedIdx = append(missedIdx, i)
				missedPkgs = append(missedPkgs, discovered[i])
			}
		}
	} else {
		missedIdx = make([]int, len(discovered))
		for i := range discovered {
			missedIdx[i] = i
		}
		missedPkgs = discovered
	}

	if len(missedPkgs) == 0 {
		return outcomes
	}

	var parsed []*fastparse.ParsedPackage
	if shared != nil && len(shared.ByDir) > 0 {
		var needParse []fastparse.PackageFileList
		parsed = make([]*fastparse.ParsedPackage, 0, len(missedPkgs))
		for _, mp := range missedPkgs {
			if p, ok := shared.ByDir[mp.Dir]; ok {
				parsed = append(parsed, p)
			} else {
				needParse = append(needParse, mp)
			}
		}
		if len(needParse) > 0 {
			parsed = append(parsed, fastparse.ParseDiscovered(needParse, fpOpts)...)
		}
	} else {
		parsed = fastparse.ParseDiscovered(missedPkgs, fpOpts)
	}

	// Schedule largest packages first to avoid tail stragglers across workers.
	if len(parsed) > 1 {
		sort.Slice(parsed, func(i, j int) bool {
			return len(parsed[i].Files) > len(parsed[j].Files)
		})
	}

	missedByDir := make(map[string]int, len(missedPkgs))
	for j, mp := range missedPkgs {
		missedByDir[mp.Dir] = missedIdx[j]
	}
	parsedDirs := make(map[string]bool, len(parsed))
	for _, p := range parsed {
		if p != nil {
			parsedDirs[p.Dir] = true
		}
	}
	// Cache empty results for build-tag-excluded packages (e.g. darwin/windows-only)
	// so warm runs never re-read them.
	if store.Enabled() {
		for _, mp := range missedPkgs {
			if !parsedDirs[mp.Dir] && len(mp.RelFiles) > 0 {
				if stamps, err := cache.ComputeFileStamps(mp.Dir, mp.RelFiles, nil); err == nil {
					store.PutPackage(&cache.PackageResult{
						PkgKey:     mp.Dir,
						ConfigHash: checkCfgHash,
						ImportPath: mp.ImportPath,
						Functions:  0,
						Files:      stamps,
					})
				}
			}
		}
	}

	nWorkers := workers
	if nWorkers > len(parsed) {
		nWorkers = len(parsed)
	}
	if nWorkers < 1 {
		nWorkers = 1
	}

	// Lock-free atomic work-stealing index dispatch.
	var nextIdx atomic.Int64
	total := int64(len(parsed))
	var wg sync.WaitGroup
	for w := 0; w < nWorkers; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				j := int(nextIdx.Add(1) - 1)
				if int64(j) >= total {
					return
				}
				pkg := parsed[j]
				if pkg == nil {
					continue
				}
				origIdx, ok := missedByDir[pkg.Dir]
				if !ok {
					continue
				}
				outcomes[origIdx] = analyzeFastPackage(pkg, discovered[origIdx].RelFiles, wd, cfg, bundle, store, cfgHash, checkCfgHash)
			}
		}()
	}
	wg.Wait()
	return outcomes
}

func analyzeFastPackage(
	pkg *fastparse.ParsedPackage,
	discoveredRelFiles []string,
	wd string,
	cfg *config.Config,
	bundle proverBundle,
	store *cache.Store,
	cfgHash, checkCfgHash string,
) pkgOutcome {
	if pkg == nil {
		return pkgOutcome{}
	}
	if len(pkg.Files) == 0 {
		if store.Enabled() && len(discoveredRelFiles) > 0 {
			if stamps, err := cache.ComputeFileStamps(pkg.Dir, discoveredRelFiles, nil); err == nil {
				store.PutPackage(&cache.PackageResult{
					PkgKey:     pkg.Dir,
					ConfigHash: checkCfgHash,
					Functions:  0,
					Files:      stamps,
				})
			}
		}
		return pkgOutcome{}
	}

	var nonTestAST []*ast.File
	var nonTestPaths []string
	for i, f := range pkg.Files {
		if !strings.HasSuffix(pkg.FilePaths[i], "_test.go") {
			nonTestAST = append(nonTestAST, f)
			nonTestPaths = append(nonTestPaths, pkg.FilePaths[i])
		}
	}

	findings := runPackageAnalyzers(
		pkg.Dir, pkg.ImportPath, pkg.Fset,
		nonTestAST, nonTestPaths, pkg.Files,
		pkg, pkg.ImportSet,
		wd, cfg, bundle, store, cfgHash,
	)

	funcCount := countFunctions(pkg.Files)
	if store.Enabled() && len(discoveredRelFiles) > 0 {
		rawByRel := make(map[string][]byte, len(pkg.RelPaths))
		for i, rp := range pkg.RelPaths {
			if i < len(pkg.RawSources) {
				rawByRel[rp] = pkg.RawSources[i]
			}
		}
		raws := make([][]byte, len(discoveredRelFiles))
		for i, rf := range discoveredRelFiles {
			raws[i] = rawByRel[rf]
		}
		if stamps, err := cache.ComputeFileStamps(pkg.Dir, discoveredRelFiles, raws); err == nil {
			store.PutPackage(&cache.PackageResult{
				PkgKey:     pkg.Dir,
				ConfigHash: checkCfgHash,
				ImportPath: pkg.ImportPath,
				Imports:    pkg.Imports,
				Functions:  int32(funcCount),
				Findings:   reportFindingsToCached(findings),
				Files:      stamps,
			})
		}
	}
	return pkgOutcome{funcs: funcCount, findings: findings}
}

func runWorkspacePackages(
	pkgs []*workspace.Package,
	wd string,
	cfg *config.Config,
	bundle proverBundle,
	store *cache.Store,
	cfgHash, checkCfgHash string,
	workers int,
) []pkgOutcome {
	outcomes := make([]pkgOutcome, len(pkgs))
	if len(pkgs) == 0 {
		return outcomes
	}

	nWorkers := workers
	if nWorkers > len(pkgs) {
		nWorkers = len(pkgs)
	}
	jobs := make(chan int, len(pkgs))
	for i := range pkgs {
		jobs <- i
	}
	close(jobs)

	var wg sync.WaitGroup
	for w := 0; w < nWorkers; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for idx := range jobs {
				pkg := pkgs[idx]
				allAST := make([]*ast.File, 0, len(pkg.Syntax)+len(pkg.TestSyntax))
				allAST = append(allAST, pkg.Syntax...)
				allAST = append(allAST, pkg.TestSyntax...)

				// Compute ImportFlags on already-parsed ASTs (no extra disk reads).
				var pkgFlags fastparse.ImportFlags
				for _, f := range allAST {
					pkgFlags |= fastparse.ComputeFlags(f, nil)
				}
				// Ensure contract/lexical checks aren't skipped when raw bytes weren't scanned.
				pkgFlags |= fastparse.HasContracts | fastparse.HasSecretLiteral | fastparse.HasGoroutine

				findings := runPackageAnalyzers(
					pkg.Dir, pkg.ImportPath, pkg.Fset,
					pkg.Syntax, pkg.GoFiles, allAST,
					nil, pkgFlags,
					wd, cfg, bundle, store, cfgHash,
				)
				outcomes[idx] = pkgOutcome{
					funcs:    countFunctions(allAST),
					findings: findings,
				}
			}
		}()
	}
	wg.Wait()
	return outcomes
}

func runPackageAnalyzers(
	pkgDir, importPath string,
	fset *token.FileSet,
	nonTestAST []*ast.File,
	nonTestPaths []string,
	allAST []*ast.File,
	fpPkg *fastparse.ParsedPackage,
	pkgFlags fastparse.ImportFlags,
	wd string,
	cfg *config.Config,
	bundle proverBundle,
	store *cache.Store,
	cfgHash string,
) []report.Finding {
	var findings []report.Finding
	addFiltered := func(fs []report.Finding) {
		for _, f := range fs {
			if f, ok := applyRuleConfig(f, wd, cfg); ok {
				findings = append(findings, f)
			}
		}
	}

	// 1. Formal contract prover + SMT solver (only when actual //syubil: or //prove: comment directives exist).
	hasContracts := pkgFlags.Has(fastparse.HasContracts)
	if fpPkg != nil {
		hasContracts = fpPkg.SyntaxSet.Has(fastparse.SynSyubilSpec)
	}
	if len(nonTestAST) > 0 && hasContracts {
		if pres, err := prover.VerifyDirCached(pkgDir, store, cfgHash); err == nil && pres != nil {
			for _, fn := range pres.Functions {
				if fn.Proved {
					findings = append(findings, report.Finding{
						RuleID:   "SYUBIL-CONTRACT",
						Kind:     "contract",
						Status:   report.StatusProved,
						Severity: report.SeverityNote,
						Package:  importPath,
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
						Package:        importPath,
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

	// 2. Static mutex deadlock & lock-leak prover (SYUBIL017..SYUBIL018).
	if len(nonTestAST) > 0 && pkgFlags.NeedsLockCheck() {
		if lcRep := lockcheck.CheckFiles(fset, importPath, nonTestAST, nil); lcRep != nil {
			lcRep.RelativizePaths(wd)
			for _, f := range lcRep.ToReportFindings() {
				if f.File != "" && !cfg.IsExcluded(relToWD(f.File, wd)) {
					findings = append(findings, f)
				}
			}
		}
	}

	// 3. Automatic hazard scan (SYUBIL001..SYUBIL005) on already-parsed ASTs.
	for i, f := range nonTestAST {
		filePath := nonTestPaths[i]
		rel := relToWD(filePath, wd)
		if cfg.IsExcluded(rel) {
			continue
		}
		_, hazards := infer.AnalyzeParsedFile(fset, f, filePath)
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
				Package:    importPath,
				Function:   h.Function,
				File:       h.File,
				Line:       h.Line,
				Col:        h.Col,
				Message:    h.Message,
				Suggestion: h.Suggestion,
			})
		}
	}

	// 3b. Zero-annotation interprocedural call-graph summary hazards (pkg/infer).
	if len(nonTestAST) > 0 {
		sumTable := infer.InferPackageSummaries(fset, importPath, nonTestAST)
		for _, h := range infer.CheckCallGraphHazards(fset, importPath, nonTestAST, sumTable) {
			rel := relToWD(h.File, wd)
			if cfg.IsExcluded(rel) || !cfg.RuleEnabled(h.RuleID, rel) {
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
				Package:    importPath,
				Function:   h.Function,
				File:       h.File,
				Line:       h.Line,
				Col:        h.Col,
				Message:    h.Message,
				Suggestion: h.Suggestion,
			})
		}
	}

	if len(allAST) == 0 {
		return findings
	}

	// Helper to narrow files via fastparse ImportFlags / SyntaxFlags in ~1-2 ns.
	filterMask := func(mask fastparse.ImportFlags) []*ast.File {
		if fpPkg != nil {
			files, _ := fpPkg.FilterFiles(mask)
			return files
		}
		if pkgFlags&mask == 0 {
			return nil
		}
		return allAST
	}
	filterSyn := func(mask fastparse.SyntaxFlags) []*ast.File {
		if fpPkg != nil {
			files, _ := fpPkg.FilterFilesBySyntax(mask)
			return files
		}
		return allAST
	}

	// 4. Safety (SYUBIL006..SYUBIL010), Alloc (SYUBIL011), Security (SYUBIL012..SYUBIL013).
	if files := filterSyn(fastparse.SynDiv | fastparse.SynSliceIndex | fastparse.SynTypeAssert | fastparse.SynFloat | fastparse.SynDefer | fastparse.SynLoop | fastparse.SynCall); len(files) > 0 {
		addFiltered(safety.CheckFiles(fset, importPath, files, bundle.safety))
	}
	if files := filterSyn(fastparse.SynLoop); len(files) > 0 {
		addFiltered(alloccheck.CheckFiles(fset, importPath, files, bundle.alloc))
	}
	if pkgFlags.Has(fastparse.HasOS | fastparse.HasExec | fastparse.HasHTTP | fastparse.HasHTML | fastparse.HasSyscall) {
		addFiltered(security.CheckFiles(fset, importPath, allAST, bundle.security))
	}

	// 5. ImportFlags pre-filtered provers (~2 ns skip on irrelevant files).
	if files := filterMask(fastparse.HasCrypto | fastparse.HasTLS | fastparse.HasMath | fastparse.HasSecretLiteral); len(files) > 0 {
		addFiltered(cryptocheck.CheckFiles(fset, importPath, files, bundle.crypto))
	}
	if files := filterMask(fastparse.HasHTTP); len(files) > 0 {
		addFiltered(netcheck.CheckFiles(fset, importPath, files, bundle.net))
	}
	if files := filterMask(fastparse.HasSQL); len(files) > 0 {
		addFiltered(sqlcheck.CheckFiles(fset, importPath, files, bundle.sql))
	}
	if files := filterMask(fastparse.HasCGO | fastparse.HasUnsafe); len(files) > 0 {
		addFiltered(cgocheck.CheckFiles(fset, importPath, files, bundle.cgo))
	}
	if files := filterMask(fastparse.HasGoroutine | fastparse.HasSync); len(files) > 0 {
		addFiltered(racecheck.CheckFiles(fset, importPath, files, bundle.race))
	}

	// 6. SyntaxFlags-gated AST provers (SYUBIL019..SYUBIL023, SYUBIL031, SYUBIL033..SYUBIL035).
	if pkgFlags.Has(fastparse.HasOS) {
		addFiltered(concurrency.CheckFiles(fset, importPath, allAST, bundle.conc))
	} else if files := filterSyn(fastparse.SynGoStmt | fastparse.SynChan | fastparse.SynSelect | fastparse.SynLock | fastparse.SynDefer); len(files) > 0 {
		addFiltered(concurrency.CheckFiles(fset, importPath, files, bundle.conc))
	}
	addFiltered(complexity.CheckFiles(fset, importPath, allAST, bundle.comp))
	addFiltered(hygiene.CheckFiles(fset, importPath, allAST, bundle.hyg))
	if files := filterSyn(fastparse.SynIf | fastparse.SynSwitch | fastparse.SynLoop); len(files) > 0 {
		addFiltered(deadcode.CheckFiles(fset, importPath, files, bundle.dead))
	}
	if files := filterSyn(fastparse.SynCall); len(files) > 0 {
		addFiltered(errcheck.CheckFiles(fset, importPath, files, bundle.errchk))
	}
	if files := filterSyn(fastparse.SynPtr | fastparse.SynSliceIndex | fastparse.SynMap | fastparse.SynCall | fastparse.SynTypeAssert); len(files) > 0 {
		addFiltered(nilflow.CheckFiles(fset, importPath, files, bundle.nilfl))
	}
	if files := filterSyn(fastparse.SynStructDecl | fastparse.SynReturnErr | fastparse.SynIf | fastparse.SynSwitch | fastparse.SynLoop | fastparse.SynClosure); len(files) > 0 {
		addFiltered(structcheck.CheckFiles(fset, importPath, files, bundle.structchk))
	}
	if len(nonTestAST) > 0 && (fpPkg == nil || fpPkg.SyntaxSet.Has(fastparse.SynClose|fastparse.SynDefer|fastparse.SynCall)) {
		addFiltered(lifecycle.CheckFiles(fset, importPath, nonTestAST, bundle.life))
	}
	if bundle.typed && bundle.typeAnalyzer != nil {
		if tp := bundle.typeAnalyzer.ResolvePackage(importPath, fset, allAST); tp != nil {
			addFiltered(tp.CheckTypedFindings())
		}
	}

	return findings
}

func countFunctions(files []*ast.File) int {
	n := 0
	for _, f := range files {
		for _, d := range f.Decls {
			if fn, ok := d.(*ast.FuncDecl); ok && fn.Body != nil {
				n++
			}
		}
	}
	return n
}

func reportFindingsToCached(in []report.Finding) []cache.CachedFinding {
	if len(in) == 0 {
		return nil
	}
	out := make([]cache.CachedFinding, len(in))
	for i, f := range in {
		out[i] = cache.CachedFinding{
			RuleID:   f.RuleID,
			Kind:     f.Kind,
			Status:   string(f.Status),
			Severity: string(f.Severity),
			Package:  f.Package,
			Function: f.Function,
			File:     f.File,
			Line:     int32(f.Line),
			Col:      int32(f.Col),
			Message:  f.Message,
			Witness:  f.Counterexample["witness"],
		}
	}
	return out
}

func cachedFindingsToReport(in []cache.CachedFinding) []report.Finding {
	if len(in) == 0 {
		return nil
	}
	out := make([]report.Finding, len(in))
	for i, c := range in {
		var ce map[string]string
		if c.Witness != "" {
			ce = map[string]string{"witness": c.Witness}
		}
		out[i] = report.Finding{
			RuleID:         c.RuleID,
			Kind:           c.Kind,
			Status:         report.Status(c.Status),
			Severity:       report.Severity(c.Severity),
			Package:        c.Package,
			Function:       c.Function,
			File:           c.File,
			Line:           int(c.Line),
			Col:            int(c.Col),
			Message:        c.Message,
			Counterexample: ce,
		}
	}
	return out
}

func safetyOptionsFromConfig(cfg *config.Config) safety.Options {
	en, dis := ruleMapFor(cfg, safety.AllRuleIDs())
	return safety.Options{Enabled: en, Disabled: dis}
}

func securityOptionsFromConfig(cfg *config.Config) security.Options {
	en, dis := ruleMapFor(cfg, security.AllRuleIDs())
	return security.Options{Enabled: en, Disabled: dis}
}

func concurrencyOptionsFromConfig(cfg *config.Config) concurrency.Options {
	en, dis := ruleMapFor(cfg, concurrency.AllRuleIDs())
	return concurrency.Options{Enabled: en, Disabled: dis}
}

func complexityOptionsFromConfig(cfg *config.Config) complexity.Options {
	en, dis := ruleMapFor(cfg, complexity.AllRuleIDs())
	return complexity.Options{Enabled: en, Disabled: dis}
}

func hygieneOptionsFromConfig(cfg *config.Config) hygiene.Options {
	en, dis := ruleMapFor(cfg, hygiene.AllRuleIDs())
	return hygiene.Options{Enabled: en, Disabled: dis}
}

func cryptoOptionsFromConfig(cfg *config.Config) cryptocheck.Options {
	en, dis := ruleMapFor(cfg, cryptocheck.AllRuleIDs())
	return cryptocheck.Options{Enabled: en, Disabled: dis}
}

func deadcodeOptionsFromConfig(cfg *config.Config) deadcode.Options {
	opts := deadcode.DefaultOptions()
	opts.Enabled, opts.Disabled = ruleMapFor(cfg, deadcode.AllRuleIDs())
	return opts
}

func racecheckOptionsFromConfig(cfg *config.Config) racecheck.Options {
	en, dis := ruleMapFor(cfg, racecheck.AllRuleIDs())
	return racecheck.Options{Enabled: en, Disabled: dis}
}

func alloccheckOptionsFromConfig(cfg *config.Config) alloccheck.Options {
	en, dis := ruleMapFor(cfg, alloccheck.AllRuleIDs())
	return alloccheck.Options{Enabled: en, Disabled: dis}
}

func sqlOptionsFromConfig(cfg *config.Config) sqlcheck.Options {
	en, dis := ruleMapFor(cfg, sqlcheck.AllRuleIDs())
	return sqlcheck.Options{Enabled: en, Disabled: dis}
}

func netOptionsFromConfig(cfg *config.Config) netcheck.Options {
	en, dis := ruleMapFor(cfg, netcheck.AllRuleIDs())
	return netcheck.Options{Enabled: en, Disabled: dis}
}

func cgocheckOptionsFromConfig(cfg *config.Config) cgocheck.Options {
	en, dis := ruleMapFor(cfg, cgocheck.AllRuleIDs())
	return cgocheck.Options{Enabled: en, Disabled: dis}
}

func errcheckOptionsFromConfig(cfg *config.Config) errcheck.Options {
	en, dis := ruleMapFor(cfg, errcheck.AllRuleIDs())
	return errcheck.Options{Enabled: en, Disabled: dis, AllowReadOnlyClose: true}
}

func nilflowOptionsFromConfig(cfg *config.Config) nilflow.Options {
	en, dis := ruleMapFor(cfg, nilflow.AllRuleIDs())
	return nilflow.Options{Enabled: en, Disabled: dis}
}

func structcheckOptionsFromConfig(cfg *config.Config) structcheck.Options {
	en, dis := ruleMapFor(cfg, structcheck.AllRuleIDs())
	return structcheck.Options{Enabled: en, Disabled: dis}
}

func lifecycleOptionsFromConfig(cfg *config.Config) lifecycle.Options {
	en, dis := ruleMapFor(cfg, lifecycle.AllRuleIDs())
	return lifecycle.Options{Enabled: en, Disabled: dis}
}

func ruleMapFor(cfg *config.Config, ids []string) (map[string]bool, map[string]bool) {
	enabled := make(map[string]bool, len(ids))
	disabled := make(map[string]bool)
	for _, id := range ids {
		if cfg.RuleEnabled(id, "") {
			enabled[id] = true
		} else {
			disabled[id] = true
		}
	}
	return enabled, disabled
}
