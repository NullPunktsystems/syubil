package testengine

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"go/ast"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/NullPunktsystems/syubil/pkg/safety"
	"github.com/NullPunktsystems/syubil/pkg/cache"
	"github.com/NullPunktsystems/syubil/pkg/infer"
	"github.com/NullPunktsystems/syubil/pkg/lockcheck"
	"github.com/NullPunktsystems/syubil/pkg/prover"
	"github.com/NullPunktsystems/syubil/pkg/report"
	"github.com/NullPunktsystems/syubil/pkg/workspace"
)

// StaticChecker is a pluggable static analyzer invoked during Stage 1
// (for example pkg/security and pkg/concurrency wired by cmd/syubil).
type StaticChecker struct {
	Name  string
	Check func(pkg *workspace.Package) []report.Finding
}

// RunOptions configures the two-stage Syubil test orchestrator.
type RunOptions struct {
	Paths               []string
	WorkDir             string
	Workers             int
	Race                bool
	Fuzz                string
	FuzzTime            time.Duration
	RunPattern          string
	Repeat              int
	Timeout             time.Duration
	FailFastStatic      bool
	SkipStatic          bool
	SkipGoTest          bool
	PropTest            bool
	KeepPropTests       bool
	PropTestOpts        PropTestOptions
	CacheStore          *cache.Store
	ConfigHash          string
	ChangedOnly         bool
	IncludeTestsStatic  bool
	ExcludeGlobs        []string
	ExtraStaticCheckers []StaticChecker
	SafetyOpts          safety.Options
	GoBinary            string
	ToolVersion         string
	EventSink           func(TestEvent)
}

// DefaultRunOptions returns recommended defaults for fast two-stage testing.
func DefaultRunOptions() RunOptions {
	return RunOptions{
		Paths:          []string{"./..."},
		Repeat:         1,
		Timeout:        5 * time.Minute,
		FailFastStatic: true,
		PropTestOpts:   DefaultPropTestOptions(),
		GoBinary:       "go",
		ToolVersion:    "0.3.0",
	}
}

// TestEvent mirrors a single JSON event emitted by `go test -json`.
type TestEvent struct {
	Time    time.Time `json:"Time"`
	Action  string    `json:"Action"`
	Package string    `json:"Package"`
	Test    string    `json:"Test,omitempty"`
	Elapsed float64   `json:"Elapsed,omitempty"`
	Output  string    `json:"Output,omitempty"`
}

// TestCaseResult aggregates execution results and flake statistics for one test.
type TestCaseResult struct {
	Package    string  `json:"package"`
	Name       string  `json:"name"`
	Status     string  `json:"status"` // PASS, FAIL, SKIP, FLAKY
	ElapsedSec float64 `json:"elapsed_sec"`
	Output     string  `json:"output,omitempty"`
	Runs       int     `json:"runs"`
	Passes     int     `json:"passes"`
	Fails      int     `json:"fails"`
	Flaky      bool    `json:"flaky,omitempty"`
}

// PackageTestResult holds test outcomes for a single Go package.
type PackageTestResult struct {
	Package    string           `json:"package"`
	Status     string           `json:"status"` // PASS, FAIL, SKIP, CACHED
	ElapsedSec float64          `json:"elapsed_sec"`
	Cached     bool             `json:"cached,omitempty"`
	Skipped    bool             `json:"skipped,omitempty"`
	Tests      []TestCaseResult `json:"tests,omitempty"`
	Output     string           `json:"output,omitempty"`
}

// Stage1Result summarizes Stage 1 millisecond static verification.
type Stage1Result struct {
	Report    *report.Report `json:"report"`
	Packages  int            `json:"packages"`
	Proved    int            `json:"proved"`
	Failed    int            `json:"failed"`
	Warnings  int            `json:"warnings"`
	ElapsedMs float64        `json:"elapsed_ms"`
}

// GoTestResult summarizes Stage 2 Go test execution, flake detection, and timing.
type GoTestResult struct {
	Packages       []PackageTestResult `json:"packages"`
	Tests          []TestCaseResult    `json:"tests"`
	Slowest        []TestCaseResult    `json:"slowest,omitempty"`
	Flaky          []TestCaseResult    `json:"flaky,omitempty"`
	Total          int                 `json:"total"`
	Passed         int                 `json:"passed"`
	Failed         int                 `json:"failed"`
	Skipped        int                 `json:"skipped"`
	CachedPackages int                 `json:"cached_packages"`
	ElapsedMs      float64             `json:"elapsed_ms"`
}

// RunResult is the unified output of Stage 1 + Stage 2 test orchestration.
type RunResult struct {
	Stage1          Stage1Result `json:"stage1"`
	Stage2          GoTestResult `json:"stage2"`
	AbortedByStage1 bool         `json:"aborted_by_stage1,omitempty"`
	ElapsedMs       float64      `json:"elapsed_ms"`
}

// Success reports whether both Stage 1 (when run) and Stage 2 passed with zero
// failures and zero flaky tests.
func (r *RunResult) Success() bool {
	if r == nil {
		return false
	}
	if r.AbortedByStage1 || r.Stage1.Failed > 0 {
		return false
	}
	if r.Stage2.Failed > 0 || len(r.Stage2.Flaky) > 0 {
		return false
	}
	return true
}

// Run executes the unified two-stage Syubil test orchestrator:
// Stage 1: millisecond static provers (prover+SMT, lockcheck, infer, safety,
// plus any ExtraStaticCheckers like security/concurrency) with fail-fast.
// Stage 2: smart parallel `go test -json` with cache filtering, optional
// contract-guided property tests, Repeat-N flake detection, and timing leaderboard.
func Run(ctx context.Context, opts RunOptions) (*RunResult, error) {
	totalStart := time.Now()
	if ctx == nil {
		ctx = context.Background()
	}
	if len(opts.Paths) == 0 {
		opts.Paths = []string{"./..."}
	}
	if opts.WorkDir == "" {
		wd, err := os.Getwd()
		if err != nil {
			return nil, fmt.Errorf("getwd: %w", err)
		}
		opts.WorkDir = wd
	}
	if opts.Workers <= 0 {
		opts.Workers = runtime.GOMAXPROCS(0)
		if opts.Workers < 1 {
			opts.Workers = 1
		}
	}
	if opts.Repeat <= 0 {
		opts.Repeat = 1
	}
	if opts.Timeout <= 0 {
		opts.Timeout = 5 * time.Minute
	}
	if opts.GoBinary == "" {
		opts.GoBinary = "go"
	}
	if opts.ToolVersion == "" {
		opts.ToolVersion = "0.3.0"
	}

	ws, err := workspace.Load(resolvePaths(opts.WorkDir, opts.Paths), workspace.Options{
		IncludeTests: true,
		ExcludeGlobs: opts.ExcludeGlobs,
		Workers:      opts.Workers,
	})
	if err != nil {
		return nil, fmt.Errorf("load workspace: %w", err)
	}

	res := &RunResult{}

	// Stage 1: Millisecond Static Fail-Fast.
	if !opts.SkipStatic {
		res.Stage1 = runStage1(ws, opts)
		if opts.FailFastStatic && res.Stage1.Failed > 0 {
			res.AbortedByStage1 = true
			res.ElapsedMs = elapsedMs(totalStart)
			return res, nil
		}
	}

	// Stage 2: Smart Parallel Go Test Execution.
	if !opts.SkipGoTest {
		stage2, err := runStage2(ctx, ws, opts)
		if err != nil {
			return nil, err
		}
		res.Stage2 = stage2
	}

	res.ElapsedMs = elapsedMs(totalStart)
	return res, nil
}

func resolvePaths(wd string, paths []string) []string {
	out := make([]string, len(paths))
	for i, p := range paths {
		if filepath.IsAbs(p) {
			out[i] = p
			continue
		}
		if p == "./..." {
			out[i] = filepath.Join(wd, "...")
			continue
		}
		out[i] = filepath.Join(wd, p)
	}
	return out
}

func runStage1(ws *workspace.Workspace, opts RunOptions) Stage1Result {
	start := time.Now()
	rep := report.New(opts.ToolVersion)
	rep.Summary.Packages = len(ws.Packages)

	if len(ws.Packages) == 0 {
		return Stage1Result{Report: rep, ElapsedMs: elapsedMs(start)}
	}

	type pkgFindings struct {
		findings []report.Finding
	}
	results := make([]pkgFindings, len(ws.Packages))
	jobs := make(chan int, len(ws.Packages))
	for i := range ws.Packages {
		jobs <- i
	}
	close(jobs)

	nWorkers := opts.Workers
	if nWorkers > len(ws.Packages) {
		nWorkers = len(ws.Packages)
	}
	var wg sync.WaitGroup
	for w := 0; w < nWorkers; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for idx := range jobs {
				results[idx].findings = checkStaticPackage(ws.Packages[idx], opts)
			}
		}()
	}
	wg.Wait()

	for _, r := range results {
		for _, f := range r.findings {
			rep.Add(f)
		}
	}
	rep.Summary.ElapsedMs = elapsedMs(start)
	rep.Normalize()

	return Stage1Result{
		Report:    rep,
		Packages:  len(ws.Packages),
		Proved:    rep.Summary.Proved,
		Failed:    rep.Summary.Failed,
		Warnings:  rep.Summary.Warnings,
		ElapsedMs: rep.Summary.ElapsedMs,
	}
}

func checkStaticPackage(pkg *workspace.Package, opts RunOptions) []report.Finding {
	var findings []report.Finding

	// 1. Formal contract prover + SMT solver.
	if len(pkg.Syntax) > 0 {
		if pres, err := prover.VerifyDirCached(pkg.Dir, opts.CacheStore, opts.ConfigHash); err == nil && pres != nil {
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
			lcRep.RelativizePaths(opts.WorkDir)
			findings = append(findings, lcRep.ToReportFindings()...)
		}
	}

	// 3. Automatic hazard scan (SYUBIL001..SYUBIL005) on non-test files.
	for i, f := range pkg.Syntax {
		filePath := pkg.GoFiles[i]
		_, hazards := infer.AnalyzeParsedFile(pkg.Fset, f, filePath)
		for _, h := range hazards {
			findings = append(findings, report.Finding{
				RuleID:     h.RuleID,
				Kind:       string(h.Kind),
				Status:     report.StatusWarning,
				Severity:   report.SeverityWarning,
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

	// 4. Static leak/aliasing/flaky/overflow/panic provers (SYUBIL006..SYUBIL010).
	allAST := make([]*ast.File, 0, len(pkg.Syntax)+len(pkg.TestSyntax))
	allAST = append(allAST, pkg.Syntax...)
	if opts.IncludeTestsStatic {
		allAST = append(allAST, pkg.TestSyntax...)
	}
	if len(allAST) > 0 {
		findings = append(findings, safety.CheckFiles(pkg.Fset, pkg.ImportPath, allAST, opts.SafetyOpts)...)
	}

	// 5. Pluggable static checkers (e.g. pkg/security, pkg/concurrency).
	for _, sc := range opts.ExtraStaticCheckers {
		if sc.Check != nil {
			findings = append(findings, sc.Check(pkg)...)
		}
	}

	return findings
}

type cachedTestEntry struct {
	Passed bool `json:"passed"`
}

func runStage2(ctx context.Context, ws *workspace.Workspace, opts RunOptions) (GoTestResult, error) {
	start := time.Now()
	var res GoTestResult

	// Optional contract-guided property test generation before executing go test.
	var genFiles []string
	if opts.PropTest {
		pOpts := opts.PropTestOpts
		if pOpts.MaxCasesPerFunc <= 0 {
			pOpts = DefaultPropTestOptions()
		}
		for _, pkg := range ws.Packages {
			specs := ExtractFuncSpecs(pkg.Fset, pkg.Syntax, pkg.Name, !pOpts.IncludeUncontracted)
			if len(specs) == 0 {
				continue
			}
			genPath, count, err := WritePropTestFile(pkg.Dir, pkg.Name, specs, pOpts)
			if err != nil {
				return res, fmt.Errorf("generate prop tests for %s: %w", pkg.ImportPath, err)
			}
			if count > 0 && !opts.KeepPropTests {
				genFiles = append(genFiles, genPath)
			}
		}
		defer func() {
			for _, f := range genFiles {
				_ = os.Remove(f)
			}
		}()
	}

	// Smart changed-package filtering via pkg/cache.
	testConfigSig := fmt.Sprintf("v0.3-test:race=%v:run=%s:fuzz=%s:prop=%v:%s",
		opts.Race, opts.RunPattern, opts.Fuzz, opts.PropTest, opts.ConfigHash)

	var targetPkgs []string
	pkgKeys := make(map[string]string, len(ws.Packages))
	pkgByImport := make(map[string]*workspace.Package, len(ws.Packages))
	var cachedPkgs []PackageTestResult

	for _, pkg := range ws.Packages {
		pkgByImport[pkg.ImportPath] = pkg
		relTarget := pkgTestTarget(opts.WorkDir, pkg)
		if opts.ChangedOnly && opts.CacheStore != nil && opts.CacheStore.Enabled() && opts.Repeat == 1 {
			key := computePackageTestCacheKey(pkg, testConfigSig)
			pkgKeys[pkg.ImportPath] = key
			var entry cachedTestEntry
			if key != "" && opts.CacheStore.Get(key, &entry) && entry.Passed {
				cachedPkgs = append(cachedPkgs, PackageTestResult{
					Package: pkg.ImportPath,
					Status:  "CACHED",
					Cached:  true,
				})
				res.CachedPackages++
				continue
			}
		} else if opts.CacheStore != nil && opts.CacheStore.Enabled() {
			pkgKeys[pkg.ImportPath] = computePackageTestCacheKey(pkg, testConfigSig)
		}
		targetPkgs = append(targetPkgs, relTarget)
	}

	if len(targetPkgs) == 0 {
		res.Packages = cachedPkgs
		res.ElapsedMs = elapsedMs(start)
		return res, nil
	}

	// Execute go test -json (1..Repeat times for flake detection).
	type aggTest struct {
		pkg      string
		name     string
		runs     int
		passes   int
		fails    int
		skips    int
		totalSec float64
		output   strings.Builder
	}
	testAgg := make(map[string]*aggTest)
	pkgAgg := make(map[string]*PackageTestResult)

	for iter := 0; iter < opts.Repeat; iter++ {
		iterCtx, cancel := context.WithTimeout(ctx, opts.Timeout)
		args := buildGoTestArgs(opts, targetPkgs)
		cmd := exec.CommandContext(iterCtx, opts.GoBinary, args...)
		cmd.Dir = opts.WorkDir

		var outBuf bytes.Buffer
		cmd.Stdout = &outBuf
		cmd.Stderr = &outBuf
		runErr := cmd.Run()
		cancel()

		iterRes, parseErr := ParseGoTestJSON(bytes.NewReader(outBuf.Bytes()), opts.EventSink)
		if parseErr != nil {
			return res, fmt.Errorf("parse go test json: %w", parseErr)
		}
		if runErr != nil && iterRes.Failed == 0 && len(iterRes.Packages) == 0 {
			return res, fmt.Errorf("go test failed: %w\n%s", runErr, strings.TrimSpace(outBuf.String()))
		}

		for _, p := range iterRes.Packages {
			existing, ok := pkgAgg[p.Package]
			if !ok {
				cp := p
				cp.Tests = nil
				pkgAgg[p.Package] = &cp
			} else {
				existing.ElapsedSec += p.ElapsedSec
				if p.Status == "FAIL" {
					existing.Status = "FAIL"
				}
				if p.Output != "" {
					existing.Output += p.Output
				}
			}
		}

		for _, tc := range iterRes.Tests {
			key := tc.Package + "::" + tc.Name
			a, ok := testAgg[key]
			if !ok {
				a = &aggTest{pkg: tc.Package, name: tc.Name}
				testAgg[key] = a
			}
			a.runs++
			a.totalSec += tc.ElapsedSec
			switch tc.Status {
			case "PASS":
				a.passes++
			case "FAIL":
				a.fails++
				if tc.Output != "" {
					a.output.WriteString(tc.Output)
				}
			case "SKIP":
				a.skips++
			}
		}
	}

	// Materialize aggregated test results and detect flakes.
	for _, a := range testAgg {
		tc := TestCaseResult{
			Package:    a.pkg,
			Name:       a.name,
			ElapsedSec: a.totalSec / float64(a.runs),
			Output:     a.output.String(),
			Runs:       a.runs,
			Passes:     a.passes,
			Fails:      a.fails,
		}
		switch {
		case a.passes > 0 && a.fails > 0:
			tc.Status = "FLAKY"
			tc.Flaky = true
			res.Flaky = append(res.Flaky, tc)
			res.Failed++
		case a.fails > 0:
			tc.Status = "FAIL"
			res.Failed++
		case a.passes > 0:
			tc.Status = "PASS"
			res.Passed++
		default:
			tc.Status = "SKIP"
			res.Skipped++
		}
		res.Total++
		res.Tests = append(res.Tests, tc)
		if p, ok := pkgAgg[a.pkg]; ok {
			p.Tests = append(p.Tests, tc)
			if tc.Flaky || tc.Status == "FAIL" {
				p.Status = "FAIL"
			}
		}
	}

	// Update cache for clean passing packages.
	if opts.CacheStore != nil && opts.CacheStore.Enabled() {
		for imp, p := range pkgAgg {
			if p.Status == "PASS" {
				if key := pkgKeys[imp]; key != "" {
					_ = opts.CacheStore.Put(key, cachedTestEntry{Passed: true})
				}
			}
		}
	}

	// Sort packages and tests deterministically.
	res.Packages = append(res.Packages, cachedPkgs...)
	for _, p := range pkgAgg {
		sort.Slice(p.Tests, func(i, j int) bool { return p.Tests[i].Name < p.Tests[j].Name })
		res.Packages = append(res.Packages, *p)
	}
	sort.Slice(res.Packages, func(i, j int) bool { return res.Packages[i].Package < res.Packages[j].Package })
	sort.Slice(res.Tests, func(i, j int) bool {
		if res.Tests[i].Package != res.Tests[j].Package {
			return res.Tests[i].Package < res.Tests[j].Package
		}
		return res.Tests[i].Name < res.Tests[j].Name
	})
	sort.Slice(res.Flaky, func(i, j int) bool {
		if res.Flaky[i].Package != res.Flaky[j].Package {
			return res.Flaky[i].Package < res.Flaky[j].Package
		}
		return res.Flaky[i].Name < res.Flaky[j].Name
	})

	// Build timing leaderboard (slowest tests first, capped at top 15).
	leaderboard := append([]TestCaseResult(nil), res.Tests...)
	sort.Slice(leaderboard, func(i, j int) bool {
		if leaderboard[i].ElapsedSec != leaderboard[j].ElapsedSec {
			return leaderboard[i].ElapsedSec > leaderboard[j].ElapsedSec
		}
		return leaderboard[i].Name < leaderboard[j].Name
	})
	if len(leaderboard) > 15 {
		leaderboard = leaderboard[:15]
	}
	res.Slowest = leaderboard
	res.ElapsedMs = elapsedMs(start)
	return res, nil
}

func buildGoTestArgs(opts RunOptions, targetPkgs []string) []string {
	args := []string{"test", "-json", "-p", strconv.Itoa(opts.Workers)}
	if opts.Race {
		args = append(args, "-race")
	}
	if opts.Repeat > 1 || opts.ChangedOnly {
		args = append(args, "-count=1")
	}
	if opts.RunPattern != "" {
		args = append(args, "-run", opts.RunPattern)
	}
	if opts.Fuzz != "" {
		args = append(args, "-fuzz", opts.Fuzz)
		if opts.FuzzTime > 0 {
			args = append(args, "-fuzztime", opts.FuzzTime.String())
		}
	}
	args = append(args, targetPkgs...)
	return args
}

func pkgTestTarget(wd string, pkg *workspace.Package) string {
	if rel, err := filepath.Rel(wd, pkg.Dir); err == nil && !strings.HasPrefix(rel, "..") {
		rel = filepath.ToSlash(rel)
		if rel == "." {
			return "."
		}
		return "./" + rel
	}
	return pkg.ImportPath
}

func computePackageTestCacheKey(pkg *workspace.Package, sig string) string {
	files := make(map[string][]byte, len(pkg.GoFiles)+len(pkg.TestFiles))
	for _, p := range pkg.GoFiles {
		if data, err := os.ReadFile(p); err == nil {
			files[filepath.Base(p)] = data
		}
	}
	for _, p := range pkg.TestFiles {
		if data, err := os.ReadFile(p); err == nil {
			files[filepath.Base(p)] = data
		}
	}
	if len(files) == 0 {
		return ""
	}
	return cache.KeyForPackage(files, sig)
}

// ParseGoTestJSON parses streaming `go test -json` output into a structured
// GoTestResult, invoking sink (when non-nil) for each decoded event.
func ParseGoTestJSON(r io.Reader, sink func(TestEvent)) (*GoTestResult, error) {
	res := &GoTestResult{}
	pkgMap := make(map[string]*PackageTestResult)
	testMap := make(map[string]*TestCaseResult)
	outBufs := make(map[string]*strings.Builder)
	pkgOut := make(map[string]*strings.Builder)

	getPkg := func(name string) *PackageTestResult {
		if name == "" {
			name = "unknown"
		}
		p, ok := pkgMap[name]
		if !ok {
			p = &PackageTestResult{Package: name, Status: "PASS"}
			pkgMap[name] = p
			pkgOut[name] = &strings.Builder{}
		}
		return p
	}
	getTest := func(pkg, name string) *TestCaseResult {
		key := pkg + "::" + name
		tc, ok := testMap[key]
		if !ok {
			tc = &TestCaseResult{Package: pkg, Name: name, Runs: 1}
			testMap[key] = tc
			outBufs[key] = &strings.Builder{}
		}
		return tc
	}

	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 0, 64*1024), 4*1024*1024)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" {
			continue
		}
		var ev TestEvent
		if err := json.Unmarshal([]byte(line), &ev); err != nil {
			// Non-JSON compiler or stderr diagnostics line.
			p := getPkg("build")
			pkgOut["build"].WriteString(line)
			pkgOut["build"].WriteByte('\n')
			p.Status = "FAIL"
			continue
		}
		if sink != nil {
			sink(ev)
		}
		p := getPkg(ev.Package)
		if ev.Test == "" {
			switch ev.Action {
			case "output":
				pkgOut[ev.Package].WriteString(ev.Output)
			case "pass":
				if p.Status != "FAIL" {
					p.Status = "PASS"
				}
				p.ElapsedSec = ev.Elapsed
			case "fail":
				p.Status = "FAIL"
				p.ElapsedSec = ev.Elapsed
			case "skip":
				if p.Status != "FAIL" {
					p.Status = "SKIP"
					p.Skipped = true
				}
				p.ElapsedSec = ev.Elapsed
			}
			continue
		}

		tc := getTest(ev.Package, ev.Test)
		key := ev.Package + "::" + ev.Test
		switch ev.Action {
		case "output":
			outBufs[key].WriteString(ev.Output)
		case "pass":
			tc.Status = "PASS"
			tc.Passes = 1
			tc.ElapsedSec = ev.Elapsed
		case "fail":
			tc.Status = "FAIL"
			tc.Fails = 1
			tc.ElapsedSec = ev.Elapsed
		case "skip":
			tc.Status = "SKIP"
			tc.ElapsedSec = ev.Elapsed
		}
	}
	if err := sc.Err(); err != nil {
		return nil, err
	}

	for key, tc := range testMap {
		tc.Output = outBufs[key].String()
		if tc.Status == "" {
			tc.Status = "FAIL"
			tc.Fails = 1
		}
		res.Total++
		switch tc.Status {
		case "PASS":
			res.Passed++
		case "FAIL":
			res.Failed++
		case "SKIP":
			res.Skipped++
		}
		res.Tests = append(res.Tests, *tc)
		if p, ok := pkgMap[tc.Package]; ok {
			p.Tests = append(p.Tests, *tc)
		}
	}

	for name, p := range pkgMap {
		p.Output = pkgOut[name].String()
		if p.Status == "FAIL" && len(p.Tests) == 0 {
			// Build failure or package-level panic with no individual test events.
			tc := TestCaseResult{
				Package: p.Package,
				Name:    "package_build",
				Status:  "FAIL",
				Output:  p.Output,
				Runs:    1,
				Fails:   1,
			}
			p.Tests = append(p.Tests, tc)
			res.Tests = append(res.Tests, tc)
			res.Total++
			res.Failed++
		}
		sort.Slice(p.Tests, func(i, j int) bool { return p.Tests[i].Name < p.Tests[j].Name })
		res.Packages = append(res.Packages, *p)
	}
	sort.Slice(res.Packages, func(i, j int) bool { return res.Packages[i].Package < res.Packages[j].Package })
	sort.Slice(res.Tests, func(i, j int) bool {
		if res.Tests[i].Package != res.Tests[j].Package {
			return res.Tests[i].Package < res.Tests[j].Package
		}
		return res.Tests[i].Name < res.Tests[j].Name
	})

	leaderboard := append([]TestCaseResult(nil), res.Tests...)
	sort.Slice(leaderboard, func(i, j int) bool { return leaderboard[i].ElapsedSec > leaderboard[j].ElapsedSec })
	if len(leaderboard) > 15 {
		leaderboard = leaderboard[:15]
	}
	res.Slowest = leaderboard
	return res, nil
}

// ToReport converts the unified RunResult into a canonical *report.Report for
// JSON, SARIF 2.1.0, and terminal rendering.
func (r *RunResult) ToReport(toolVersion string) *report.Report {
	rep := report.New(toolVersion)
	if r == nil {
		return rep
	}
	if r.Stage1.Report != nil {
		for _, f := range r.Stage1.Report.Findings {
			rep.Add(f)
		}
		rep.Summary.Packages = r.Stage1.Packages
	}
	for _, tc := range r.Stage2.Tests {
		switch tc.Status {
		case "FAIL", "FLAKY":
			ruleID := "SYUBIL-TEST-FAIL"
			msg := fmt.Sprintf("go test %s failed", tc.Name)
			if tc.Flaky {
				ruleID = "SYUBIL-TEST-FLAKY"
				msg = fmt.Sprintf("flaky test %s (%d/%d passed, %d/%d failed)", tc.Name, tc.Passes, tc.Runs, tc.Fails, tc.Runs)
			}
			rep.Add(report.Finding{
				RuleID:    ruleID,
				Kind:      "test",
				Status:    report.StatusFailed,
				Severity:  report.SeverityError,
				Package:   tc.Package,
				Function:  tc.Name,
				File:      tc.Package,
				Line:      1,
				Message:   msg,
				Snippet:   firstLines(tc.Output, 3),
				ElapsedMs: tc.ElapsedSec * 1000.0,
			})
		}
	}
	rep.Summary.ElapsedMs = r.ElapsedMs
	rep.Normalize()
	return rep
}

// WriteTerminal writes a concise, readable summary of Stage 1 static proofs,
// Stage 2 Go test results, flake detections, and the slowest-test leaderboard.
func (r *RunResult) WriteTerminal(w io.Writer, baseDir string) error {
	if r == nil {
		return nil
	}
	if r.Stage1.Report != nil {
		fmt.Fprintf(w, "Stage 1 (Static Provers): %d packages | %d proved | %d failed | %d warnings (%.1fms)\n",
			r.Stage1.Packages, r.Stage1.Proved, r.Stage1.Failed, r.Stage1.Warnings, r.Stage1.ElapsedMs)
		if r.Stage1.Failed > 0 {
			for _, f := range r.Stage1.Report.Findings {
				if f.Status != report.StatusFailed {
					continue
				}
				loc := f.File
				if baseDir != "" && loc != "" {
					if rel, err := filepath.Rel(baseDir, loc); err == nil && !strings.HasPrefix(rel, "..") {
						loc = filepath.ToSlash(rel)
					}
				}
				fmt.Fprintf(w, "  FAIL [%s] %s:%d %s: %s\n", f.RuleID, loc, f.Line, f.Function, f.Message)
				if ce := report.FormatCounterexample(f.Counterexample); ce != "" {
					fmt.Fprintf(w, "       counterexample: %s\n", ce)
				}
			}
		}
	}

	if r.AbortedByStage1 {
		fmt.Fprintf(w, "Stage 2 skipped: fail-fast triggered by Stage 1 static failures (total %.1fms)\n", r.ElapsedMs)
		return nil
	}

	fmt.Fprintf(w, "Stage 2 (Go Tests): %d total | %d passed | %d failed | %d skipped | %d cached pkgs (%.1fms)\n",
		r.Stage2.Total, r.Stage2.Passed, r.Stage2.Failed, r.Stage2.Skipped, r.Stage2.CachedPackages, r.Stage2.ElapsedMs)

	if len(r.Stage2.Flaky) > 0 {
		fmt.Fprintf(w, "Flaky Tests (%d):\n", len(r.Stage2.Flaky))
		for _, tc := range r.Stage2.Flaky {
			fmt.Fprintf(w, "  FLAKY %s.%s (%d/%d passed, %d/%d failed)\n", tc.Package, tc.Name, tc.Passes, tc.Runs, tc.Fails, tc.Runs)
		}
	}

	for _, tc := range r.Stage2.Tests {
		if tc.Status == "FAIL" {
			fmt.Fprintf(w, "  FAIL %s.%s (%.3fs)\n", tc.Package, tc.Name, tc.ElapsedSec)
		}
	}

	if len(r.Stage2.Slowest) > 0 {
		limit := 5
		if len(r.Stage2.Slowest) < limit {
			limit = len(r.Stage2.Slowest)
		}
		fmt.Fprintf(w, "Slowest Tests (top %d):\n", limit)
		for i := 0; i < limit; i++ {
			tc := r.Stage2.Slowest[i]
			fmt.Fprintf(w, "  %d. %.3fs  %s.%s\n", i+1, tc.ElapsedSec, tc.Package, tc.Name)
		}
	}
	return nil
}

// WriteJSON serializes RunResult as deterministic JSON.
func (r *RunResult) WriteJSON(w io.Writer, indent bool) error {
	enc := json.NewEncoder(w)
	if indent {
		enc.SetIndent("", "  ")
	}
	return enc.Encode(r)
}

// WriteSARIF writes a SARIF 2.1.0 log combining Stage 1 and Stage 2 failures.
func (r *RunResult) WriteSARIF(w io.Writer, opts report.SARIFOptions) error {
	return report.WriteSARIF(w, r.ToReport(opts.ToolVersion), opts)
}

func firstLines(s string, max int) string {
	lines := strings.Split(strings.TrimSpace(s), "\n")
	if len(lines) > max {
		lines = lines[:max]
	}
	return strings.Join(lines, "\n")
}

func elapsedMs(start time.Time) float64 {
	return float64(time.Since(start).Microseconds()) / 1000.0
}
