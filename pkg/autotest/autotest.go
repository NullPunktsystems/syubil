// SPDX-License-Identifier: Apache-2.0

// Package autotest implements `syubil auto-test` v2, a zero-dependency
// SMT-branch-targeted boundary, error-path, zero-value, round-trip, algebraic,
// inline-spec, and concurrent struct-lifecycle test synthesizer and runner.
//
// Pure inline `//syubil:*` directives are evaluated in microseconds via
// `pkg/fasteval` with zero compilation. Remaining synthesized and fallback tests
// are injected via a SINGLE batched multi-package `go test -overlay` invocation
// with content-hash result caching so unchanged passing packages return in <5ms.
package autotest

import (
	"bytes"
	"fmt"
	"go/ast"
	"go/parser"
	"go/printer"
	"go/token"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/NullPunktsystems/syubil/pkg/behavioral"
	"github.com/NullPunktsystems/syubil/pkg/fasteval"
	"github.com/NullPunktsystems/syubil/pkg/testspec"
)

// Options configures `Run`.
type Options struct {
	WorkDir  string
	Patterns []string
	DryRun   bool
	Race     bool
	Timeout  time.Duration
	MaxCases int
	CacheDir string
	NoCache  bool
	NoInline bool
}

// FailureKind categorizes a runtime failure discovered by auto-test.
type FailureKind string

const (
	FailurePanic      FailureKind = "panic"
	FailureDataRace   FailureKind = "data_race"
	FailureRoundTrip  FailureKind = "round_trip"
	FailureIdemp      FailureKind = "idempotent"
	FailureClone      FailureKind = "clone_equal"
	FailureLifecycle  FailureKind = "lifecycle"
	FailureZeroValue  FailureKind = "zero_value"
	FailureInlineSpec FailureKind = "inline_spec"
)

// Failure records a concrete runtime bug found by synthesized execution.
type Failure struct {
	Package  string      `json:"package"`
	Function string      `json:"function"`
	Kind     FailureKind `json:"kind"`
	Message  string      `json:"message"`
	Repro    string      `json:"repro"`
}

// PackagePlan summarizes synthesized targets for one Go package.
type PackagePlan struct {
	PkgDir           string                `json:"pkg_dir"`
	PkgName          string                `json:"pkg_name"`
	BoundaryFuncs    int                   `json:"boundary_funcs"`
	Properties       []behavioral.Property `json:"properties,omitempty"`
	LifecycleTypes   []string              `json:"lifecycle_types,omitempty"`
	ZeroValueTypes   []string              `json:"zero_value_types,omitempty"`
	InlineDirectives int                   `json:"inline_directives,omitempty"`
	FastEvalPassed   int                   `json:"fasteval_passed,omitempty"`
	TotalCases       int                   `json:"total_cases"`
	Executed         bool                  `json:"executed"`
	Cached           bool                  `json:"cached,omitempty"`
	SkippedReason    string                `json:"skipped_reason,omitempty"`
}

// Report aggregates auto-test synthesis plans and discovered failures.
type Report struct {
	DryRun         bool          `json:"dry_run"`
	Race           bool          `json:"race"`
	Packages       []PackagePlan `json:"packages"`
	TotalCases     int           `json:"total_cases"`
	FastEvalCases  int           `json:"fasteval_cases,omitempty"`
	CachedPackages int           `json:"cached_packages,omitempty"`
	Failures       []Failure     `json:"failures"`
	ElapsedMs      float64       `json:"elapsed_ms"`
}

type boundaryFunc struct {
	name     string
	params   []string
	results  []string
	bounds   behavioral.BoundarySet
	branches branchTargets
}

type lifecycleSpec struct {
	typeName    string
	ctorName    string
	ctorHasErr  bool
	opMethods   []string
	closeMethod string
}

type zeroValMethod struct {
	typeName   string
	methodName string
	ptrRecv    bool
	params     []string
}

type pkgInspection struct {
	pkgName       string
	files         []*ast.File
	specs         *testspec.PackageSpecs
	funcs         []boundaryFunc
	lifecycles    []lifecycleSpec
	zeroValChecks []zeroValMethod
}

// Run discovers targets across Patterns, evaluates pure inline specs via
// fasteval, checks the content-hash cache, and executes all remaining packages
// in a single batched `go test -overlay` invocation unless DryRun is true.
func Run(opts Options) (*Report, error) {
	start := time.Now()
	if opts.WorkDir == "" {
		wd, err := os.Getwd()
		if err != nil {
			return nil, err
		}
		opts.WorkDir = wd
	}
	if len(opts.Patterns) == 0 {
		opts.Patterns = []string{"./..."}
	}
	if opts.Timeout <= 0 {
		opts.Timeout = 10 * time.Second
	}
	if opts.MaxCases <= 0 {
		opts.MaxCases = 32
	}
	cacheDir := opts.CacheDir
	if !opts.NoCache && cacheDir == "" {
		cacheDir = filepath.Join(opts.WorkDir, ".syubil-cache", "autotest")
	}
	if opts.NoCache {
		cacheDir = ""
	}

	pkgDirs, err := resolvePackageDirs(opts.WorkDir, opts.Patterns)
	if err != nil {
		return nil, err
	}

	rep := &Report{
		DryRun: opts.DryRun,
		Race:   opts.Race,
	}

	var batch []batchTarget
	pkgHashes := make(map[int]string)

	for _, pkgDir := range pkgDirs {
		var pkgHash string
		if !opts.DryRun && cacheDir != "" {
			if h, herr := computePackageHash(pkgDir, opts.Race, opts.MaxCases); herr == nil {
				pkgHash = h
				if ce, hit := loadCacheEntry(cacheDir, h); hit {
					plan := PackagePlan{
						PkgDir:     pkgDir,
						PkgName:    ce.PkgName,
						TotalCases: ce.TotalCases,
						Cached:     true,
					}
					rep.TotalCases += ce.TotalCases
					rep.CachedPackages++
					rep.Packages = append(rep.Packages, plan)
					continue
				}
			}
		}

		insp, err := inspectPackage(pkgDir)
		if err != nil || insp.pkgName == "" || insp.pkgName == "main" {
			continue
		}
		props, _ := behavioral.DiscoverProperties(pkgDir)

		plan := PackagePlan{
			PkgDir:           pkgDir,
			PkgName:          insp.pkgName,
			BoundaryFuncs:    len(insp.funcs),
			Properties:       props,
			InlineDirectives: insp.specs.TotalDirectives(),
		}
		for _, lc := range insp.lifecycles {
			plan.LifecycleTypes = append(plan.LifecycleTypes, lc.typeName)
		}
		zvSeen := make(map[string]bool)
		for _, zv := range insp.zeroValChecks {
			if !zvSeen[zv.typeName] {
				zvSeen[zv.typeName] = true
				plan.ZeroValueTypes = append(plan.ZeroValueTypes, zv.typeName)
			}
		}

		var fallbackSpecs []testspec.Directive
		var inlineFailures []Failure
		fastCases := 0
		if !opts.NoInline && insp.specs.TotalDirectives() > 0 {
			if opts.DryRun {
				fastCases = insp.specs.TotalDirectives()
			} else {
				feRep := fasteval.RunPackage(insp.pkgName, pkgDir, insp.files, insp.specs, fasteval.DefaultOptions())
				plan.FastEvalPassed = feRep.Passed
				fastCases = feRep.TotalCases
				rep.FastEvalCases += feRep.TotalCases
				for _, r := range feRep.Results {
					switch r.Status {
					case fasteval.StatusFail:
						inlineFailures = append(inlineFailures, Failure{
							Package:  insp.pkgName,
							Function: r.Directive.FuncName,
							Kind:     FailureInlineSpec,
							Message:  r.Message,
							Repro:    r.Directive.Raw,
						})
					case fasteval.StatusFallback:
						fallbackSpecs = append(fallbackSpecs, r.Directive)
					}
				}
			}
		}

		testSrc, overlayCases := synthesizeTestFile(insp.pkgName, insp.funcs, props, insp.lifecycles, insp.zeroValChecks, fallbackSpecs, opts.MaxCases, opts.Race)
		plan.TotalCases = overlayCases + fastCases
		rep.TotalCases += plan.TotalCases
		rep.Failures = append(rep.Failures, inlineFailures...)

		if plan.TotalCases == 0 {
			plan.SkippedReason = "no synthesizable exported targets"
			if !opts.DryRun && cacheDir != "" && pkgHash != "" {
				saveCacheEntry(cacheDir, pkgHash, cacheEntry{
					PkgName:    insp.pkgName,
					TotalCases: 0,
					Passed:     true,
				})
			}
			rep.Packages = append(rep.Packages, plan)
			continue
		}
		if opts.DryRun || overlayCases == 0 {
			if !opts.DryRun && len(inlineFailures) == 0 && cacheDir != "" && pkgHash != "" {
				saveCacheEntry(cacheDir, pkgHash, cacheEntry{
					PkgName:    insp.pkgName,
					TotalCases: plan.TotalCases,
					Passed:     true,
				})
			}
			rep.Packages = append(rep.Packages, plan)
			continue
		}

		planIdx := len(rep.Packages)
		plan.Executed = true
		rep.Packages = append(rep.Packages, plan)
		pkgHashes[planIdx] = pkgHash

		relArg := pkgDir
		if rel, rerr := filepath.Rel(opts.WorkDir, pkgDir); rerr == nil && !strings.HasPrefix(rel, "..") {
			if rel == "." {
				relArg = "."
			} else {
				relArg = "./" + filepath.ToSlash(rel)
			}
		}
		batch = append(batch, batchTarget{
			planIdx: planIdx,
			pkgDir:  pkgDir,
			pkgName: insp.pkgName,
			relArg:  relArg,
			testSrc: testSrc,
		})
	}

	if len(batch) > 0 {
		failMap, errMap, err := executeBatchedOverlayTests(opts.WorkDir, batch, opts.Race, opts.Timeout)
		if err != nil {
			return nil, err
		}
		for _, bt := range batch {
			idx := bt.planIdx
			if reason, hasErr := errMap[idx]; hasErr {
				rep.Packages[idx].SkippedReason = reason
			}
			pkgFails := failMap[idx]
			for i := range pkgFails {
				if pkgFails[i].Package == "" {
					pkgFails[i].Package = bt.pkgName
				}
			}
			rep.Failures = append(rep.Failures, pkgFails...)

			// Cache passing packages with zero failures and zero build errors.
			if len(pkgFails) == 0 && rep.Packages[idx].SkippedReason == "" && cacheDir != "" {
				if h := pkgHashes[idx]; h != "" {
					hasInlineFail := false
					for _, f := range rep.Failures {
						if f.Package == bt.pkgName && f.Kind == FailureInlineSpec {
							hasInlineFail = true
							break
						}
					}
					if !hasInlineFail {
						saveCacheEntry(cacheDir, h, cacheEntry{
							PkgName:    bt.pkgName,
							TotalCases: rep.Packages[idx].TotalCases,
							Passed:     true,
						})
					}
				}
			}
		}
	}

	rep.ElapsedMs = float64(time.Since(start).Microseconds()) / 1000.0
	return rep, nil
}

func resolvePackageDirs(workDir string, patterns []string) ([]string, error) {
	seen := make(map[string]bool)
	var out []string
	addDir := func(d string) {
		abs, err := filepath.Abs(d)
		if err != nil {
			return
		}
		if !seen[abs] && hasNonTestGoFiles(abs) {
			seen[abs] = true
			out = append(out, abs)
		}
	}

	for _, pat := range patterns {
		recursive := strings.HasSuffix(pat, "/...") || pat == "..."
		base := strings.TrimSuffix(pat, "/...")
		if base == "..." || base == "" {
			base = "."
		}
		if !filepath.IsAbs(base) {
			base = filepath.Join(workDir, base)
		}
		if !recursive {
			addDir(base)
			continue
		}
		_ = filepath.WalkDir(base, func(p string, d os.DirEntry, err error) error {
			if err != nil {
				return nil
			}
			if !d.IsDir() {
				return nil
			}
			name := d.Name()
			if p != base && (strings.HasPrefix(name, ".") || name == "vendor" || name == "testdata" || name == "node_modules") {
				return filepath.SkipDir
			}
			addDir(p)
			return nil
		})
	}
	sort.Strings(out)
	return out, nil
}

func hasNonTestGoFiles(dir string) bool {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return false
	}
	for _, e := range entries {
		if !e.IsDir() && strings.HasSuffix(e.Name(), ".go") && !strings.HasSuffix(e.Name(), "_test.go") {
			return true
		}
	}
	return false
}

func inspectPackage(pkgDir string) (*pkgInspection, error) {
	entries, err := os.ReadDir(pkgDir)
	if err != nil {
		return nil, err
	}
	fset := token.NewFileSet()
	insp := &pkgInspection{
		specs: &testspec.PackageSpecs{PkgDir: pkgDir},
	}

	type typeInfo struct {
		isStruct    bool
		ctorName    string
		ctorHasErr  bool
		opMethods   []string
		closeMethod string
	}
	types := make(map[string]*typeInfo)
	ensureType := func(name string) *typeInfo {
		if types[name] == nil {
			types[name] = &typeInfo{}
		}
		return types[name]
	}

	var fileNames []string
	for _, e := range entries {
		if !e.IsDir() && strings.HasSuffix(e.Name(), ".go") && !strings.HasSuffix(e.Name(), "_test.go") {
			fileNames = append(fileNames, e.Name())
		}
	}
	sort.Strings(fileNames)

	for _, name := range fileNames {
		f, err := parser.ParseFile(fset, filepath.Join(pkgDir, name), nil, parser.ParseComments)
		if err != nil || f.Name == nil {
			continue
		}
		if insp.pkgName == "" {
			insp.pkgName = f.Name.Name
			insp.specs.PkgName = insp.pkgName
		}
		insp.files = append(insp.files, f)
		fspecs, top, diags := testspec.ExtractFile(fset, f)
		insp.specs.Funcs = append(insp.specs.Funcs, fspecs...)
		insp.specs.TopLevel = append(insp.specs.TopLevel, top...)
		insp.specs.Diagnostics = append(insp.specs.Diagnostics, diags...)

		for _, decl := range f.Decls {
			if gd, ok := decl.(*ast.GenDecl); ok && gd.Tok == token.TYPE {
				for _, sp := range gd.Specs {
					ts, ok := sp.(*ast.TypeSpec)
					if !ok || !ast.IsExported(ts.Name.Name) || ts.TypeParams != nil {
						continue
					}
					if _, isStruct := ts.Type.(*ast.StructType); isStruct {
						ensureType(ts.Name.Name).isStruct = true
					}
				}
			}
		}
	}

	for _, f := range insp.files {
		for _, decl := range f.Decls {
			fd, ok := decl.(*ast.FuncDecl)
			if !ok || fd.Body == nil || !ast.IsExported(fd.Name.Name) || fd.Type.TypeParams != nil {
				continue
			}
			params := flattenTypes(fset, fd.Type.Params)
			results := flattenTypes(fset, fd.Type.Results)

			if fd.Recv == nil {
				if strings.HasPrefix(fd.Name.Name, "New") && len(params) == 0 && len(results) >= 1 && len(results) <= 2 {
					retType := strings.TrimPrefix(results[0], "*")
					if ast.IsExported(retType) && (len(results) == 1 || results[1] == "error") {
						ti := ensureType(retType)
						ti.ctorName = fd.Name.Name
						ti.ctorHasErr = len(results) == 2
					}
				}
				if isBoundaryCandidate(params) {
					insp.funcs = append(insp.funcs, boundaryFunc{
						name:     fd.Name.Name,
						params:   params,
						results:  results,
						bounds:   behavioral.ExtractBoundaries(fd),
						branches: extractBranchTargets(fd),
					})
				}
				continue
			}

			if len(fd.Recv.List) > 0 {
				rt, isPtr := recvBaseAndPtr(fd.Recv.List[0].Type)
				if !ast.IsExported(rt) {
					continue
				}
				ti := ensureType(rt)
				switch fd.Name.Name {
				case "Close", "Stop", "Shutdown", "Release":
					if len(params) == 0 {
						ti.closeMethod = fd.Name.Name
					}
				case "Reset", "Flush", "Ping", "Tick":
					if len(params) == 0 {
						ti.opMethods = append(ti.opMethods, fd.Name.Name)
					}
				default:
					// Zero-value struct safety probe for zero-arg exported methods on exported structs
					// that don't require a constructor.
					if ti.isStruct && ti.ctorName == "" && len(params) == 0 && isSafeZeroValMethodName(fd.Name.Name) {
						insp.zeroValChecks = append(insp.zeroValChecks, zeroValMethod{
							typeName:   rt,
							methodName: fd.Name.Name,
							ptrRecv:    isPtr,
						})
					}
				}
			}
		}
	}

	sort.Slice(insp.funcs, func(i, j int) bool { return insp.funcs[i].name < insp.funcs[j].name })
	sort.Slice(insp.zeroValChecks, func(i, j int) bool {
		if insp.zeroValChecks[i].typeName != insp.zeroValChecks[j].typeName {
			return insp.zeroValChecks[i].typeName < insp.zeroValChecks[j].typeName
		}
		return insp.zeroValChecks[i].methodName < insp.zeroValChecks[j].methodName
	})

	for tname, ti := range types {
		if ti.ctorName != "" && (ti.closeMethod != "" || len(ti.opMethods) > 0) {
			sort.Strings(ti.opMethods)
			insp.lifecycles = append(insp.lifecycles, lifecycleSpec{
				typeName:    tname,
				ctorName:    ti.ctorName,
				ctorHasErr:  ti.ctorHasErr,
				opMethods:   ti.opMethods,
				closeMethod: ti.closeMethod,
			})
		}
	}
	sort.Slice(insp.lifecycles, func(i, j int) bool { return insp.lifecycles[i].typeName < insp.lifecycles[j].typeName })

	return insp, nil
}

func isSafeZeroValMethodName(name string) bool {
	switch name {
	case "String", "Len", "Empty", "IsEmpty", "Count", "Summary", "Validate", "Clone", "Copy", "Hash":
		return true
	}
	return false
}

func isBoundaryCandidate(params []string) bool {
	if len(params) == 0 || len(params) > 3 {
		return false
	}
	for _, p := range params {
		switch p {
		case "int", "int64", "int32", "uint", "uint64", "float64", "float32", "string", "bool", "[]byte", "[]int", "[]float64", "[]string":
		default:
			return false
		}
	}
	return true
}

func synthesizeTestFile(
	pkgName string,
	funcs []boundaryFunc,
	props []behavioral.Property,
	lifecycles []lifecycleSpec,
	zeroVals []zeroValMethod,
	fallbackSpecs []testspec.Directive,
	maxCases int,
	race bool,
) (string, int) {
	var calls strings.Builder
	totalCases := 0
	usesMath := false
	usesReflect := false
	usesSync := false
	usesStrings := false

	for _, fn := range funcs {
		combos := paramCombos(fn.params, fn.bounds, fn.branches, maxCases)
		for _, args := range combos {
			argStr := strings.Join(args, ", ")
			if strings.Contains(argStr, "math.") {
				usesMath = true
			}
			totalCases++
			repro := fmt.Sprintf("%s.%s(%s)", pkgName, fn.name, argStr)
			calls.WriteString(fmt.Sprintf("\trunGuard(%q, %q, \"panic\", %q, func() { %s(%s) })\n",
				pkgName, fn.name, repro, fn.name, argStr))
		}
	}

	for _, zv := range zeroVals {
		totalCases++
		if zv.ptrRecv {
			repro := fmt.Sprintf("var z %s; (&z).%s()", zv.typeName, zv.methodName)
			calls.WriteString(fmt.Sprintf("\trunGuard(%q, %q, \"zero_value\", %q, func() { var z %s; _ = (&z).%s() })\n",
				pkgName, zv.typeName+"."+zv.methodName, repro, zv.typeName, zv.methodName))
		} else {
			repro := fmt.Sprintf("var z %s; z.%s()", zv.typeName, zv.methodName)
			calls.WriteString(fmt.Sprintf("\trunGuard(%q, %q, \"zero_value\", %q, func() { var z %s; _ = z.%s() })\n",
				pkgName, zv.typeName+"."+zv.methodName, repro, zv.typeName, zv.methodName))
		}
	}

	for _, prop := range props {
		switch prop.Kind {
		case behavioral.PropertyRoundTrip:
			if prop.Receiver != "" || !isSimplePropType(prop.InputType) {
				continue
			}
			usesReflect = true
			for _, s := range propSamples(prop.InputType) {
				if strings.Contains(s, "math.") {
					usesMath = true
				}
				totalCases++
				if !prop.HasError {
					repro := fmt.Sprintf("orig := %s(%s); got := %s(%s(orig))", prop.InputType, s, prop.Inverse, prop.Primary)
					calls.WriteString(fmt.Sprintf("\trunRoundTrip(%q, %q, %q, func() (any, any) { orig := %s; return orig, %s(%s(orig)) })\n",
						pkgName, prop.Primary+"->"+prop.Inverse, repro, s, prop.Inverse, prop.Primary))
				}
			}
		case behavioral.PropertyIdempotent:
			if prop.Receiver != "" || !isSimplePropType(prop.InputType) || prop.HasError {
				continue
			}
			usesReflect = true
			for _, s := range propSamples(prop.InputType) {
				if strings.Contains(s, "math.") {
					usesMath = true
				}
				totalCases++
				repro := fmt.Sprintf("a := %s(%s); b := %s(a)", prop.Primary, s, prop.Primary)
				calls.WriteString(fmt.Sprintf("\trunIdempotent(%q, %q, %q, func() (any, any) { a := %s(%s); return a, %s(a) })\n",
					pkgName, prop.Primary, repro, prop.Primary, s, prop.Primary))
			}
		}
	}

	for _, lc := range lifecycles {
		if lc.closeMethod == "" {
			continue
		}
		ctorCall := fmt.Sprintf("x := %s()", lc.ctorName)
		if lc.ctorHasErr {
			ctorCall = fmt.Sprintf("x, err := %s(); if err != nil { return }", lc.ctorName)
		}
		totalCases++
		repro := fmt.Sprintf("x := %s(); x.%s(); x.%s()", lc.ctorName, lc.closeMethod, lc.closeMethod)
		calls.WriteString(fmt.Sprintf("\trunGuard(%q, %q, \"lifecycle\", %q, func() { %s; x.%s(); x.%s() })\n",
			pkgName, lc.typeName+"."+lc.closeMethod, repro, ctorCall, lc.closeMethod, lc.closeMethod))

		for _, op := range lc.opMethods {
			totalCases++
			reproOp := fmt.Sprintf("x := %s(); x.%s(); x.%s(); x.%s()", lc.ctorName, op, lc.closeMethod, op)
			calls.WriteString(fmt.Sprintf("\trunGuard(%q, %q, \"lifecycle\", %q, func() { %s; x.%s(); x.%s(); x.%s() })\n",
				pkgName, lc.typeName+"."+op, reproOp, ctorCall, op, lc.closeMethod, op))
		}
		if race {
			usesSync = true
			totalCases++
			reproRace := fmt.Sprintf("x := %s(); go x.%s(); go x.%s()", lc.ctorName, lc.closeMethod, lc.closeMethod)
			calls.WriteString(fmt.Sprintf(`	runGuard(%q, %q, "lifecycle", %q, func() {
		%s
		var wg sync.WaitGroup
		wg.Add(2)
		go func() { defer wg.Done(); defer func() { _ = recover() }(); x.%s() }()
		go func() { defer wg.Done(); defer func() { _ = recover() }(); x.%s() }()
		wg.Wait()
	})
`, pkgName, lc.typeName+"."+lc.closeMethod+"(concurrent)", reproRace, ctorCall, lc.closeMethod, lc.closeMethod))
		}
	}

	// Emit fallback inline directives that fasteval deferred to compiled execution.
	for _, d := range fallbackSpecs {
		switch d.Kind {
		case testspec.KindCase:
			if d.Case != nil && d.Case.Op != "" && len(d.Case.RHSExprs) == 1 {
				usesReflect = true
				totalCases++
				calls.WriteString(fmt.Sprintf("\trunGuard(%q, %q, \"inline_spec\", %q, func() { got := %s; want := %s; if !reflect.DeepEqual(got, want) { addFail(%q, %q, \"inline_spec\", fmt.Sprintf(\"got %%#v want %%#v\", got, want), %q) } })\n",
					pkgName, d.FuncName, d.Raw, d.Case.LHS, d.Case.RHS, pkgName, d.FuncName, d.Raw))
			}
		case testspec.KindErrorCase:
			if d.ErrorCase != nil {
				totalCases++
				if d.ErrorCase.Contains != "" {
					usesStrings = true
					calls.WriteString(fmt.Sprintf("\trunGuard(%q, %q, \"inline_spec\", %q, func() { _, err := %s; if err == nil || !strings.Contains(err.Error(), %q) { addFail(%q, %q, \"inline_spec\", fmt.Sprintf(\"expected error containing %%q, got %%v\", %q, err), %q) } })\n",
						pkgName, d.FuncName, d.Raw, d.ErrorCase.Call, d.ErrorCase.Contains, pkgName, d.FuncName, d.ErrorCase.Contains, d.Raw))
				} else {
					calls.WriteString(fmt.Sprintf("\trunGuard(%q, %q, \"inline_spec\", %q, func() { _, err := %s; if err == nil { addFail(%q, %q, \"inline_spec\", \"expected non-nil error\", %q) } })\n",
						pkgName, d.FuncName, d.Raw, d.ErrorCase.Call, pkgName, d.FuncName, d.Raw))
				}
			}
		case testspec.KindStateMachine:
			if d.StateMachine != nil {
				totalCases++
				var seq strings.Builder
				seq.WriteString(fmt.Sprintf("sm := %s(); ", d.StateMachine.Constructor))
				for _, m := range d.StateMachine.Methods {
					seq.WriteString(fmt.Sprintf("sm.%s(); ", m))
				}
				calls.WriteString(fmt.Sprintf("\trunGuard(%q, %q, \"lifecycle\", %q, func() { %s })\n",
					pkgName, d.StateMachine.Constructor, d.Raw, seq.String()))
			}
		}
	}

	var out strings.Builder
	out.WriteString(fmt.Sprintf("package %s\n\nimport (\n\t\"encoding/json\"\n\t\"fmt\"\n", pkgName))
	if usesMath {
		out.WriteString("\t\"math\"\n")
	}
	if usesReflect {
		out.WriteString("\t\"reflect\"\n")
	}
	if usesStrings {
		out.WriteString("\t\"strings\"\n")
	}
	if usesSync {
		out.WriteString("\t\"sync\"\n")
	}
	out.WriteString("\t\"testing\"\n)\n\n")
	out.WriteString(`type syubilAutoFail struct {
	Package  string ` + "`json:\"package\"`" + `
	Function string ` + "`json:\"function\"`" + `
	Kind     string ` + "`json:\"kind\"`" + `
	Message  string ` + "`json:\"message\"`" + `
	Repro    string ` + "`json:\"repro\"`" + `
}

func TestSyubilAutoTest(t *testing.T) {
	var failures []syubilAutoFail
	addFail := func(pkg, fn, kind, msg, repro string) {
		failures = append(failures, syubilAutoFail{Package: pkg, Function: fn, Kind: kind, Message: msg, Repro: repro})
	}
	runGuard := func(pkg, fn, kind, repro string, call func()) {
		defer func() {
			if r := recover(); r != nil {
				addFail(pkg, fn, kind, fmt.Sprintf("panic: %v", r), repro)
			}
		}()
		call()
	}
	_ = runGuard
	_ = addFail
`)
	if usesReflect {
		out.WriteString(`	runRoundTrip := func(pkg, fn, repro string, call func() (any, any)) {
		defer func() {
			if r := recover(); r != nil {
				addFail(pkg, fn, "panic", fmt.Sprintf("panic: %v", r), repro)
			}
		}()
		orig, got := call()
		if !reflect.DeepEqual(orig, got) {
			addFail(pkg, fn, "round_trip", fmt.Sprintf("round-trip mismatch: orig=%#v got=%#v", orig, got), repro)
		}
	}
	_ = runRoundTrip
	runIdempotent := func(pkg, fn, repro string, call func() (any, any)) {
		defer func() {
			if r := recover(); r != nil {
				addFail(pkg, fn, "panic", fmt.Sprintf("panic: %v", r), repro)
			}
		}()
		a, b := call()
		if !reflect.DeepEqual(a, b) {
			addFail(pkg, fn, "idempotent", fmt.Sprintf("not idempotent: f(x)=%#v f(f(x))=%#v", a, b), repro)
		}
	}
	_ = runIdempotent
`)
	}
	out.WriteString(calls.String())
	out.WriteString(`	raw, _ := json.Marshal(failures)
	fmt.Printf("SYUBIL_AUTOTEST_JSON:%s\n", string(raw))
}
`)
	return out.String(), totalCases
}

func isSimplePropType(t string) bool {
	switch t {
	case "int", "int64", "float64", "string", "[]byte":
		return true
	default:
		return false
	}
}

func propSamples(t string) []string {
	switch t {
	case "int":
		return []string{"0", "-1", "1", "42"}
	case "int64":
		return []string{"int64(0)", "int64(-1)", "int64(1)", "int64(42)"}
	case "float64":
		return []string{"0.0", "-1.0", "1.0", "3.14159"}
	case "string":
		return []string{`""`, `" "`, `"hello"`, `"a/../b"`, `"\xff\xfe"`}
	case "[]byte":
		return []string{"[]byte{}", `[]byte("hello")`, `[]byte{0x00, 0xff}`}
	default:
		return nil
	}
}

func paramCombos(params []string, b behavioral.BoundarySet, br branchTargets, maxCases int) [][]string {
	perParam := make([][]string, len(params))
	for i, p := range params {
		perParam[i] = edgeLiterals(p, b, br)
	}
	var out [][]string
	var dfs func(idx int, cur []string)
	dfs = func(idx int, cur []string) {
		if len(out) >= maxCases {
			return
		}
		if idx == len(perParam) {
			cp := make([]string, len(cur))
			copy(cp, cur)
			out = append(out, cp)
			return
		}
		for _, lit := range perParam[idx] {
			dfs(idx+1, append(cur, lit))
			if len(out) >= maxCases {
				return
			}
		}
	}
	dfs(0, nil)
	return out
}

func edgeLiterals(typ string, b behavioral.BoundarySet, br branchTargets) []string {
	switch typ {
	case "int":
		out := []string{"0", "-1", "1", "math.MaxInt", "math.MinInt"}
		seen := map[int64]bool{0: true, -1: true, 1: true}
		for _, v := range br.ints {
			if !seen[v] {
				seen[v] = true
				out = append(out, fmt.Sprintf("%d", v))
			}
			if len(out) >= 10 {
				break
			}
		}
		for _, v := range b.Ints {
			if !seen[v] && len(out) < 10 {
				seen[v] = true
				out = append(out, fmt.Sprintf("%d", v))
			}
		}
		return out
	case "int64":
		return []string{"int64(0)", "int64(-1)", "int64(1)", "int64(math.MaxInt64)", "int64(math.MinInt64)"}
	case "int32":
		return []string{"int32(0)", "int32(-1)", "int32(1)", "int32(math.MaxInt32)", "int32(math.MinInt32)"}
	case "uint":
		return []string{"uint(0)", "uint(1)", "uint(math.MaxUint)"}
	case "uint64":
		return []string{"uint64(0)", "uint64(1)", "uint64(math.MaxUint64)"}
	case "float64":
		return []string{"0.0", "-0.0", "1.0", "-1.0", "math.NaN()", "math.Inf(1)", "math.Inf(-1)"}
	case "float32":
		return []string{"float32(0)", "float32(-1)", "float32(1)", "float32(math.NaN())", "float32(math.Inf(1))"}
	case "string":
		out := []string{`""`, `" "`, `"a/../b"`, `"\xff\xfe"`}
		seen := map[string]bool{"": true, " ": true, "a/../b": true, "\xff\xfe": true}
		for _, s := range br.strings {
			if !seen[s] && len(out) < 9 {
				seen[s] = true
				out = append(out, fmt.Sprintf("%q", s))
			}
		}
		for _, l := range br.lens {
			s := repeatString(l)
			if !seen[s] && len(out) < 10 {
				seen[s] = true
				out = append(out, fmt.Sprintf("%q", s))
			}
		}
		return out
	case "bool":
		return []string{"false", "true"}
	case "[]byte":
		return []string{"nil", "[]byte{}", `[]byte("a/../b")`, `[]byte{0xff, 0xfe}`}
	case "[]int":
		return []string{"nil", "[]int{}", "[]int{0}", "[]int{-1, 0, 1}"}
	case "[]float64":
		return []string{"nil", "[]float64{}", "[]float64{0, math.NaN(), math.Inf(1)}"}
	case "[]string":
		return []string{"nil", "[]string{}", `[]string{""}`, `[]string{"a/../b"}`}
	default:
		return nil
	}
}

func flattenTypes(fset *token.FileSet, fl *ast.FieldList) []string {
	if fl == nil {
		return nil
	}
	var out []string
	for _, f := range fl.List {
		var buf bytes.Buffer
		_ = printer.Fprint(&buf, fset, f.Type)
		ts := strings.TrimSpace(buf.String())
		n := len(f.Names)
		if n == 0 {
			n = 1
		}
		for i := 0; i < n; i++ {
			out = append(out, ts)
		}
	}
	return out
}

func recvBaseAndPtr(e ast.Expr) (string, bool) {
	switch t := e.(type) {
	case *ast.StarExpr:
		name, _ := recvBaseAndPtr(t.X)
		return name, true
	case *ast.Ident:
		return t.Name, false
	case *ast.IndexExpr:
		return recvBaseAndPtr(t.X)
	case *ast.IndexListExpr:
		return recvBaseAndPtr(t.X)
	default:
		return "", false
	}
}

func compactErr(s string, max int) string {
	s = strings.Join(strings.Fields(s), " ")
	if len(s) > max {
		return s[:max] + "..."
	}
	return s
}
