// SPDX-License-Identifier: Apache-2.0

// Package autotest implements `syubil auto-test`, a zero-dependency SMT-driven
// boundary, round-trip, and struct-lifecycle test synthesizer and runner.
//
// It injects ephemeral generated *_test.go files via `go test -overlay` so the
// user's repository working tree is never modified, executes them under
// `go test -race` with strict per-package timeouts, and reports exact Go
// reproduction snippets for every panic, data race, or broken algebraic property.
package autotest

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"go/ast"
	"go/parser"
	"go/printer"
	"go/token"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/NullPunktsystems/syubil/pkg/behavioral"
)

// Options configures `Run`.
type Options struct {
	WorkDir  string
	Patterns []string
	DryRun   bool
	Race     bool
	Timeout  time.Duration
	MaxCases int
}

// FailureKind categorizes a runtime failure discovered by auto-test.
type FailureKind string

const (
	FailurePanic     FailureKind = "panic"
	FailureDataRace  FailureKind = "data_race"
	FailureRoundTrip FailureKind = "round_trip"
	FailureIdemp     FailureKind = "idempotent"
	FailureClone     FailureKind = "clone_equal"
	FailureLifecycle FailureKind = "lifecycle"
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
	PkgDir         string                `json:"pkg_dir"`
	PkgName        string                `json:"pkg_name"`
	BoundaryFuncs  int                   `json:"boundary_funcs"`
	Properties     []behavioral.Property `json:"properties,omitempty"`
	LifecycleTypes []string              `json:"lifecycle_types,omitempty"`
	TotalCases     int                   `json:"total_cases"`
	Executed       bool                  `json:"executed"`
	SkippedReason  string                `json:"skipped_reason,omitempty"`
}

// Report aggregates auto-test synthesis plans and discovered failures.
type Report struct {
	DryRun     bool          `json:"dry_run"`
	Race       bool          `json:"race"`
	Packages   []PackagePlan `json:"packages"`
	TotalCases int           `json:"total_cases"`
	Failures   []Failure     `json:"failures"`
	ElapsedMs  float64       `json:"elapsed_ms"`
}

type boundaryFunc struct {
	name    string
	params  []string
	results []string
	bounds  behavioral.BoundarySet
}

type lifecycleSpec struct {
	typeName    string
	ctorName    string
	ctorHasErr  bool
	opMethods   []string
	closeMethod string
}

// Run discovers targets across Patterns, synthesizes boundary/property/lifecycle
// tests, and executes them via `go test -overlay` unless DryRun is true.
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

	pkgDirs, err := resolvePackageDirs(opts.WorkDir, opts.Patterns)
	if err != nil {
		return nil, err
	}

	rep := &Report{
		DryRun: opts.DryRun,
		Race:   opts.Race,
	}

	for _, pkgDir := range pkgDirs {
		pkgName, funcs, lifecycles, err := inspectPackage(pkgDir)
		if err != nil || pkgName == "" || pkgName == "main" {
			continue
		}
		props, _ := behavioral.DiscoverProperties(pkgDir)

		testSrc, caseCount := synthesizeTestFile(pkgName, funcs, props, lifecycles, opts.MaxCases, opts.Race)
		plan := PackagePlan{
			PkgDir:        pkgDir,
			PkgName:       pkgName,
			BoundaryFuncs: len(funcs),
			Properties:    props,
			TotalCases:    caseCount,
		}
		for _, lc := range lifecycles {
			plan.LifecycleTypes = append(plan.LifecycleTypes, lc.typeName)
		}
		rep.TotalCases += caseCount

		if caseCount == 0 {
			plan.SkippedReason = "no synthesizable exported targets"
			rep.Packages = append(rep.Packages, plan)
			continue
		}
		if opts.DryRun {
			rep.Packages = append(rep.Packages, plan)
			continue
		}

		plan.Executed = true
		failures, runErr := executeOverlayTest(opts.WorkDir, pkgDir, testSrc, opts.Race, opts.Timeout)
		if runErr != nil {
			plan.SkippedReason = runErr.Error()
		}
		for i := range failures {
			if failures[i].Package == "" {
				failures[i].Package = pkgName
			}
		}
		rep.Failures = append(rep.Failures, failures...)
		rep.Packages = append(rep.Packages, plan)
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

func inspectPackage(pkgDir string) (string, []boundaryFunc, []lifecycleSpec, error) {
	entries, err := os.ReadDir(pkgDir)
	if err != nil {
		return "", nil, nil, err
	}
	fset := token.NewFileSet()
	pkgName := ""
	var funcs []boundaryFunc

	type typeInfo struct {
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

	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".go") || strings.HasSuffix(e.Name(), "_test.go") {
			continue
		}
		f, err := parser.ParseFile(fset, filepath.Join(pkgDir, e.Name()), nil, 0)
		if err != nil || f.Name == nil {
			continue
		}
		if pkgName == "" {
			pkgName = f.Name.Name
		}
		for _, decl := range f.Decls {
			fd, ok := decl.(*ast.FuncDecl)
			if !ok || fd.Body == nil || !ast.IsExported(fd.Name.Name) {
				continue
			}
			params := flattenTypes(fset, fd.Type.Params)
			results := flattenTypes(fset, fd.Type.Results)

			if fd.Recv == nil {
				// Zero-arg New<T>() constructor detection for lifecycle probing.
				if strings.HasPrefix(fd.Name.Name, "New") && len(params) == 0 && len(results) >= 1 && len(results) <= 2 {
					retType := strings.TrimPrefix(results[0], "*")
					if ast.IsExported(retType) && (len(results) == 1 || results[1] == "error") {
						ti := ensureType(retType)
						ti.ctorName = fd.Name.Name
						ti.ctorHasErr = len(results) == 2
					}
				}
				if isBoundaryCandidate(params) {
					funcs = append(funcs, boundaryFunc{
						name:    fd.Name.Name,
						params:  params,
						results: results,
						bounds:  behavioral.ExtractBoundaries(fd),
					})
				}
				continue
			}

			if len(fd.Recv.List) > 0 {
				rt := recvBaseName(fd.Recv.List[0].Type)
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
				}
			}
		}
	}

	sort.Slice(funcs, func(i, j int) bool { return funcs[i].name < funcs[j].name })

	var lifecycles []lifecycleSpec
	for tname, ti := range types {
		if ti.ctorName != "" && (ti.closeMethod != "" || len(ti.opMethods) > 0) {
			sort.Strings(ti.opMethods)
			lifecycles = append(lifecycles, lifecycleSpec{
				typeName:    tname,
				ctorName:    ti.ctorName,
				ctorHasErr:  ti.ctorHasErr,
				opMethods:   ti.opMethods,
				closeMethod: ti.closeMethod,
			})
		}
	}
	sort.Slice(lifecycles, func(i, j int) bool { return lifecycles[i].typeName < lifecycles[j].typeName })

	return pkgName, funcs, lifecycles, nil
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

func synthesizeTestFile(pkgName string, funcs []boundaryFunc, props []behavioral.Property, lifecycles []lifecycleSpec, maxCases int, race bool) (string, int) {
	return buildCleanTestFile(pkgName, funcs, props, lifecycles, maxCases, race)
}

func buildCleanTestFile(pkgName string, funcs []boundaryFunc, props []behavioral.Property, lifecycles []lifecycleSpec, maxCases int, race bool) (string, int) {
	var calls strings.Builder
	totalCases := 0
	usesMath := false
	usesReflect := false
	usesSync := false

	for _, fn := range funcs {
		combos := paramCombos(fn.params, fn.bounds, maxCases)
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

	for _, prop := range props {
		switch prop.Kind {
		case behavioral.PropertyRoundTrip:
			if prop.Receiver != "" || !isSimplePropType(prop.InputType) || prop.HasError {
				continue
			}
			usesReflect = true
			for _, s := range propSamples(prop.InputType) {
				if strings.Contains(s, "math.") {
					usesMath = true
				}
				totalCases++
				repro := fmt.Sprintf("orig := %s(%s); got := %s(%s(orig))", prop.InputType, s, prop.Inverse, prop.Primary)
				calls.WriteString(fmt.Sprintf("\trunRoundTrip(%q, %q, %q, func() (any, any) { orig := %s; return orig, %s(%s(orig)) })\n",
					pkgName, prop.Primary+"->"+prop.Inverse, repro, s, prop.Inverse, prop.Primary))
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

	var out strings.Builder
	out.WriteString(fmt.Sprintf("package %s\n\nimport (\n\t\"encoding/json\"\n\t\"fmt\"\n", pkgName))
	if usesMath {
		out.WriteString("\t\"math\"\n")
	}
	if usesReflect {
		out.WriteString("\t\"reflect\"\n")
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

func executeOverlayTest(workDir, pkgDir, testSrc string, race bool, timeout time.Duration) ([]Failure, error) {
	tmpDir, err := os.MkdirTemp("", "syubil-autotest-*")
	if err != nil {
		return nil, fmt.Errorf("create temp dir: %w", err)
	}
	defer os.RemoveAll(tmpDir)

	genPath := filepath.Join(tmpDir, "syubil_autotest_gen_test.go")
	if err := os.WriteFile(genPath, []byte(testSrc), 0o644); err != nil {
		return nil, err
	}

	virtualTarget := filepath.Join(pkgDir, "syubil_autotest_gen_test.go")
	overlayDoc := map[string]any{
		"Replace": map[string]string{
			virtualTarget: genPath,
		},
	}
	overlayBytes, err := json.Marshal(overlayDoc)
	if err != nil {
		return nil, err
	}
	overlayPath := filepath.Join(tmpDir, "overlay.json")
	if err := os.WriteFile(overlayPath, overlayBytes, 0o644); err != nil {
		return nil, err
	}

	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()

	args := []string{"test", "-v", "-count=1", "-overlay=" + overlayPath, "-run", "^TestSyubilAutoTest$"}
	if race {
		args = append(args, "-race")
	}
	args = append(args, pkgDir)

	cmd := exec.CommandContext(ctx, "go", args...)
	cmd.Dir = workDir
	out, err := cmd.CombinedOutput()
	outStr := string(out)

	var failures []Failure
	for _, line := range strings.Split(outStr, "\n") {
		idx := strings.Index(line, "SYUBIL_AUTOTEST_JSON:")
		if idx < 0 {
			continue
		}
		payload := strings.TrimSpace(line[idx+len("SYUBIL_AUTOTEST_JSON:"):])
		var parsed []Failure
		if uerr := json.Unmarshal([]byte(payload), &parsed); uerr == nil {
			failures = append(failures, parsed...)
		}
	}

	if strings.Contains(outStr, "WARNING: DATA RACE") {
		failures = append(failures, Failure{
			Package:  filepath.Base(pkgDir),
			Function: "TestSyubilAutoTest",
			Kind:     FailureDataRace,
			Message:  "Go race detector reported a DATA RACE during synthesized execution",
			Repro:    fmt.Sprintf("go test -race -run TestSyubilAutoTest %s", pkgDir),
		})
	}

	if len(failures) == 0 && err != nil {
		return nil, fmt.Errorf("auto-test execution error: %s", compactErr(outStr, 180))
	}
	return failures, nil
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

func paramCombos(params []string, b behavioral.BoundarySet, maxCases int) [][]string {
	perParam := make([][]string, len(params))
	for i, p := range params {
		perParam[i] = edgeLiterals(p, b)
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

func edgeLiterals(typ string, b behavioral.BoundarySet) []string {
	switch typ {
	case "int":
		out := []string{"0", "-1", "1", "math.MaxInt", "math.MinInt"}
		for _, v := range b.Ints {
			if v != 0 && v != -1 && v != 1 {
				out = append(out, fmt.Sprintf("%d", v))
			}
			if len(out) >= 7 {
				break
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
		return []string{`""`, `" "`, `"a/../b"`, `"\xff\xfe"`}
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

func recvBaseName(e ast.Expr) string {
	switch t := e.(type) {
	case *ast.StarExpr:
		return recvBaseName(t.X)
	case *ast.Ident:
		return t.Name
	case *ast.IndexExpr:
		return recvBaseName(t.X)
	case *ast.IndexListExpr:
		return recvBaseName(t.X)
	default:
		return ""
	}
}

func compactErr(s string, max int) string {
	s = strings.Join(strings.Fields(s), " ")
	if len(s) > max {
		return s[:max] + "..."
	}
	return s
}
