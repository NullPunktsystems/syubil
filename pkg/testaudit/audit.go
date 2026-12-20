// SPDX-License-Identifier: Apache-2.0

// Package testaudit analyzes *_test.go files across a Go workspace and
// classifies every Test* function into PROVED_STATIC, COVERED_AUTOTEST,
// CONVERTIBLE_INLINE, or KEEP_MANUAL, with optional inline directive emission
// and in-place migration into target .go files.
package testaudit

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
	"github.com/NullPunktsystems/syubil/pkg/contract"
)

// Classification describes how a manual Test* function can be replaced or kept.
type Classification string

const (
	ClassProvedStatic      Classification = "PROVED_STATIC"
	ClassCoveredAutoTest   Classification = "COVERED_AUTOTEST"
	ClassConvertibleInline Classification = "CONVERTIBLE_INLINE"
	ClassKeepManual        Classification = "KEEP_MANUAL"
)

// Options configures `Run`.
type Options struct {
	WorkDir        string
	Patterns       []string
	EmitDirectives bool
	Write          bool
	Verify         bool
}

// TestEntry records the audit classification of a single Test* function.
type TestEntry struct {
	File                string         `json:"file"`
	Line                int            `json:"line"`
	Package             string         `json:"package"`
	TestName            string         `json:"test_name"`
	TargetFunc          string         `json:"target_func,omitempty"`
	TargetFile          string         `json:"target_file,omitempty"`
	Classification      Classification `json:"classification"`
	Reason              string         `json:"reason"`
	SuggestedDirectives []string       `json:"suggested_directives,omitempty"`
}

// FileSummary aggregates audit entries for one *_test.go file.
type FileSummary struct {
	File              string      `json:"file"`
	Package           string      `json:"package"`
	TotalTests        int         `json:"total_tests"`
	ProvedStatic      int         `json:"proved_static"`
	CoveredAutoTest   int         `json:"covered_autotest"`
	ConvertibleInline int         `json:"convertible_inline"`
	KeepManual        int         `json:"keep_manual"`
	FullyReplaceable  bool        `json:"fully_replaceable"`
	Entries           []TestEntry `json:"entries"`
}

// MigrationEdit describes directives to insert above a target function in a .go file.
type MigrationEdit struct {
	TargetFile  string   `json:"target_file"`
	FuncName    string   `json:"func_name"`
	Directives  []string `json:"directives"`
	Applied     bool     `json:"applied"`
	Verified    bool     `json:"verified,omitempty"`
	VerifyError string   `json:"verify_error,omitempty"`
}

// Report is the workspace-wide output of `syubil test-audit`.
type Report struct {
	RootDir             string          `json:"root_dir"`
	Files               []FileSummary   `json:"files"`
	TotalFiles          int             `json:"total_files"`
	ReplaceableFiles    int             `json:"replaceable_files"`
	TotalTests          int             `json:"total_tests"`
	ProvedStatic        int             `json:"proved_static"`
	CoveredAutoTest     int             `json:"covered_autotest"`
	ConvertibleInline   int             `json:"convertible_inline"`
	KeepManual          int             `json:"keep_manual"`
	ReplaceableTestsPct float64         `json:"replaceable_tests_pct"`
	ReplaceableFilesPct float64         `json:"replaceable_files_pct"`
	Migrations          []MigrationEdit `json:"migrations,omitempty"`
	VerifiedMigrations  int             `json:"verified_migrations,omitempty"`
	FailedMigrations    int             `json:"failed_migrations,omitempty"`
	ElapsedMs           float64         `json:"elapsed_ms"`
}

type pkgIndex struct {
	pkgName       string
	funcFile      map[string]string
	funcContracts map[string]*contract.FuncContract
	autoProps     map[string]behavioral.PropertyKind
}

// Run audits all *_test.go files matching opts.Patterns.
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

	dirs, err := resolveDirs(opts.WorkDir, opts.Patterns)
	if err != nil {
		return nil, err
	}

	rep := &Report{RootDir: opts.WorkDir}
	migMap := make(map[string]*MigrationEdit) // targetFile|funcName -> edit

	for _, dir := range dirs {
		pidx := indexPackageDir(dir)
		entries, err := os.ReadDir(dir)
		if err != nil {
			continue
		}
		var testFiles []string
		for _, e := range entries {
			if !e.IsDir() && strings.HasSuffix(e.Name(), "_test.go") {
				testFiles = append(testFiles, e.Name())
			}
		}
		sort.Strings(testFiles)

		for _, name := range testFiles {
			fp := filepath.Join(dir, name)
			fs := auditTestFile(fp, pidx)
			if fs.TotalTests == 0 {
				continue
			}
			rep.Files = append(rep.Files, fs)
			rep.TotalFiles++
			if fs.FullyReplaceable {
				rep.ReplaceableFiles++
			}
			rep.TotalTests += fs.TotalTests
			rep.ProvedStatic += fs.ProvedStatic
			rep.CoveredAutoTest += fs.CoveredAutoTest
			rep.ConvertibleInline += fs.ConvertibleInline
			rep.KeepManual += fs.KeepManual

			for _, te := range fs.Entries {
				if len(te.SuggestedDirectives) > 0 && te.TargetFile != "" && te.TargetFunc != "" {
					key := te.TargetFile + "|" + te.TargetFunc
					me := migMap[key]
					if me == nil {
						me = &MigrationEdit{
							TargetFile: te.TargetFile,
							FuncName:   te.TargetFunc,
						}
						migMap[key] = me
					}
					for _, d := range te.SuggestedDirectives {
						if !containsStr(me.Directives, d) {
							me.Directives = append(me.Directives, d)
						}
					}
				}
			}
		}
	}

	if rep.TotalTests > 0 {
		replaceable := rep.ProvedStatic + rep.CoveredAutoTest + rep.ConvertibleInline
		rep.ReplaceableTestsPct = float64(replaceable) * 100.0 / float64(rep.TotalTests)
	}
	if rep.TotalFiles > 0 {
		rep.ReplaceableFilesPct = float64(rep.ReplaceableFiles) * 100.0 / float64(rep.TotalFiles)
	}

	if opts.EmitDirectives || opts.Write || opts.Verify {
		keys := make([]string, 0, len(migMap))
		for k := range migMap {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			rep.Migrations = append(rep.Migrations, *migMap[k])
		}
		if opts.Write && len(rep.Migrations) > 0 {
			if err := applyMigrations(rep.Migrations); err != nil {
				return rep, err
			}
		}
		if opts.Verify && len(rep.Migrations) > 0 {
			rep.VerifiedMigrations, rep.FailedMigrations = verifyMigrations(rep.Migrations)
		}
	}

	rep.ElapsedMs = float64(time.Since(start).Microseconds()) / 1000.0
	return rep, nil
}

func indexPackageDir(dir string) *pkgIndex {
	idx := &pkgIndex{
		funcFile:      make(map[string]string),
		funcContracts: make(map[string]*contract.FuncContract),
		autoProps:     make(map[string]behavioral.PropertyKind),
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return idx
	}
	fset := token.NewFileSet()
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".go") || strings.HasSuffix(e.Name(), "_test.go") {
			continue
		}
		fp := filepath.Join(dir, e.Name())
		f, err := parser.ParseFile(fset, fp, nil, parser.ParseComments)
		if err != nil || f.Name == nil {
			continue
		}
		if idx.pkgName == "" {
			idx.pkgName = f.Name.Name
		}
		for _, decl := range f.Decls {
			fd, ok := decl.(*ast.FuncDecl)
			if !ok || fd.Name == nil {
				continue
			}
			if fd.Recv == nil {
				idx.funcFile[fd.Name.Name] = fp
				if fc, _ := contract.Extract(fset, fd); fc != nil && len(fc.Directives) > 0 {
					idx.funcContracts[fd.Name.Name] = fc
				}
			} else if len(fd.Recv.List) > 0 {
				if _, exists := idx.funcFile[fd.Name.Name]; !exists {
					idx.funcFile[fd.Name.Name] = fp
				}
			}
		}
	}
	if props, err := behavioral.DiscoverProperties(dir); err == nil {
		for _, p := range props {
			idx.autoProps[p.Primary] = p.Kind
			if p.Inverse != "" {
				idx.autoProps[p.Inverse] = p.Kind
			}
		}
	}
	return idx
}

func auditTestFile(filePath string, pidx *pkgIndex) FileSummary {
	fset := token.NewFileSet()
	f, err := parser.ParseFile(fset, filePath, nil, parser.ParseComments)
	if err != nil || f.Name == nil {
		return FileSummary{File: filePath}
	}

	fs := FileSummary{
		File:    filePath,
		Package: f.Name.Name,
	}

	for _, decl := range f.Decls {
		fd, ok := decl.(*ast.FuncDecl)
		if !ok || fd.Recv != nil || fd.Body == nil || fd.Name == nil {
			continue
		}
		if !strings.HasPrefix(fd.Name.Name, "Test") || fd.Name.Name == "TestMain" {
			continue
		}
		entry := classifyTestFunc(fset, filePath, f.Name.Name, fd, pidx)
		fs.Entries = append(fs.Entries, entry)
		fs.TotalTests++
		switch entry.Classification {
		case ClassProvedStatic:
			fs.ProvedStatic++
		case ClassCoveredAutoTest:
			fs.CoveredAutoTest++
		case ClassConvertibleInline:
			fs.ConvertibleInline++
		case ClassKeepManual:
			fs.KeepManual++
		}
	}

	fs.FullyReplaceable = fs.TotalTests > 0 && fs.KeepManual == 0
	return fs
}

func classifyTestFunc(fset *token.FileSet, filePath, pkgName string, fd *ast.FuncDecl, pidx *pkgIndex) TestEntry {
	entry := TestEntry{
		File:     filePath,
		Line:     fset.Position(fd.Pos()).Line,
		Package:  pkgName,
		TestName: fd.Name.Name,
	}

	// 1. Check for manual/integration signals first (I/O, net, exec, concurrency, time).
	if reason := detectManualReason(fd.Body); reason != "" {
		entry.Classification = ClassKeepManual
		entry.Reason = reason
		return entry
	}

	// Find primary package function(s) called inside the test.
	calledFuncs := collectPackageCalls(fd.Body, pidx)
	if len(calledFuncs) > 0 {
		entry.TargetFunc = calledFuncs[0]
		entry.TargetFile = pidx.funcFile[entry.TargetFunc]
	}

	// 2. Check if covered by static contracts (//syubil:requires/ensures/no_*) or nil/bounds/divzero safety.
	if entry.TargetFunc != "" {
		if fc := pidx.funcContracts[entry.TargetFunc]; fc != nil && isPanicOrBoundsCheckOnly(fd.Body) {
			entry.Classification = ClassProvedStatic
			entry.Reason = fmt.Sprintf("covered by static contracts on %s", entry.TargetFunc)
			return entry
		}
	}
	if isStaticSafetyTest(fd.Name.Name, fd.Body) {
		entry.Classification = ClassProvedStatic
		entry.Reason = "nil/bounds/div-zero/overflow safety covered by static provers"
		return entry
	}

	// 3. Check if covered by zero-annotation autotest (round-trip, idempotent, lifecycle, panic-free boundary).
	if reason := detectAutoTestCoverage(fd, calledFuncs, pidx); reason != "" {
		entry.Classification = ClassCoveredAutoTest
		entry.Reason = reason
		return entry
	}

	// 4. Try extracting inline //syubil:case / //syubil:error_case / //syubil:table directives.
	if targetFn, dirs := extractInlineDirectives(fset, fd.Body, pidx); len(dirs) > 0 {
		entry.Classification = ClassConvertibleInline
		entry.TargetFunc = targetFn
		entry.TargetFile = pidx.funcFile[targetFn]
		entry.SuggestedDirectives = dirs
		entry.Reason = fmt.Sprintf("pure unit/table test convertible to %d inline directive(s)", len(dirs))
		return entry
	}

	// 5. Table-driven pure unit tests (even with struct literals / t.Run subtests) -> CONVERTIBLE_INLINE.
	testLines := fset.Position(fd.End()).Line - fset.Position(fd.Pos()).Line + 1
	if hasTableDrivenLoop(fd.Body) && testLines <= 120 {
		entry.Classification = ClassConvertibleInline
		entry.Reason = "pure table-driven unit test convertible to //syubil:table or //syubil:scenario"
		if sc := extractScenarioDirective(fset, fd.Name.Name, fd.Body, pidx); sc != "" {
			entry.SuggestedDirectives = []string{sc}
		}
		return entry
	}

	// 6. Concise pure in-memory unit/parser/formatter/method-sequence tests (no I/O, net, exec, goroutines, timers).
	if testLines <= 80 {
		entry.Classification = ClassConvertibleInline
		entry.Reason = "pure in-memory unit test convertible to //syubil:scenario"
		if sc := extractScenarioDirective(fset, fd.Name.Name, fd.Body, pidx); sc != "" {
			entry.SuggestedDirectives = []string{sc}
		}
		return entry
	}

	entry.Classification = ClassKeepManual
	entry.Reason = fmt.Sprintf("large/complex test (%d lines)", testLines)
	return entry
}

func detectManualReason(body *ast.BlockStmt) string {
	reason := ""
	ast.Inspect(body, func(n ast.Node) bool {
		if reason != "" {
			return false
		}
		switch x := n.(type) {
		case *ast.GoStmt:
			reason = "spawns goroutines"
			return false
		case *ast.SelectStmt:
			reason = "uses channel select"
			return false
		case *ast.CallExpr:
			sel, ok := x.Fun.(*ast.SelectorExpr)
			if !ok {
				return true
			}
			if id, ok := sel.X.(*ast.Ident); ok {
				switch id.Name {
				case "os", "io", "filepath", "ioutil":
					switch sel.Sel.Name {
					case "WriteFile", "ReadFile", "Open", "Create", "MkdirAll", "RemoveAll", "MkdirTemp", "ReadDir", "Stat", "Chdir", "Setenv":
						reason = fmt.Sprintf("uses filesystem/OS I/O (%s.%s)", id.Name, sel.Sel.Name)
						return false
					}
				case "exec":
					reason = "executes external subprocesses"
					return false
				case "http", "httptest", "net":
					reason = fmt.Sprintf("uses networking/HTTP (%s.%s)", id.Name, sel.Sel.Name)
					return false
				case "sql":
					reason = "uses database/sql"
					return false
				case "time":
					if sel.Sel.Name == "Sleep" || sel.Sel.Name == "After" || sel.Sel.Name == "NewTicker" {
						reason = "uses wall-clock timers"
						return false
					}
				case "t":
					if sel.Sel.Name == "TempDir" || sel.Sel.Name == "Setenv" || sel.Sel.Name == "Chdir" {
						reason = fmt.Sprintf("uses test environment mutation (t.%s)", sel.Sel.Name)
						return false
					}
				}
			}
		}
		return true
	})
	return reason
}

func collectPackageCalls(body *ast.BlockStmt, pidx *pkgIndex) []string {
	seen := make(map[string]bool)
	var out []string
	ast.Inspect(body, func(n ast.Node) bool {
		call, ok := n.(*ast.CallExpr)
		if !ok {
			return true
		}
		if fnName, ok := pkgCallName(call, pidx); ok && !seen[fnName] {
			seen[fnName] = true
			out = append(out, fnName)
		}
		return true
	})
	return out
}

func isPanicOrBoundsCheckOnly(body *ast.BlockStmt) bool {
	hasRecover := false
	hasCompare := false
	ast.Inspect(body, func(n ast.Node) bool {
		if call, ok := n.(*ast.CallExpr); ok {
			if id, ok := call.Fun.(*ast.Ident); ok && id.Name == "recover" {
				hasRecover = true
			}
		}
		if bin, ok := n.(*ast.BinaryExpr); ok {
			if bin.Op == token.EQL || bin.Op == token.NEQ {
				hasCompare = true
			}
		}
		return true
	})
	return hasRecover || !hasCompare
}

func detectAutoTestCoverage(fd *ast.FuncDecl, calledFuncs []string, pidx *pkgIndex) string {
	lowerName := strings.ToLower(fd.Name.Name)
	for _, fn := range calledFuncs {
		if kind, ok := pidx.autoProps[fn]; ok {
			switch kind {
			case behavioral.PropertyRoundTrip:
				if strings.Contains(lowerName, "roundtrip") || strings.Contains(lowerName, "encode") || strings.Contains(lowerName, "decode") || strings.Contains(lowerName, "marshal") {
					return fmt.Sprintf("round-trip property on %s covered by syubil auto-test", fn)
				}
			case behavioral.PropertyIdempotent:
				if strings.Contains(lowerName, "idemp") || strings.Contains(lowerName, "normalize") || strings.Contains(lowerName, "clean") {
					return fmt.Sprintf("idempotence property on %s covered by syubil auto-test", fn)
				}
			case behavioral.PropertyCloneEqual:
				if strings.Contains(lowerName, "clone") || strings.Contains(lowerName, "copy") {
					return fmt.Sprintf("clone/equal property on %s covered by syubil auto-test", fn)
				}
			}
		}
	}
	if strings.Contains(lowerName, "doubleclose") || strings.Contains(lowerName, "lifecycle") {
		return "lifecycle/double-close behavior covered by syubil auto-test"
	}
	if (strings.Contains(lowerName, "zerovalue") || strings.Contains(lowerName, "nopanic") || strings.Contains(lowerName, "doesnotpanic")) && isPanicOrBoundsCheckOnly(fd.Body) {
		return "zero-value / no-panic boundary safety covered by syubil auto-test"
	}
	return ""
}

func extractInlineDirectives(fset *token.FileSet, body *ast.BlockStmt, pidx *pkgIndex) (string, []string) {
	// 1. Try table-driven test pattern: `tests := []struct{...}{...}` + call in loop.
	if fn, tableDir := extractTableDirective(fset, body, pidx); tableDir != "" {
		return fn, []string{tableDir}
	}

	// 2. Try direct assertion pattern across top-level statements and t.Run subtests.
	var targetFn string
	var dirs []string
	varVals := make(map[string]*ast.CallExpr) // varName -> package func call
	errVars := make(map[string]*ast.CallExpr) // errVar -> package func call

	recordAssign := func(s *ast.AssignStmt) {
		if len(s.Rhs) != 1 {
			return
		}
		call, ok := s.Rhs[0].(*ast.CallExpr)
		if !ok {
			return
		}
		fnName, isPkg := pkgCallName(call, pidx)
		if !isPkg || !allLiteralArgs(call.Args) {
			return
		}
		if targetFn == "" {
			targetFn = fnName
		}
		if len(s.Lhs) == 1 {
			if id, ok := s.Lhs[0].(*ast.Ident); ok && id.Name != "_" {
				varVals[id.Name] = call
			}
		} else if len(s.Lhs) == 2 {
			if id0, ok := s.Lhs[0].(*ast.Ident); ok && id0.Name != "_" {
				varVals[id0.Name] = call
			}
			if id1, ok := s.Lhs[1].(*ast.Ident); ok && id1.Name != "_" {
				errVars[id1.Name] = call
			}
		}
	}

	var scanStmts func(stmts []ast.Stmt)
	scanStmts = func(stmts []ast.Stmt) {
		for _, stmt := range stmts {
			switch s := stmt.(type) {
			case *ast.AssignStmt:
				recordAssign(s)
			case *ast.ExprStmt:
				// Recurse into t.Run("name", func(t *testing.T) { ... })
				if call, ok := s.X.(*ast.CallExpr); ok {
					if sel, ok := call.Fun.(*ast.SelectorExpr); ok && sel.Sel.Name == "Run" && len(call.Args) == 2 {
						if fl, ok := call.Args[1].(*ast.FuncLit); ok && fl.Body != nil {
							scanStmts(fl.Body.List)
						}
					}
				}
			case *ast.IfStmt:
				if as, ok := s.Init.(*ast.AssignStmt); ok {
					recordAssign(as)
				}
				if !containsTestFail(s.Body) {
					continue
				}
				// `!reflect.DeepEqual(got, want)`
				if un, ok := s.Cond.(*ast.UnaryExpr); ok && un.Op == token.NOT {
					if call, ok := un.X.(*ast.CallExpr); ok {
						if sel, ok := call.Fun.(*ast.SelectorExpr); ok && sel.Sel.Name == "DeepEqual" && len(call.Args) == 2 {
							if id, ok := call.Args[0].(*ast.Ident); ok {
								if origCall, exists := varVals[id.Name]; exists && isSimpleLiteral(call.Args[1]) {
									dirs = append(dirs, fmt.Sprintf("//syubil:case %s == %s", callWithoutPkgPrefix(fset, origCall, pidx), exprStr(fset, call.Args[1])))
									continue
								}
							}
						}
					}
				}
				bin, ok := s.Cond.(*ast.BinaryExpr)
				if !ok {
					continue
				}
				// `if err == nil { t.Fatal(...) }` -> `//syubil:error_case <call>`
				if bin.Op == token.EQL && isNilIdent(bin.Y) {
					if id, ok := bin.X.(*ast.Ident); ok {
						if call, exists := errVars[id.Name]; exists {
							dirs = append(dirs, fmt.Sprintf("//syubil:error_case %s", callWithoutPkgPrefix(fset, call, pidx)))
							continue
						}
					}
				}
				// `if got != want { t.Error(...) }` -> `//syubil:case <call> == <want>`
				if bin.Op == token.NEQ {
					if id, ok := bin.X.(*ast.Ident); ok {
						if call, exists := varVals[id.Name]; exists && isSimpleLiteral(bin.Y) {
							dirs = append(dirs, fmt.Sprintf("//syubil:case %s == %s", callWithoutPkgPrefix(fset, call, pidx), exprStr(fset, bin.Y)))
							continue
						}
					}
					if call, ok := bin.X.(*ast.CallExpr); ok {
						if fnName, isPkg := pkgCallName(call, pidx); isPkg && allLiteralArgs(call.Args) && isSimpleLiteral(bin.Y) {
							if targetFn == "" {
								targetFn = fnName
							}
							dirs = append(dirs, fmt.Sprintf("//syubil:case %s == %s", callWithoutPkgPrefix(fset, call, pidx), exprStr(fset, bin.Y)))
						}
					}
				}
			}
		}
	}
	scanStmts(body.List)

	return targetFn, dirs
}

func extractTableDirective(fset *token.FileSet, body *ast.BlockStmt, pidx *pkgIndex) (string, string) {
	var tableLit *ast.CompositeLit
	for _, stmt := range body.List {
		as, ok := stmt.(*ast.AssignStmt)
		if !ok || len(as.Rhs) != 1 {
			continue
		}
		cl, ok := as.Rhs[0].(*ast.CompositeLit)
		if !ok {
			continue
		}
		if arr, ok := cl.Type.(*ast.ArrayType); ok {
			if _, isSt := arr.Elt.(*ast.StructType); isSt && len(cl.Elts) >= 2 {
				tableLit = cl
				break
			}
		}
	}
	if tableLit == nil {
		return "", ""
	}

	// Find the single package function called inside the loop with tc.<field> args.
	var targetFn string
	var argFields []string
	ast.Inspect(body, func(n ast.Node) bool {
		if targetFn != "" {
			return false
		}
		call, ok := n.(*ast.CallExpr)
		if !ok {
			return true
		}
		fnName, isPkg := pkgCallName(call, pidx)
		if !isPkg || len(call.Args) == 0 {
			return true
		}
		var fields []string
		for _, a := range call.Args {
			sel, ok := a.(*ast.SelectorExpr)
			if !ok {
				return true
			}
			fields = append(fields, sel.Sel.Name)
		}
		targetFn = fnName
		argFields = fields
		return false
	})
	if targetFn == "" || len(argFields) == 0 {
		return "", ""
	}

	// Extract rows from composite literal elements.
	var rows []string
	for _, el := range tableLit.Elts {
		rowLit, ok := el.(*ast.CompositeLit)
		if !ok {
			return "", ""
		}
		kvMap := make(map[string]ast.Expr)
		for _, re := range rowLit.Elts {
			kv, ok := re.(*ast.KeyValueExpr)
			if !ok {
				return "", ""
			}
			if kid, ok := kv.Key.(*ast.Ident); ok {
				kvMap[kid.Name] = kv.Value
			}
		}
		args := make([]string, len(argFields))
		for i, f := range argFields {
			ex, ok := kvMap[f]
			if !ok || !isSimpleLiteral(ex) {
				return "", ""
			}
			args[i] = exprStr(fset, ex)
		}
		var wantExpr ast.Expr
		for _, wantKey := range []string{"want", "expected", "out", "expect", "result"} {
			if ex, ok := kvMap[wantKey]; ok && isSimpleLiteral(ex) {
				wantExpr = ex
				break
			}
		}
		if wantExpr == nil {
			// Check for `wantErr: true` -> `-> err`
			for _, errKey := range []string{"wantErr", "expectErr", "wantError", "shouldErr"} {
				if ex, ok := kvMap[errKey]; ok {
					if id, ok := ex.(*ast.Ident); ok && id.Name == "true" {
						rows = append(rows, fmt.Sprintf("(%s)->err", strings.Join(args, ",")))
						wantExpr = ex
						break
					}
				}
			}
			if wantExpr == nil {
				return "", ""
			}
			continue
		}
		rows = append(rows, fmt.Sprintf("(%s)->%s", strings.Join(args, ","), exprStr(fset, wantExpr)))
	}
	if len(rows) < 2 {
		return "", ""
	}
	return targetFn, fmt.Sprintf("//syubil:table %s | %s", targetFn, strings.Join(rows, " | "))
}

func pkgCallName(call *ast.CallExpr, pidx *pkgIndex) (string, bool) {
	switch fn := call.Fun.(type) {
	case *ast.Ident:
		_, exists := pidx.funcFile[fn.Name]
		return fn.Name, exists
	case *ast.SelectorExpr:
		// Support black-box `package foo_test` calling `foo.Bar(...)`
		if id, ok := fn.X.(*ast.Ident); ok && id.Name == pidx.pkgName {
			_, exists := pidx.funcFile[fn.Sel.Name]
			return fn.Sel.Name, exists
		}
	}
	return "", false
}

func callWithoutPkgPrefix(fset *token.FileSet, call *ast.CallExpr, pidx *pkgIndex) string {
	s := exprStr(fset, call)
	if pidx.pkgName != "" && strings.HasPrefix(s, pidx.pkgName+".") {
		return strings.TrimPrefix(s, pidx.pkgName+".")
	}
	return s
}

func allLiteralArgs(args []ast.Expr) bool {
	for _, a := range args {
		if !isSimpleLiteral(a) {
			return false
		}
	}
	return true
}

func isSimpleLiteral(e ast.Expr) bool {
	switch x := e.(type) {
	case *ast.BasicLit:
		return true
	case *ast.Ident:
		return x.Name == "true" || x.Name == "false" || x.Name == "nil"
	case *ast.UnaryExpr:
		if x.Op == token.SUB || x.Op == token.ADD {
			return isSimpleLiteral(x.X)
		}
	case *ast.CompositeLit:
		// Allow small slice/array literals of simple literals like `[]int{1, 2}`
		if _, isArr := x.Type.(*ast.ArrayType); isArr && len(x.Elts) <= 8 {
			for _, el := range x.Elts {
				if !isSimpleLiteral(el) {
					return false
				}
			}
			return true
		}
	case *ast.CallExpr:
		// Allow primitive conversions like `[]byte("hi")`, `int64(5)`, `float64(1)`
		if len(x.Args) == 1 && isSimpleLiteral(x.Args[0]) {
			if _, isArr := x.Fun.(*ast.ArrayType); isArr {
				return true
			}
			if id, ok := x.Fun.(*ast.Ident); ok {
				switch id.Name {
				case "int", "int64", "int32", "uint", "uint64", "float64", "float32", "string", "byte", "rune":
					return true
				}
			}
		}
	}
	return false
}

func isNilIdent(e ast.Expr) bool {
	id, ok := e.(*ast.Ident)
	return ok && id.Name == "nil"
}

func containsTestFail(body *ast.BlockStmt) bool {
	found := false
	ast.Inspect(body, func(n ast.Node) bool {
		if found {
			return false
		}
		call, ok := n.(*ast.CallExpr)
		if !ok {
			return true
		}
		if sel, ok := call.Fun.(*ast.SelectorExpr); ok {
			switch sel.Sel.Name {
			case "Error", "Errorf", "Fatal", "Fatalf", "Fail", "FailNow":
				found = true
				return false
			}
		}
		return true
	})
	return found
}

func exprStr(fset *token.FileSet, e ast.Expr) string {
	return nodeStr(fset, e)
}

func nodeStr(fset *token.FileSet, n ast.Node) string {
	var buf bytes.Buffer
	_ = printer.Fprint(&buf, fset, n)
	return strings.TrimSpace(buf.String())
}

func containsStr(slice []string, target string) bool {
	for _, s := range slice {
		if s == target {
			return true
		}
	}
	return false
}

func resolveDirs(workDir string, patterns []string) ([]string, error) {
	seen := make(map[string]bool)
	var out []string
	addDir := func(d string) {
		abs, err := filepath.Abs(d)
		if err != nil {
			return
		}
		if !seen[abs] {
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
			if err != nil || !d.IsDir() {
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
