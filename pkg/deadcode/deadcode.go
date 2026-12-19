// SPDX-License-Identifier: Apache-2.0

// Package deadcode implements SYUBIL023, an SMT-powered static prover for:
//   - unreachable if/else branches proved unsatisfiable via pkg/smt
//   - tautological and contradictory guards (e.g., x >= 0 on uint, x > 10 && x < 5)
//   - dead overwritten assignments (dead stores before any read)
//   - unreachable code after unconditional return, panic, break, continue, goto,
//     os.Exit, or log.Fatal*
//
// By default, package-level const build flags (e.g., if debugMode { ... }),
// platform guards (runtime.GOOS / runtime.GOARCH), and explicit literal boolean
// debug stubs (if false { ... }) are ignored to guarantee zero false positives;
// callers can opt into flagging them via Options.
package deadcode

import (
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strconv"
	"strings"

	"github.com/NullPunktsystems/syubil/pkg/report"
)

const (
	// RuleDeadCode flags SMT-proved unreachable branches, tautological/contradictory
	// guards, dead overwritten assignments, and unreachable statements.
	RuleDeadCode = "SYUBIL023"
)

// AllRuleIDs returns all rule IDs implemented by pkg/deadcode in canonical order.
func AllRuleIDs() []string {
	return []string{RuleDeadCode}
}

// Options configures SYUBIL023 dead-code verification.
type Options struct {
	// Enabled maps rule ID -> enabled. If nil, all rules are enabled.
	// If non-nil, rules absent from the map default to true unless explicitly false.
	Enabled map[string]bool
	// Disabled explicitly turns off specific rule IDs (takes precedence over Enabled).
	Disabled map[string]bool

	// IncludeTests analyzes *_test.go files when true (default false).
	IncludeTests bool

	// FlagConstGuards, when true, also flags branches controlled purely by
	// package-level or local const build flags (default false: zero FP on build flags).
	FlagConstGuards bool

	// FlagLiteralBoolGuards, when true, also flags explicit `if false {}` or
	// `if true {}` debug stubs (default false: zero FP on intentional debug stubs).
	FlagLiteralBoolGuards bool
}

// DefaultOptions returns recommended zero-false-positive options for SYUBIL023.
func DefaultOptions() Options {
	return Options{}
}

// RuleEnabled reports whether ruleID should be checked under opts.
func (o Options) RuleEnabled(ruleID string) bool {
	if o.Disabled != nil && o.Disabled[ruleID] {
		return false
	}
	if o.Enabled != nil {
		if v, ok := o.Enabled[ruleID]; ok {
			return v
		}
	}
	return true
}

// CheckSources analyzes in-memory Go source files belonging to pkgName.
func CheckSources(pkgName string, files map[string]string, opts Options) ([]report.Finding, error) {
	fset := token.NewFileSet()
	names := make([]string, 0, len(files))
	for name := range files {
		names = append(names, name)
	}
	sort.Strings(names)

	parsed := make([]*ast.File, 0, len(names))
	for _, name := range names {
		f, err := parser.ParseFile(fset, name, files[name], parser.ParseComments)
		if err != nil {
			return nil, fmt.Errorf("deadcode: parse %s: %w", name, err)
		}
		parsed = append(parsed, f)
	}
	return CheckFiles(fset, pkgName, parsed, opts), nil
}

// CheckDir recursively analyzes all Go files under dir.
func CheckDir(dir string, opts Options) ([]report.Finding, error) {
	pkgDirs := make(map[string][]string)
	err := filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			base := d.Name()
			if base == ".git" || base == "vendor" || base == "node_modules" || base == "testdata" || (strings.HasPrefix(base, ".") && p != dir) {
				return filepath.SkipDir
			}
			return nil
		}
		if strings.HasSuffix(d.Name(), ".go") {
			parent := filepath.Dir(p)
			pkgDirs[parent] = append(pkgDirs[parent], p)
		}
		return nil
	})
	if err != nil {
		return nil, fmt.Errorf("deadcode: walk %s: %w", dir, err)
	}

	dirs := make([]string, 0, len(pkgDirs))
	for d := range pkgDirs {
		dirs = append(dirs, d)
	}
	sort.Strings(dirs)

	var all []report.Finding
	for _, d := range dirs {
		files := pkgDirs[d]
		sort.Strings(files)
		fset := token.NewFileSet()
		var parsed []*ast.File
		pkgName := ""
		for _, fp := range files {
			src, err := os.ReadFile(fp)
			if err != nil {
				return nil, fmt.Errorf("deadcode: read %s: %w", fp, err)
			}
			f, err := parser.ParseFile(fset, fp, src, parser.ParseComments)
			if err != nil {
				continue
			}
			if pkgName == "" {
				pkgName = f.Name.Name
			}
			parsed = append(parsed, f)
		}
		if len(parsed) == 0 {
			continue
		}
		all = append(all, CheckFiles(fset, pkgName, parsed, opts)...)
	}
	sortFindings(all)
	return all, nil
}

// CheckFiles analyzes an already-parsed slice of AST files belonging to one package.
func CheckFiles(fset *token.FileSet, pkgName string, files []*ast.File, opts Options) []report.Finding {
	if !opts.RuleEnabled(RuleDeadCode) {
		return nil
	}

	pkgConsts := collectPackageConsts(files)
	pkgGlobals := collectPackageGlobals(files)

	var out []report.Finding
	for _, f := range files {
		filePos := fset.Position(f.Pos())
		if !opts.IncludeTests && strings.HasSuffix(filePos.Filename, "_test.go") {
			continue
		}
		imports := buildImportMap(f)
		ignoredLines := collectIgnoredLines(fset, f)

		for _, decl := range f.Decls {
			fd, ok := decl.(*ast.FuncDecl)
			if !ok || fd.Body == nil {
				continue
			}
			fnName := formatFuncName(fd)

			p := newFuncProver(fset, pkgName, fnName, fd, imports, pkgConsts, opts)
			p.analyze()
			for _, finding := range p.findings {
				if !ignoredLines[finding.Line] {
					out = append(out, finding)
				}
			}

			ds := analyzeDeadStores(fset, pkgName, fnName, fd, pkgGlobals)
			for _, finding := range ds {
				if !ignoredLines[finding.Line] {
					out = append(out, finding)
				}
			}
		}
	}
	sortFindings(out)
	return dedupeFindings(out)
}

type importMap struct {
	aliasToPath map[string]string
}

func buildImportMap(f *ast.File) importMap {
	im := importMap{
		aliasToPath: make(map[string]string, len(f.Imports)),
	}
	for _, spec := range f.Imports {
		if spec.Path == nil {
			continue
		}
		impPath, err := strconv.Unquote(spec.Path.Value)
		if err != nil {
			continue
		}
		var alias string
		if spec.Name != nil {
			alias = spec.Name.Name
			if alias == "_" || alias == "." {
				continue
			}
		} else {
			alias = defaultPkgName(impPath)
		}
		im.aliasToPath[alias] = impPath
	}
	return im
}

func defaultPkgName(impPath string) string {
	base := path.Base(impPath)
	if len(base) >= 2 && base[0] == 'v' && base[1] >= '0' && base[1] <= '9' {
		parent := path.Dir(impPath)
		if parent != "." && parent != "/" {
			return path.Base(parent)
		}
	}
	return base
}

func (im importMap) matchCall(ce *ast.CallExpr, wantPath, wantFn string) bool {
	sel, ok := ce.Fun.(*ast.SelectorExpr)
	if !ok || sel.Sel == nil || sel.Sel.Name != wantFn {
		return false
	}
	id, ok := sel.X.(*ast.Ident)
	if !ok {
		return false
	}
	return im.aliasToPath[id.Name] == wantPath
}

func (im importMap) isRuntimePlatformSel(e ast.Expr) bool {
	sel, ok := e.(*ast.SelectorExpr)
	if !ok || sel.Sel == nil {
		return false
	}
	if sel.Sel.Name != "GOOS" && sel.Sel.Name != "GOARCH" {
		return false
	}
	id, ok := sel.X.(*ast.Ident)
	if !ok {
		return false
	}
	return im.aliasToPath[id.Name] == "runtime"
}

func collectIgnoredLines(fset *token.FileSet, f *ast.File) map[int]bool {
	ignored := make(map[int]bool)
	for _, cg := range f.Comments {
		for _, c := range cg.List {
			txt := strings.ToLower(c.Text)
			if strings.Contains(txt, "syubil:ignore") || strings.Contains(txt, "nolint") {
				line := fset.Position(c.Pos()).Line
				ignored[line] = true
				ignored[line+1] = true
			}
		}
	}
	return ignored
}

func formatFuncName(fd *ast.FuncDecl) string {
	if fd.Recv != nil && len(fd.Recv.List) > 0 {
		t := fd.Recv.List[0].Type
		if star, ok := t.(*ast.StarExpr); ok {
			t = star.X
		}
		if id, ok := t.(*ast.Ident); ok {
			return fmt.Sprintf("(%s).%s", id.Name, fd.Name.Name)
		}
	}
	return fd.Name.Name
}

func makeFinding(fset *token.FileSet, kind, pkgName, fnName string, pos token.Pos, sev report.Severity, msg, suggestion string) report.Finding {
	p := fset.Position(pos)
	st := report.StatusFailed
	if sev == report.SeverityWarning {
		st = report.StatusWarning
	}
	return report.Finding{
		RuleID:     RuleDeadCode,
		Kind:       kind,
		Status:     st,
		Severity:   sev,
		Package:    pkgName,
		Function:   fnName,
		File:       p.Filename,
		Line:       p.Line,
		Col:        p.Column,
		Message:    msg,
		Suggestion: suggestion,
	}
}

func sortFindings(findings []report.Finding) {
	sort.SliceStable(findings, func(i, j int) bool {
		a, b := findings[i], findings[j]
		if a.File != b.File {
			return a.File < b.File
		}
		if a.Line != b.Line {
			return a.Line < b.Line
		}
		if a.Col != b.Col {
			return a.Col < b.Col
		}
		if a.RuleID != b.RuleID {
			return a.RuleID < b.RuleID
		}
		if a.Kind != b.Kind {
			return a.Kind < b.Kind
		}
		return a.Message < b.Message
	})
}

func dedupeFindings(findings []report.Finding) []report.Finding {
	if len(findings) <= 1 {
		return findings
	}
	out := findings[:0]
	for i, f := range findings {
		if i > 0 {
			prev := out[len(out)-1]
			if prev.File == f.File && prev.Line == f.Line && prev.Col == f.Col && prev.Kind == f.Kind && prev.Message == f.Message {
				continue
			}
		}
		out = append(out, f)
	}
	return out
}
