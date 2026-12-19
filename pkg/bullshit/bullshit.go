// Package bullshit implements high-signal, near-zero-false-positive static
// provers (SYUBIL006-SYUBIL011) catching Go bugs that routinely escape go vet
// and unit tests: resource/goroutine leaks, unsafe slice & backing-array
// aliasing, flaky wall-clock tests, integer-overflow allocations & zip-bombs,
// panic-prone type assertions/nil maps/writable-file closes, and //syubil:no_alloc
// violations.
package bullshit

import (
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/NullPunktsystems/syubil/pkg/report"
)

const (
	RuleResourceLeak   = "SYUBIL006"
	RuleUnsafeAliasing = "SYUBIL007"
	RuleFlakyClockTest = "SYUBIL008"
	RuleAllocOverflow  = "SYUBIL009"
	RulePanicProne     = "SYUBIL010"
	RuleNoAlloc        = "SYUBIL011"
)

// AllRuleIDs returns all rule IDs implemented by pkg/bullshit in canonical order.
func AllRuleIDs() []string {
	return []string{
		RuleResourceLeak,
		RuleUnsafeAliasing,
		RuleFlakyClockTest,
		RuleAllocOverflow,
		RulePanicProne,
		RuleNoAlloc,
	}
}

// Options configures which SYUBIL006..SYUBIL011 rules run.
type Options struct {
	// Enabled maps rule ID -> enabled. If nil, all rules are enabled.
	// If non-nil, rules absent from the map default to true unless explicitly false.
	Enabled map[string]bool
	// Disabled explicitly turns off specific rule IDs (takes precedence over Enabled).
	Disabled map[string]bool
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

// CheckSources analyzes in-memory Go files belonging to pkgName.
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
			return nil, fmt.Errorf("bullshit: parse %s: %w", name, err)
		}
		parsed = append(parsed, f)
	}
	return CheckFiles(fset, pkgName, parsed, opts), nil
}

// CheckDir recursively analyzes all Go files under dir (including *_test.go for SYUBIL008).
func CheckDir(dir string, opts Options) ([]report.Finding, error) {
	pkgDirs := make(map[string][]string)
	err := filepath.WalkDir(dir, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			base := d.Name()
			if base == ".git" || base == "vendor" || base == "node_modules" || base == "testdata" || (strings.HasPrefix(base, ".") && path != dir) {
				return filepath.SkipDir
			}
			return nil
		}
		if strings.HasSuffix(d.Name(), ".go") {
			parent := filepath.Dir(path)
			pkgDirs[parent] = append(pkgDirs[parent], path)
		}
		return nil
	})
	if err != nil {
		return nil, fmt.Errorf("bullshit: walk %s: %w", dir, err)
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
				return nil, fmt.Errorf("bullshit: read %s: %w", fp, err)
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

// CheckFiles analyzes an already-parsed slice of AST files.
func CheckFiles(fset *token.FileSet, pkgName string, files []*ast.File, opts Options) []report.Finding {
	var out []report.Finding
	for _, f := range files {
		filePos := fset.Position(f.Pos())
		isTestFile := strings.HasSuffix(filePos.Filename, "_test.go")

		for _, decl := range f.Decls {
			fd, ok := decl.(*ast.FuncDecl)
			if !ok || fd.Body == nil {
				continue
			}
			fnName := formatFuncName(fd)
			if isTestFile {
				if opts.RuleEnabled(RuleFlakyClockTest) {
					out = append(out, checkFlakyWallClock(fset, pkgName, fnName, fd)...)
				}
				if opts.RuleEnabled(RuleNoAlloc) && hasNoAllocDirective(fd) {
					out = append(out, checkNoAlloc(fset, pkgName, fnName, fd)...)
				}
				continue
			}

			if opts.RuleEnabled(RuleResourceLeak) {
				out = append(out, checkResourceLeaks(fset, pkgName, fnName, fd)...)
			}
			if opts.RuleEnabled(RuleUnsafeAliasing) {
				out = append(out, checkUnsafeAndAliasing(fset, pkgName, fnName, fd)...)
			}
			if opts.RuleEnabled(RuleAllocOverflow) {
				out = append(out, checkAllocAndZipBomb(fset, pkgName, fnName, fd)...)
			}
			if opts.RuleEnabled(RulePanicProne) {
				out = append(out, checkPanicProne(fset, pkgName, fnName, fd)...)
			}
			if opts.RuleEnabled(RuleNoAlloc) && hasNoAllocDirective(fd) {
				out = append(out, checkNoAlloc(fset, pkgName, fnName, fd)...)
			}
		}
	}
	sortFindings(out)
	return out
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

func makeFinding(fset *token.FileSet, ruleID, kind, pkgName, fnName string, pos token.Pos, sev report.Severity, msg, suggestion string) report.Finding {
	p := fset.Position(pos)
	st := report.StatusFailed
	if sev == report.SeverityWarning {
		st = report.StatusWarning
	}
	return report.Finding{
		RuleID:     ruleID,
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

func isSelectorCall(ce *ast.CallExpr, pkg, fn string) bool {
	sel, ok := ce.Fun.(*ast.SelectorExpr)
	if !ok || sel.Sel.Name != fn {
		return false
	}
	id, ok := sel.X.(*ast.Ident)
	return ok && id.Name == pkg
}

func isIdentCall(ce *ast.CallExpr, name string) bool {
	id, ok := ce.Fun.(*ast.Ident)
	return ok && id.Name == name
}

func exprIdentName(e ast.Expr) string {
	if id, ok := e.(*ast.Ident); ok {
		return id.Name
	}
	return ""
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
		if a.RuleID != b.RuleID {
			return a.RuleID < b.RuleID
		}
		return a.Message < b.Message
	})
}
