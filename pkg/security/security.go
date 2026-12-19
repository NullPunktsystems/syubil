// Package security implements high-signal, low-false-positive static security
// provers (SYUBIL012-SYUBIL016) grounded on Go AST, import resolution, and
// intraprocedural dataflow: path traversal & symlink TOCTOU, command/SQL/HTML
// injection, weak crypto & timing leaks, HTTP DoS traps, and hardcoded secrets.
package security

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
	"github.com/NullPunktsystems/syubil/pkg/taint"
)

const (
	RulePathTraversal   = "SYUBIL012"
	RuleInjection       = "SYUBIL013"
	RuleWeakCrypto      = "SYUBIL014"
	RuleHTTPDoS         = "SYUBIL015"
	RuleHardcodedSecret = "SYUBIL016"
)

// AllRuleIDs returns all rule IDs implemented by pkg/security in canonical order.
func AllRuleIDs() []string {
	return []string{
		RulePathTraversal,
		RuleInjection,
		RuleWeakCrypto,
		RuleHTTPDoS,
		RuleHardcodedSecret,
	}
}

// Options configures which SYUBIL012..SYUBIL016 rules run.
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
			return nil, fmt.Errorf("security: parse %s: %w", name, err)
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
		return nil, fmt.Errorf("security: walk %s: %w", dir, err)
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
				return nil, fmt.Errorf("security: read %s: %w", fp, err)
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
		if strings.HasSuffix(filePos.Filename, "_test.go") {
			continue
		}
		imports := buildImportMap(f)

		if opts.RuleEnabled(RuleHardcodedSecret) {
			out = append(out, checkHardcodedSecrets(fset, pkgName, f)...)
		}

		// File-level declarations (package-level var/const) for HTTP DoS & TLS config.
		if opts.RuleEnabled(RuleHTTPDoS) {
			out = append(out, checkFileLevelHTTPDoS(fset, pkgName, f, imports)...)
		}
		if opts.RuleEnabled(RuleWeakCrypto) {
			out = append(out, checkFileLevelWeakCrypto(fset, pkgName, f, imports)...)
		}

		for _, decl := range f.Decls {
			fd, ok := decl.(*ast.FuncDecl)
			if !ok || fd.Body == nil {
				continue
			}
			fnName := formatFuncName(fd)
			if opts.RuleEnabled(RulePathTraversal) {
				out = append(out, checkPathTraversalAndTOCTOU(fset, pkgName, fnName, fd, imports)...)
			}
			if opts.RuleEnabled(RuleInjection) {
				out = append(out, checkInjections(fset, pkgName, fnName, fd, imports)...)
			}
			if opts.RuleEnabled(RuleWeakCrypto) {
				out = append(out, checkWeakCryptoAndTiming(fset, pkgName, fnName, fd, imports)...)
			}
			if opts.RuleEnabled(RuleHTTPDoS) {
				out = append(out, checkHTTPDoS(fset, pkgName, fnName, fd, imports)...)
			}
		}
	}
	// Inter-procedural callgraph taint analysis for SYUBIL012 (path traversal)
	// and SYUBIL013 (command, SQL, and HTML injection).
	if opts.RuleEnabled(RulePathTraversal) || opts.RuleEnabled(RuleInjection) {
		seen := make(map[string]bool, len(out))
		for _, f := range out {
			seen[fmt.Sprintf("%s:%d:%s:%s", f.File, f.Line, f.RuleID, f.Kind)] = true
		}
		taintRes := taint.AnalyzeFiles(fset, pkgName, files)
		for _, flow := range taintRes.Flows {
			if !opts.RuleEnabled(flow.RuleID) {
				continue
			}
			f := flow.ToFinding()
			k := fmt.Sprintf("%s:%d:%s:%s", f.File, f.Line, f.RuleID, f.Kind)
			if seen[k] {
				continue
			}
			seen[k] = true
			out = append(out, f)
		}
	}

	sortFindings(out)
	return out
}

// importMap maps local package identifier -> canonical import path.
type importMap struct {
	aliasToPath map[string]string
	hasPath     map[string]bool
}

func buildImportMap(f *ast.File) importMap {
	im := importMap{
		aliasToPath: make(map[string]string, len(f.Imports)),
		hasPath:     make(map[string]bool, len(f.Imports)),
	}
	for _, spec := range f.Imports {
		if spec.Path == nil {
			continue
		}
		impPath, err := strconv.Unquote(spec.Path.Value)
		if err != nil {
			continue
		}
		im.hasPath[impPath] = true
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

func (im importMap) matchSelector(sel *ast.SelectorExpr, wantPath, wantName string) bool {
	if sel == nil || sel.Sel == nil || sel.Sel.Name != wantName {
		return false
	}
	id, ok := sel.X.(*ast.Ident)
	if !ok {
		return false
	}
	return im.aliasToPath[id.Name] == wantPath
}

func (im importMap) matchCall(ce *ast.CallExpr, wantPath, wantFn string) bool {
	sel, ok := ce.Fun.(*ast.SelectorExpr)
	if !ok {
		return false
	}
	return im.matchSelector(sel, wantPath, wantFn)
}

func (im importMap) pkgPathOf(x ast.Expr) string {
	id, ok := x.(*ast.Ident)
	if !ok {
		return ""
	}
	return im.aliasToPath[id.Name]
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

func exprIdentName(e ast.Expr) string {
	if id, ok := e.(*ast.Ident); ok {
		return id.Name
	}
	return ""
}

func isStringLit(e ast.Expr) (string, bool) {
	bl, ok := e.(*ast.BasicLit)
	if !ok || bl.Kind != token.STRING {
		return "", false
	}
	s, err := strconv.Unquote(bl.Value)
	if err != nil {
		return "", false
	}
	return s, true
}

// isConstStringExpr reports whether e is a compile-time constant string literal
// or concatenation of string literals.
func isConstStringExpr(e ast.Expr) bool {
	switch x := e.(type) {
	case *ast.BasicLit:
		return x.Kind == token.STRING
	case *ast.ParenExpr:
		return isConstStringExpr(x.X)
	case *ast.BinaryExpr:
		return x.Op == token.ADD && isConstStringExpr(x.X) && isConstStringExpr(x.Y)
	}
	return false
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
