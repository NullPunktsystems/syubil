// SPDX-License-Identifier: Apache-2.0

// Package nilflow implements SYUBIL033, a nil-interface trap and nil-dereference
// panic prover for Go. It detects:
//   - Go's typed-nil interface trap (returning a concrete nil pointer variable
//     or (*T)(nil) in an interface/error-returning function),
//   - dereferencing a pointer (x.Field, x.Method(), *x, x[i]) after an
//     `if x == nil { ... }` check whose body neither terminates nor reassigns x,
//   - writing to an uninitialized nil map (`var m map[K]V; m[k] = v`), and
//   - passing nil as a context.Context argument.
package nilflow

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

	"github.com/NullPunktsystems/syubil/pkg/infer"
	"github.com/NullPunktsystems/syubil/pkg/report"
)

const (
	// RuleNilFlow is the canonical Syubil rule ID for typed-nil interface traps,
	// nil dereferences after incomplete nil checks, nil map writes, and nil contexts.
	RuleNilFlow = "SYUBIL033"
)

// AllRuleIDs returns all rule IDs implemented by pkg/nilflow in canonical order.
func AllRuleIDs() []string {
	return []string{RuleNilFlow}
}

// Options configures which nilflow rules run.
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
			return nil, fmt.Errorf("nilflow: parse %s: %w", name, err)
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
		return nil, fmt.Errorf("nilflow: walk %s: %w", dir, err)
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
				return nil, fmt.Errorf("nilflow: read %s: %w", fp, err)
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
	if !opts.RuleEnabled(RuleNilFlow) {
		return nil
	}
	pkgInfo := collectPkgInfo(files)
	var out []report.Finding
	var nonTestFiles []*ast.File
	for _, f := range files {
		filePos := fset.Position(f.Pos())
		if strings.HasSuffix(filePos.Filename, "_test.go") {
			continue
		}
		nonTestFiles = append(nonTestFiles, f)
		imports := buildImportMap(f)
		out = append(out, checkFileNilFlow(fset, pkgName, f, imports, pkgInfo)...)
	}

	// Wire zero-annotation bottom-up interprocedural nil summaries into SYUBIL033.
	if len(nonTestFiles) > 0 {
		table := infer.InferPackageSummaries(fset, pkgName, nonTestFiles)
		seenLine := make(map[string]bool, len(out))
		for _, f := range out {
			seenLine[fmt.Sprintf("%s:%d", f.File, f.Line)] = true
		}
		for _, h := range infer.CheckCallGraphHazards(fset, pkgName, nonTestFiles, table) {
			if h.Kind != infer.HazardNilDeref {
				continue
			}
			key := fmt.Sprintf("%s:%d", h.File, h.Line)
			if seenLine[key] {
				continue
			}
			seenLine[key] = true
			st := report.StatusFailed
			if h.Severity == report.SeverityWarning {
				st = report.StatusWarning
			}
			out = append(out, report.Finding{
				RuleID:     RuleNilFlow,
				Kind:       "nilflow_inferred_nil_deref",
				Status:     st,
				Severity:   h.Severity,
				Package:    h.Package,
				Function:   h.Function,
				File:       h.File,
				Line:       h.Line,
				Col:        h.Col,
				Message:    h.Message,
				Suggestion: h.Suggestion,
			})
		}
	}

	sortFindings(out)
	return out
}

type importMap struct {
	aliasToPath map[string]string
}

func buildImportMap(f *ast.File) importMap {
	im := importMap{aliasToPath: make(map[string]string, len(f.Imports))}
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

func makeFinding(fset *token.FileSet, kind, pkgName, fnName string, pos token.Pos, sev report.Severity, msg, suggestion string) report.Finding {
	p := fset.Position(pos)
	st := report.StatusFailed
	if sev == report.SeverityWarning {
		st = report.StatusWarning
	}
	return report.Finding{
		RuleID:     RuleNilFlow,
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
		if a.Kind != b.Kind {
			return a.Kind < b.Kind
		}
		return a.Message < b.Message
	})
}
