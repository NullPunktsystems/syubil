// SPDX-License-Identifier: Apache-2.0

// Package deviance implements SYUBIL036, an Engler-style statistical
// deviant-behavior and consistency miner for Go. It infers implicit
// codebase beliefs without hardcoded project rules by mining:
//   - deviant lock protection on struct fields across methods,
//   - deviant error/nil return checking across call sites, and
//   - deviant paired-call and precondition-guard consistency.
package deviance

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
	// RuleDeviance is the canonical Syubil rule ID for statistical outlier
	// and deviant-behavior mining.
	RuleDeviance = "SYUBIL036"

	kindLockProtection  = "deviance_lock_protection"
	kindUncheckedError  = "deviance_unchecked_error"
	kindUncheckedNil    = "deviance_unchecked_nil"
	kindMissingPairCall = "deviance_missing_pair_call"
	kindMissingGuard    = "deviance_missing_guard"

	defaultMinSamples    = 3
	defaultMinConfidence = 0.80
)

// AllRuleIDs returns all rule IDs implemented by pkg/deviance.
func AllRuleIDs() []string {
	return []string{RuleDeviance}
}

// Options configures statistical thresholds and filtering for pkg/deviance.
type Options struct {
	Enabled       map[string]bool
	Disabled      map[string]bool
	MinSamples    int
	MinConfidence float64
	IgnoreSymbols []string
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

func (o Options) minSamples() int {
	if o.MinSamples > 0 {
		return o.MinSamples
	}
	return defaultMinSamples
}

func (o Options) minConfidence() float64 {
	if o.MinConfidence > 0 && o.MinConfidence <= 1.0 {
		return o.MinConfidence
	}
	return defaultMinConfidence
}

func (o Options) isIgnored(sym string) bool {
	if len(o.IgnoreSymbols) == 0 || sym == "" {
		return false
	}
	for _, pat := range o.IgnoreSymbols {
		if pat == "" {
			continue
		}
		if sym == pat || strings.HasPrefix(sym, pat) || strings.HasSuffix(sym, "."+pat) {
			return true
		}
	}
	return false
}

// PackageInput bundles parsed AST files for a single Go package.
type PackageInput struct {
	Fset    *token.FileSet
	PkgName string
	Files   []*ast.File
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
			return nil, fmt.Errorf("deviance: parse %s: %w", name, err)
		}
		parsed = append(parsed, f)
	}
	return CheckFiles(fset, pkgName, parsed, opts), nil
}

// CheckDir recursively analyzes all non-test Go packages under dir as a workspace.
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
		if strings.HasSuffix(d.Name(), ".go") && !strings.HasSuffix(d.Name(), "_test.go") {
			parent := filepath.Dir(p)
			pkgDirs[parent] = append(pkgDirs[parent], p)
		}
		return nil
	})
	if err != nil {
		return nil, fmt.Errorf("deviance: walk %s: %w", dir, err)
	}

	dirs := make([]string, 0, len(pkgDirs))
	for d := range pkgDirs {
		dirs = append(dirs, d)
	}
	sort.Strings(dirs)

	pkgs := make([]PackageInput, 0, len(dirs))
	for _, d := range dirs {
		files := pkgDirs[d]
		sort.Strings(files)
		fset := token.NewFileSet()
		var parsed []*ast.File
		pkgName := ""
		for _, fp := range files {
			src, rerr := os.ReadFile(fp)
			if rerr != nil {
				return nil, fmt.Errorf("deviance: read %s: %w", fp, rerr)
			}
			af, perr := parser.ParseFile(fset, fp, src, parser.ParseComments)
			if perr != nil {
				continue
			}
			if pkgName == "" && af.Name != nil {
				pkgName = af.Name.Name
			}
			parsed = append(parsed, af)
		}
		if len(parsed) > 0 {
			pkgs = append(pkgs, PackageInput{
				Fset:    fset,
				PkgName: pkgName,
				Files:   parsed,
			})
		}
	}
	return CheckPackages(pkgs, opts), nil
}

// CheckFiles analyzes a single package's parsed AST files.
func CheckFiles(fset *token.FileSet, pkgName string, files []*ast.File, opts Options) []report.Finding {
	if len(files) == 0 || !opts.RuleEnabled(RuleDeviance) {
		return nil
	}
	return CheckPackages([]PackageInput{{
		Fset:    fset,
		PkgName: pkgName,
		Files:   files,
	}}, opts)
}

// CheckPackages mines statistical beliefs across one or more packages and flags
// low-frequency outliers that deviate from established codebase invariants.
func CheckPackages(pkgs []PackageInput, opts Options) []report.Finding {
	if len(pkgs) == 0 || !opts.RuleEnabled(RuleDeviance) {
		return nil
	}
	var findings []report.Finding
	findings = append(findings, mineLockProtection(pkgs, opts)...)
	findings = append(findings, mineReturnChecks(pkgs, opts)...)
	findings = append(findings, minePairedCallsAndGuards(pkgs, opts)...)
	findings = append(findings, mineArgumentSwaps(pkgs, opts)...)

	sortFindings(findings)
	return findings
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

type siteLoc struct {
	pkg  string
	fn   string
	file string
	line int
	col  int
}

func locFromPos(fset *token.FileSet, pkg, fn string, pos token.Pos) siteLoc {
	if fset == nil || !pos.IsValid() {
		return siteLoc{pkg: pkg, fn: fn}
	}
	p := fset.Position(pos)
	return siteLoc{
		pkg:  pkg,
		fn:   fn,
		file: p.Filename,
		line: p.Line,
		col:  p.Column,
	}
}

func funcDisplayName(fn *ast.FuncDecl) string {
	if fn == nil || fn.Name == nil {
		return ""
	}
	recv := recvTypeName(fn)
	if recv != "" {
		return recv + "." + fn.Name.Name
	}
	return fn.Name.Name
}

func recvTypeName(fn *ast.FuncDecl) string {
	if fn == nil || fn.Recv == nil || len(fn.Recv.List) == 0 {
		return ""
	}
	return typeBaseName(fn.Recv.List[0].Type)
}

func recvVarName(fn *ast.FuncDecl) string {
	if fn == nil || fn.Recv == nil || len(fn.Recv.List) == 0 {
		return ""
	}
	if len(fn.Recv.List[0].Names) == 0 {
		return ""
	}
	return fn.Recv.List[0].Names[0].Name
}

func typeBaseName(expr ast.Expr) string {
	switch t := expr.(type) {
	case *ast.StarExpr:
		return typeBaseName(t.X)
	case *ast.Ident:
		return t.Name
	case *ast.IndexExpr:
		return typeBaseName(t.X)
	case *ast.IndexListExpr:
		return typeBaseName(t.X)
	case *ast.SelectorExpr:
		return t.Sel.Name
	default:
		return ""
	}
}

func exprKey(expr ast.Expr) string {
	switch e := expr.(type) {
	case *ast.Ident:
		return e.Name
	case *ast.SelectorExpr:
		base := exprKey(e.X)
		if base == "" {
			return e.Sel.Name
		}
		return base + "." + e.Sel.Name
	case *ast.ParenExpr:
		return exprKey(e.X)
	default:
		return ""
	}
}
