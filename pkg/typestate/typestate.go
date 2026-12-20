// SPDX-License-Identifier: Apache-2.0

// Package typestate implements SYUBIL038, a universal typestate and protocol
// automaton for Go. It automatically discovers resource/protocol types across
// any user or third-party package and performs path-sensitive checking for
// resource leaks on early returns, double-close/release, use-after-release,
// and unbalanced acquire/release pairs.
package typestate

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
	// RuleTypestate is the canonical Syubil rule ID for universal typestate
	// and protocol automaton verification.
	RuleTypestate = "SYUBIL038"

	kindResourceLeak       = "typestate_resource_leak"
	kindDoubleRelease      = "typestate_double_release"
	kindUseAfterRelease    = "typestate_use_after_release"
	kindUnbalancedProtocol = "typestate_unbalanced_protocol"
)

// AllRuleIDs returns all rule IDs implemented by pkg/typestate.
func AllRuleIDs() []string {
	return []string{RuleTypestate}
}

// PairSpec defines a custom acquire -> release(s) protocol pair.
type PairSpec struct {
	Name     string
	Acquire  string
	Releases []string
}

// Options configures pkg/typestate.
type Options struct {
	Enabled     map[string]bool
	Disabled    map[string]bool
	CustomPairs []PairSpec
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
			return nil, fmt.Errorf("typestate: parse %s: %w", name, err)
		}
		parsed = append(parsed, f)
	}
	return CheckFiles(fset, pkgName, parsed, opts), nil
}

// CheckDir recursively analyzes all non-test Go packages under dir.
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
		return nil, fmt.Errorf("typestate: walk %s: %w", dir, err)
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
			src, rerr := os.ReadFile(fp)
			if rerr != nil {
				return nil, fmt.Errorf("typestate: read %s: %w", fp, rerr)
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
			all = append(all, CheckFiles(fset, pkgName, parsed, opts)...)
		}
	}
	sortFindings(all)
	return all, nil
}

// CheckFiles analyzes parsed AST files belonging to one Go package.
func CheckFiles(fset *token.FileSet, pkgName string, files []*ast.File, opts Options) []report.Finding {
	if len(files) == 0 || !opts.RuleEnabled(RuleTypestate) {
		return nil
	}
	proto := discoverProtocols(files, opts.CustomPairs)

	var findings []report.Finding
	for _, f := range files {
		for _, decl := range f.Decls {
			fn, ok := decl.(*ast.FuncDecl)
			if !ok || fn.Body == nil {
				continue
			}
			findings = append(findings, analyzeFuncTypestate(fset, pkgName, fn, proto)...)
		}
	}
	sortFindings(findings)
	return findings
}

var defaultCleanupMethods = map[string]bool{
	"Close":       true,
	"Release":     true,
	"Free":        true,
	"Stop":        true,
	"Cancel":      true,
	"Shutdown":    true,
	"Unlock":      true,
	"RUnlock":     true,
	"Unsubscribe": true,
	"Rollback":    true,
	"Commit":      true,
	"Dispose":     true,
	"Destroy":     true,
}

var defaultPairedMethods = map[string][]string{
	"Begin":       {"Commit", "Rollback", "End"},
	"BeginTx":     {"Commit", "Rollback"},
	"Acquire":     {"Release"},
	"Open":        {"Close"},
	"Subscribe":   {"Unsubscribe", "Close"},
	"Lock":        {"Unlock"},
	"RLock":       {"RUnlock"},
	"Start":       {"Stop", "Close", "Shutdown"},
}

type protocolCatalog struct {
	// typeCleanups maps a discovered resource type name -> set of cleanup method names.
	typeCleanups map[string]map[string]bool
	// constructors maps a constructor function/method name -> resource type name.
	constructors map[string]string
	// pairedMethods maps an acquire method name -> valid release method names.
	pairedMethods map[string]map[string]bool
	// customAcquirers maps custom acquire call names -> valid release method names.
	customAcquirers map[string]map[string]bool
	// allCleanupNames is the union of default + custom release method names.
	allCleanupNames map[string]bool
}

func discoverProtocols(files []*ast.File, custom []PairSpec) *protocolCatalog {
	pc := &protocolCatalog{
		typeCleanups:    make(map[string]map[string]bool),
		constructors:    make(map[string]string),
		pairedMethods:   make(map[string]map[string]bool),
		customAcquirers: make(map[string]map[string]bool),
		allCleanupNames: make(map[string]bool),
	}
	for m := range defaultCleanupMethods {
		pc.allCleanupNames[m] = true
	}
	for acq, rels := range defaultPairedMethods {
		set := make(map[string]bool, len(rels))
		for _, r := range rels {
			set[r] = true
			pc.allCleanupNames[r] = true
		}
		pc.pairedMethods[acq] = set
	}
	for _, cp := range custom {
		if cp.Acquire == "" || len(cp.Releases) == 0 {
			continue
		}
		set := make(map[string]bool, len(cp.Releases))
		for _, r := range cp.Releases {
			set[r] = true
			pc.allCleanupNames[r] = true
		}
		pc.customAcquirers[cp.Acquire] = set
		pc.pairedMethods[cp.Acquire] = set
	}

	// Pass 1: discover types with cleanup methods.
	for _, f := range files {
		for _, decl := range f.Decls {
			fn, ok := decl.(*ast.FuncDecl)
			if !ok || fn.Recv == nil || len(fn.Recv.List) == 0 || fn.Name == nil {
				continue
			}
			mname := fn.Name.Name
			if !pc.allCleanupNames[mname] {
				continue
			}
			tname := typeBaseName(fn.Recv.List[0].Type)
			if tname == "" {
				continue
			}
			if pc.typeCleanups[tname] == nil {
				pc.typeCleanups[tname] = make(map[string]bool)
			}
			pc.typeCleanups[tname][mname] = true
		}
	}

	// Pass 2: discover constructors returning discovered resource types.
	for _, f := range files {
		for _, decl := range f.Decls {
			fn, ok := decl.(*ast.FuncDecl)
			if !ok || fn.Type == nil || fn.Type.Results == nil || fn.Name == nil {
				continue
			}
			if len(fn.Type.Results.List) == 0 {
				continue
			}
			firstRet := typeBaseName(fn.Type.Results.List[0].Type)
			if firstRet == "" || pc.typeCleanups[firstRet] == nil {
				continue
			}
			if isConstructorName(fn.Name.Name) {
				pc.constructors[fn.Name.Name] = firstRet
			}
		}
	}

	return pc
}

func isConstructorName(name string) bool {
	for _, pref := range []string{"New", "Open", "Dial", "Create", "Acquire", "Begin", "Subscribe", "Connect", "Start"} {
		if strings.HasPrefix(name, pref) {
			return true
		}
	}
	return false
}

func makeFinding(fset *token.FileSet, pkg, fn string, pos token.Pos, kind string, status report.Status, sev report.Severity, msg, sugg string) report.Finding {
	f := report.Finding{
		RuleID:     RuleTypestate,
		Kind:       kind,
		Status:     status,
		Severity:   sev,
		Package:    pkg,
		Function:   fn,
		Message:    msg,
		Suggestion: sugg,
	}
	if fset != nil && pos.IsValid() {
		p := fset.Position(pos)
		f.File = p.Filename
		f.Line = p.Line
		f.Col = p.Column
	}
	return f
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

func funcDisplayName(fn *ast.FuncDecl) string {
	if fn == nil || fn.Name == nil {
		return ""
	}
	if fn.Recv != nil && len(fn.Recv.List) > 0 {
		if rt := typeBaseName(fn.Recv.List[0].Type); rt != "" {
			return rt + "." + fn.Name.Name
		}
	}
	return fn.Name.Name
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
