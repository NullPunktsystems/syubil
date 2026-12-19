// SPDX-License-Identifier: Apache-2.0

// Package racecheck implements SYUBIL025, a static shared-memory data-race and
// unsynchronized goroutine-capture prover for Go. It detects:
//   - unsynchronized reads/writes to shared variables, maps, and slices
//     captured by `go func()` closures (loop-spawned, multi-goroutine, or
//     concurrent parent/child access),
//   - missing sync.Mutex / sync/atomic protection on struct fields mutated
//     across goroutines or accessed inconsistently with a struct's mutex, and
//   - sync.WaitGroup.Add() called inside the spawned goroutine.
package racecheck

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
	// RuleDataRaceProver is the canonical Syubil rule ID for static shared-memory
	// data-race and goroutine-capture proving.
	RuleDataRaceProver = "SYUBIL025"
)

// AllRuleIDs returns all rule IDs implemented by pkg/racecheck in canonical order.
func AllRuleIDs() []string {
	return []string{RuleDataRaceProver}
}

// Options configures which racecheck rules run.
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
			return nil, fmt.Errorf("racecheck: parse %s: %w", name, err)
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
		return nil, fmt.Errorf("racecheck: walk %s: %w", dir, err)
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
				return nil, fmt.Errorf("racecheck: read %s: %w", fp, err)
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
	if !opts.RuleEnabled(RuleDataRaceProver) {
		return nil
	}
	var nonTest []*ast.File
	for _, f := range files {
		if strings.HasSuffix(fset.Position(f.Pos()).Filename, "_test.go") {
			continue
		}
		nonTest = append(nonTest, f)
	}
	if len(nonTest) == 0 {
		return nil
	}

	idx := buildPkgIndex(nonTest)
	var out []report.Finding

	// Pass 1: intraprocedural goroutine-capture, shared-memory, and WaitGroup.Add analysis.
	for _, f := range nonTest {
		imports := buildImportMap(f)
		for _, decl := range f.Decls {
			fd, ok := decl.(*ast.FuncDecl)
			if !ok || fd.Body == nil {
				continue
			}
			out = append(out, analyzeFuncGoroutines(fset, pkgName, fd, imports, idx)...)
		}
	}

	// Pass 2: package-level struct field mutex/atomic consistency and cross-goroutine mutation.
	out = append(out, analyzeStructFieldRaces(fset, pkgName, idx)...)

	out = dedupFindings(out)
	sortFindings(out)
	return out
}

type varKind uint8

const (
	kindUnknown varKind = iota
	kindScalar
	kindMap
	kindSlice
	kindChan
	kindWaitGroup
	kindMutex
	kindAtomic
	kindSyncMap
	kindStruct
	kindFunc
)

type varMeta struct {
	kind       varKind
	structName string
	loopDepth  int // loop depth where declared (0 = function/package scope)
}

type structMeta struct {
	name            string
	hasMutex        bool
	mutexFields     map[string]bool
	fields          map[string]varMeta
	concurrentFuncs map[string]bool // methods invoked via `go s.Method()` or containing `go func()`
}

type methodInfo struct {
	decl     *ast.FuncDecl
	recvName string
	imports  importMap
}

type pkgIndex struct {
	globals map[string]varMeta
	structs map[string]*structMeta
	methods map[string][]*methodInfo
}

func buildPkgIndex(files []*ast.File) *pkgIndex {
	idx := &pkgIndex{
		globals: make(map[string]varMeta),
		structs: make(map[string]*structMeta),
		methods: make(map[string][]*methodInfo),
	}

	// First pass: collect struct declarations and package-level globals.
	for _, f := range files {
		im := buildImportMap(f)
		for _, decl := range f.Decls {
			gd, ok := decl.(*ast.GenDecl)
			if !ok {
				continue
			}
			switch gd.Tok {
			case token.TYPE:
				for _, spec := range gd.Specs {
					ts, ok := spec.(*ast.TypeSpec)
					if !ok {
						continue
					}
					st, ok := ts.Type.(*ast.StructType)
					if !ok {
						continue
					}
					sm := &structMeta{
						name:            ts.Name.Name,
						mutexFields:     make(map[string]bool),
						fields:          make(map[string]varMeta),
						concurrentFuncs: make(map[string]bool),
					}
					if st.Fields != nil {
						for _, field := range st.Fields.List {
							meta := classifyTypeExpr(field.Type, im)
							if len(field.Names) == 0 {
								// Embedded field (e.g. sync.Mutex).
								embName := embeddedFieldName(field.Type)
								if embName != "" {
									sm.fields[embName] = meta
									if meta.kind == kindMutex {
										sm.hasMutex = true
										sm.mutexFields[embName] = true
									}
								}
								continue
							}
							for _, name := range field.Names {
								sm.fields[name.Name] = meta
								if meta.kind == kindMutex {
									sm.hasMutex = true
									sm.mutexFields[name.Name] = true
								}
							}
						}
					}
					idx.structs[ts.Name.Name] = sm
				}
			case token.VAR:
				for _, spec := range gd.Specs {
					vs, ok := spec.(*ast.ValueSpec)
					if !ok {
						continue
					}
					var typeMeta varMeta
					if vs.Type != nil {
						typeMeta = classifyTypeExpr(vs.Type, im)
					}
					for i, name := range vs.Names {
						if name.Name == "_" {
							continue
						}
						meta := typeMeta
						if meta.kind == kindUnknown && i < len(vs.Values) {
							meta = inferExprMeta(vs.Values[i], im, nil)
						}
						idx.globals[name.Name] = meta
					}
				}
			}
		}
	}

	// Second pass: collect methods on each struct.
	for _, f := range files {
		im := buildImportMap(f)
		for _, decl := range f.Decls {
			fd, ok := decl.(*ast.FuncDecl)
			if !ok || fd.Body == nil || fd.Recv == nil || len(fd.Recv.List) == 0 {
				continue
			}
			recvType := receiverTypeName(fd.Recv.List[0].Type)
			if recvType == "" {
				continue
			}
			recvName := ""
			if len(fd.Recv.List[0].Names) > 0 {
				recvName = fd.Recv.List[0].Names[0].Name
			}
			idx.methods[recvType] = append(idx.methods[recvType], &methodInfo{
				decl:     fd,
				recvName: recvName,
				imports:  im,
			})
		}
	}
	return idx
}

func embeddedFieldName(e ast.Expr) string {
	if star, ok := e.(*ast.StarExpr); ok {
		e = star.X
	}
	switch t := e.(type) {
	case *ast.Ident:
		return t.Name
	case *ast.SelectorExpr:
		if t.Sel != nil {
			return t.Sel.Name
		}
	}
	return ""
}

func receiverTypeName(e ast.Expr) string {
	if star, ok := e.(*ast.StarExpr); ok {
		e = star.X
	}
	if idx, ok := e.(*ast.IndexExpr); ok {
		e = idx.X
	}
	if idxList, ok := e.(*ast.IndexListExpr); ok {
		e = idxList.X
	}
	if id, ok := e.(*ast.Ident); ok {
		return id.Name
	}
	return ""
}

func classifyTypeExpr(e ast.Expr, im importMap) varMeta {
	if e == nil {
		return varMeta{}
	}
	if star, ok := e.(*ast.StarExpr); ok {
		return classifyTypeExpr(star.X, im)
	}
	switch t := e.(type) {
	case *ast.MapType:
		return varMeta{kind: kindMap}
	case *ast.ArrayType:
		if t.Len == nil {
			return varMeta{kind: kindSlice}
		}
		return varMeta{kind: kindScalar}
	case *ast.ChanType:
		return varMeta{kind: kindChan}
	case *ast.FuncType:
		return varMeta{kind: kindFunc}
	case *ast.SelectorExpr:
		pkgIdent, ok := t.X.(*ast.Ident)
		if !ok || t.Sel == nil {
			return varMeta{}
		}
		pkgPath := im.aliasToPath[pkgIdent.Name]
		selName := t.Sel.Name
		switch {
		case pkgPath == "sync" && selName == "WaitGroup":
			return varMeta{kind: kindWaitGroup}
		case pkgPath == "sync" && (selName == "Mutex" || selName == "RWMutex"):
			return varMeta{kind: kindMutex}
		case pkgPath == "sync" && selName == "Map":
			return varMeta{kind: kindSyncMap}
		case pkgPath == "sync/atomic":
			return varMeta{kind: kindAtomic}
		}
		return varMeta{}
	case *ast.IndexExpr:
		// Generic types like atomic.Pointer[T].
		return classifyTypeExpr(t.X, im)
	case *ast.Ident:
		switch t.Name {
		case "bool", "string",
			"int", "int8", "int16", "int32", "int64",
			"uint", "uint8", "uint16", "uint32", "uint64", "uintptr",
			"float32", "float64", "complex64", "complex128", "byte", "rune", "error", "any":
			return varMeta{kind: kindScalar}
		default:
			return varMeta{kind: kindStruct, structName: t.Name}
		}
	}
	return varMeta{}
}

func inferExprMeta(e ast.Expr, im importMap, scope map[string]varMeta) varMeta {
	if e == nil {
		return varMeta{}
	}
	switch v := e.(type) {
	case *ast.UnaryExpr:
		if v.Op == token.AND {
			return inferExprMeta(v.X, im, scope)
		}
	case *ast.CompositeLit:
		return classifyTypeExpr(v.Type, im)
	case *ast.CallExpr:
		if id, ok := v.Fun.(*ast.Ident); ok {
			switch id.Name {
			case "make":
				if len(v.Args) > 0 {
					return classifyTypeExpr(v.Args[0], im)
				}
			case "new":
				if len(v.Args) > 0 {
					return classifyTypeExpr(v.Args[0], im)
				}
			}
		}
	case *ast.FuncLit:
		return varMeta{kind: kindFunc}
	case *ast.BasicLit:
		return varMeta{kind: kindScalar}
	case *ast.Ident:
		if scope != nil {
			if m, ok := scope[v.Name]; ok {
				return m
			}
		}
	}
	return varMeta{}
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

func (im importMap) isAtomicCall(ce *ast.CallExpr) bool {
	sel, ok := ce.Fun.(*ast.SelectorExpr)
	if !ok || sel.Sel == nil {
		return false
	}
	id, ok := sel.X.(*ast.Ident)
	if !ok {
		return false
	}
	return im.aliasToPath[id.Name] == "sync/atomic"
}

func formatFuncName(fd *ast.FuncDecl) string {
	if fd.Recv != nil && len(fd.Recv.List) > 0 {
		t := receiverTypeName(fd.Recv.List[0].Type)
		if t != "" {
			return fmt.Sprintf("(%s).%s", t, fd.Name.Name)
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
		RuleID:     RuleDataRaceProver,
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

func dedupFindings(in []report.Finding) []report.Finding {
	if len(in) <= 1 {
		return in
	}
	type key struct {
		file, kind, msg string
		line, col       int
	}
	seen := make(map[key]bool, len(in))
	out := make([]report.Finding, 0, len(in))
	for _, f := range in {
		k := key{file: f.File, line: f.Line, col: f.Col, kind: f.Kind, msg: f.Message}
		if seen[k] {
			continue
		}
		seen[k] = true
		out = append(out, f)
	}
	return out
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
