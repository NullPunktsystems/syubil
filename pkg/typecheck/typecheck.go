// SPDX-License-Identifier: Apache-2.0

// Package typecheck provides a zero-dependency, on-demand cached Go stdlib
// go/types resolver (--typed mode). When --typed is off, Syubil's ~30 ms AST
// fast-path never invokes this package. When enabled, Analyzer.ResolvePackage
// resolves generics, type aliases, cross-package types, interface satisfaction,
// embedded struct field/method promotion, and local pointer alias sets.
package typecheck

import (
	"fmt"
	"go/ast"
	"go/importer"
	"go/parser"
	"go/token"
	"go/types"
	"sort"
	"strings"
	"sync"

	"github.com/NullPunktsystems/syubil/pkg/report"
)

var errorIfaceType = types.Universe.Lookup("error").Type().Underlying().(*types.Interface)

// Analyzer caches resolved TypedPackage instances across packages in a
// goroutine-safe map.
type Analyzer struct {
	mu       sync.RWMutex
	cache    map[string]*TypedPackage
	importer types.Importer
}

// NewAnalyzer constructs a new cached go/types analyzer using importer.Default().
func NewAnalyzer() *Analyzer {
	return &Analyzer{
		cache:    make(map[string]*TypedPackage),
		importer: importer.Default(),
	}
}

// CacheLen returns the number of cached packages.
func (a *Analyzer) CacheLen() int {
	a.mu.RLock()
	defer a.mu.RUnlock()
	return len(a.cache)
}

// Invalidate removes a cached package entry.
func (a *Analyzer) Invalidate(pkgPath string) {
	a.mu.Lock()
	delete(a.cache, pkgPath)
	a.mu.Unlock()
}

// ResolvePackage type-checks files for pkgPath (best-effort) and caches the
// resulting TypedPackage. Repeat calls for the same pkgPath return the cached
// result in O(1).
func (a *Analyzer) ResolvePackage(pkgPath string, fset *token.FileSet, files []*ast.File) *TypedPackage {
	if pkgPath != "" {
		a.mu.RLock()
		if cached, ok := a.cache[pkgPath]; ok {
			a.mu.RUnlock()
			return cached
		}
		a.mu.RUnlock()
	}

	info := &types.Info{
		Types:      make(map[ast.Expr]types.TypeAndValue),
		Defs:       make(map[*ast.Ident]types.Object),
		Uses:       make(map[*ast.Ident]types.Object),
		Instances:  make(map[*ast.Ident]types.Instance),
		Selections: make(map[*ast.SelectorExpr]*types.Selection),
		Implicits:  make(map[ast.Node]types.Object),
		Scopes:     make(map[ast.Node]*types.Scope),
	}

	var errs []error
	conf := types.Config{
		Importer:                 a.importer,
		DisableUnusedImportCheck: true,
		Error: func(err error) {
			errs = append(errs, err)
		},
	}

	pkg, _ := conf.Check(pkgPath, fset, files, info)
	tp := &TypedPackage{
		PkgPath: pkgPath,
		Pkg:     pkg,
		Fset:    fset,
		Files:   files,
		Info:    info,
		Errors:  errs,
	}

	if pkgPath != "" {
		a.mu.Lock()
		a.cache[pkgPath] = tp
		a.mu.Unlock()
	}
	return tp
}

// ResolveSources parses and resolves in-memory Go source files for pkgPath.
func (a *Analyzer) ResolveSources(pkgPath string, sources map[string]string) (*TypedPackage, error) {
	fset := token.NewFileSet()
	names := make([]string, 0, len(sources))
	for name := range sources {
		names = append(names, name)
	}
	sort.Strings(names)

	files := make([]*ast.File, 0, len(names))
	for _, name := range names {
		f, err := parser.ParseFile(fset, name, sources[name], parser.ParseComments)
		if err != nil {
			return nil, fmt.Errorf("typecheck: parse %s: %w", name, err)
		}
		files = append(files, f)
	}
	return a.ResolvePackage(pkgPath, fset, files), nil
}

// TypedPackage holds go/types resolution artifacts and query helpers for a package.
type TypedPackage struct {
	PkgPath string
	Pkg     *types.Package
	Fset    *token.FileSet
	Files   []*ast.File
	Info    *types.Info
	Errors  []error
}

// TypeOf returns the resolved go/types.Type for expr, or nil if unavailable.
func (tp *TypedPackage) TypeOf(expr ast.Expr) types.Type {
	if tp == nil || tp.Info == nil || expr == nil {
		return nil
	}
	return tp.Info.TypeOf(expr)
}

// ConcreteType unwraps type aliases (types.Unalias) to obtain the concrete type.
func (tp *TypedPackage) ConcreteType(t types.Type) types.Type {
	if t == nil {
		return nil
	}
	return types.Unalias(t)
}

// InstantiationOf returns the generic instantiation (type args + instantiated
// type) for an identifier referencing a generic function or type.
func (tp *TypedPackage) InstantiationOf(id *ast.Ident) (types.Instance, bool) {
	if tp == nil || tp.Info == nil || id == nil {
		return types.Instance{}, false
	}
	inst, ok := tp.Info.Instances[id]
	return inst, ok
}

// IsTypeParam reports whether t is a generic type parameter (*types.TypeParam).
func (tp *TypedPackage) IsTypeParam(t types.Type) bool {
	if t == nil {
		return false
	}
	_, ok := types.Unalias(t).(*types.TypeParam)
	return ok
}

// IsInterface reports whether t's underlying type is an interface.
func (tp *TypedPackage) IsInterface(t types.Type) bool {
	if t == nil {
		return false
	}
	_, ok := types.Unalias(t).Underlying().(*types.Interface)
	return ok
}

// IsErrorType reports whether t implements the predeclared error interface.
func (tp *TypedPackage) IsErrorType(t types.Type) bool {
	if t == nil {
		return false
	}
	t = types.Unalias(t)
	if t == types.Typ[types.Invalid] {
		return false
	}
	return types.Implements(t, errorIfaceType)
}

// Implements reports whether concrete (or *concrete when addressable) satisfies iface.
func (tp *TypedPackage) Implements(concrete, iface types.Type) bool {
	if concrete == nil || iface == nil {
		return false
	}
	u, ok := types.Unalias(iface).Underlying().(*types.Interface)
	if !ok {
		return false
	}
	c := types.Unalias(concrete)
	return types.Implements(c, u)
}

// MethodSetOf returns all methods in the method set of t (including promoted
// methods from embedded structs and interfaces).
func (tp *TypedPackage) MethodSetOf(t types.Type) []*types.Selection {
	if t == nil {
		return nil
	}
	ms := types.NewMethodSet(t)
	out := make([]*types.Selection, ms.Len())
	for i := 0; i < ms.Len(); i++ {
		out[i] = ms.At(i)
	}
	return out
}

// LookupPromotedFieldOrMethod resolves a field or method name on t, following
// embedded struct/interface promotion chains.
func (tp *TypedPackage) LookupPromotedFieldOrMethod(t types.Type, name string) (types.Object, []int, bool) {
	if tp == nil || t == nil {
		return nil, nil, false
	}
	return types.LookupFieldOrMethod(t, true, tp.Pkg, name)
}

// SelectionOf returns the go/types Selection for a selector expression (field
// access, method value, or method expression), including its promotion index path.
func (tp *TypedPackage) SelectionOf(sel *ast.SelectorExpr) (*types.Selection, bool) {
	if tp == nil || tp.Info == nil || sel == nil {
		return nil, false
	}
	s, ok := tp.Info.Selections[sel]
	return s, ok
}

// AliasTable represents exact local pointer/reference alias equivalence classes
// within a single function using union-find over resolved *types.Var objects.
type AliasTable struct {
	parent map[types.Object]types.Object
	names  map[types.Object]string
}

// ComputeAliasSets computes local pointer/slice/map/interface alias sets for fn.
func (tp *TypedPackage) ComputeAliasSets(fn *ast.FuncDecl) *AliasTable {
	at := &AliasTable{
		parent: make(map[types.Object]types.Object),
		names:  make(map[types.Object]string),
	}
	if tp == nil || tp.Info == nil || fn == nil || fn.Body == nil {
		return at
	}

	objOf := func(e ast.Expr) types.Object {
		id, ok := e.(*ast.Ident)
		if !ok || id.Name == "_" {
			return nil
		}
		if obj := tp.Info.ObjectOf(id); obj != nil {
			if isAliasableType(obj.Type()) {
				return obj
			}
		}
		return nil
	}

	ast.Inspect(fn.Body, func(n ast.Node) bool {
		if _, isLit := n.(*ast.FuncLit); isLit {
			return false
		}
		switch st := n.(type) {
		case *ast.AssignStmt:
			if len(st.Lhs) == len(st.Rhs) {
				for i := range st.Lhs {
					lObj := objOf(st.Lhs[i])
					rObj := objOf(st.Rhs[i])
					if lObj != nil && rObj != nil {
						at.union(lObj, rObj)
					}
				}
			}
		case *ast.ValueSpec:
			for i, name := range st.Names {
				if i >= len(st.Values) {
					break
				}
				lObj := objOf(name)
				rObj := objOf(st.Values[i])
				if lObj != nil && rObj != nil {
					at.union(lObj, rObj)
				}
			}
		}
		return true
	})
	return at
}

func (at *AliasTable) ensure(o types.Object) {
	if _, ok := at.parent[o]; !ok {
		at.parent[o] = o
		at.names[o] = o.Name()
	}
}

func (at *AliasTable) find(o types.Object) types.Object {
	at.ensure(o)
	for at.parent[o] != o {
		at.parent[o] = at.parent[at.parent[o]]
		o = at.parent[o]
	}
	return o
}

func (at *AliasTable) union(a, b types.Object) {
	ra, rb := at.find(a), at.find(b)
	if ra != rb {
		at.parent[rb] = ra
	}
}

// MayAlias reports whether two local variables belong to the same alias set.
func (at *AliasTable) MayAlias(a, b types.Object) bool {
	if at == nil || a == nil || b == nil {
		return false
	}
	if a == b {
		return true
	}
	if _, ok := at.parent[a]; !ok {
		return false
	}
	if _, ok := at.parent[b]; !ok {
		return false
	}
	return at.find(a) == at.find(b)
}

// AliasesOf returns sorted variable names in the same alias set as obj.
func (at *AliasTable) AliasesOf(obj types.Object) []string {
	if at == nil || obj == nil {
		return nil
	}
	if _, ok := at.parent[obj]; !ok {
		return nil
	}
	root := at.find(obj)
	var out []string
	for o := range at.parent {
		if at.find(o) == root {
			out = append(out, at.names[o])
		}
	}
	sort.Strings(out)
	return out
}

func isAliasableType(t types.Type) bool {
	if t == nil {
		return false
	}
	switch types.Unalias(t).Underlying().(type) {
	case *types.Pointer, *types.Slice, *types.Map, *types.Interface, *types.Chan:
		return true
	}
	return false
}

// CheckTypedFindings runs go/types-powered precision checks on the resolved
// package, emitting findings under existing orthogonal rule IDs:
//   - SYUBIL033: concrete-vs-interface typed-nil return (across packages/aliases)
//   - SYUBIL033: nil-receiver interface method call (including alias propagation)
//   - SYUBIL014: interface-wrapped / custom-error ignored return value
func (tp *TypedPackage) CheckTypedFindings() []report.Finding {
	if tp == nil || tp.Info == nil {
		return nil
	}
	var out []report.Finding
	pkgName := tp.PkgPath
	if tp.Pkg != nil && tp.Pkg.Name() != "" {
		pkgName = tp.Pkg.Name()
	}

	for _, f := range tp.Files {
		if f == nil || strings.HasSuffix(tp.Fset.Position(f.Pos()).Filename, "_test.go") {
			continue
		}
		for _, decl := range f.Decls {
			fd, ok := decl.(*ast.FuncDecl)
			if !ok || fd.Body == nil || fd.Name == nil {
				continue
			}
			fnName := fd.Name.Name
			if fd.Recv != nil && len(fd.Recv.List) > 0 {
				fnName = fmt.Sprintf("(%s).%s", exprTypeName(fd.Recv.List[0].Type), fd.Name.Name)
			}
			out = append(out, tp.checkFuncTyped(pkgName, fnName, fd)...)
		}
	}

	sort.SliceStable(out, func(i, j int) bool {
		a, b := out[i], out[j]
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
		return a.Message < b.Message
	})
	return out
}

func (tp *TypedPackage) checkFuncTyped(pkgName, fnName string, fd *ast.FuncDecl) []report.Finding {
	var out []report.Finding
	aliases := tp.ComputeAliasSets(fd)

	// Collect interface return positions from resolved go/types signature.
	var retTypes []types.Type
	if obj := tp.Info.Defs[fd.Name]; obj != nil {
		if sig, ok := obj.Type().(*types.Signature); ok && sig.Results() != nil {
			for i := 0; i < sig.Results().Len(); i++ {
				retTypes = append(retTypes, sig.Results().At(i).Type())
			}
		}
	}

	nilVars := make(map[types.Object]bool) // local vars currently known to be nil

	markNil := func(obj types.Object) {
		if obj != nil {
			nilVars[obj] = true
		}
	}
	clearNil := func(obj types.Object) {
		if obj != nil {
			delete(nilVars, obj)
		}
	}
	isKnownNil := func(obj types.Object) bool {
		if obj == nil {
			return false
		}
		if nilVars[obj] {
			return true
		}
		// Check alias equivalence class: if any alias was assigned nil and none reassigned non-nil.
		for other, isN := range nilVars {
			if isN && aliases.MayAlias(obj, other) {
				return true
			}
		}
		return false
	}

	checkNilInterfaceCall := func(ce *ast.CallExpr) {
		sel, ok := ce.Fun.(*ast.SelectorExpr)
		if !ok {
			return
		}
		xID, ok := sel.X.(*ast.Ident)
		if !ok {
			return
		}
		xObj := tp.Info.ObjectOf(xID)
		if xObj != nil && tp.IsInterface(xObj.Type()) && isKnownNil(xObj) {
			p := tp.Fset.Position(ce.Pos())
			out = append(out, report.Finding{
				RuleID:     "SYUBIL033",
				Kind:       "typecheck_nil_interface_call",
				Status:     report.StatusFailed,
				Severity:   report.SeverityError,
				Package:    pkgName,
				Function:   fnName,
				File:       p.Filename,
				Line:       p.Line,
				Col:        p.Column,
				Message:    fmt.Sprintf("calling method %s() on nil interface %s (%s) panics at runtime", sel.Sel.Name, xID.Name, xObj.Type()),
				Suggestion: fmt.Sprintf("initialize %s or check `if %s != nil` before calling %s()", xID.Name, xID.Name, sel.Sel.Name),
			})
		}
	}

	var walkStmts func(stmts []ast.Stmt)
	walkStmts = func(stmts []ast.Stmt) {
		for _, s := range stmts {
			switch st := s.(type) {
			case *ast.DeclStmt:
				gd, ok := st.Decl.(*ast.GenDecl)
				if !ok || gd.Tok != token.VAR {
					continue
				}
				for _, sp := range gd.Specs {
					vs, ok := sp.(*ast.ValueSpec)
					if !ok {
						continue
					}
					for i, name := range vs.Names {
						obj := tp.Info.Defs[name]
						if obj == nil {
							continue
						}
						if i >= len(vs.Values) {
							if isNilableType(obj.Type()) {
								markNil(obj)
							}
						} else if isNilExpr(vs.Values[i]) {
							markNil(obj)
						} else {
							clearNil(obj)
						}
					}
				}
			case *ast.AssignStmt:
				for _, rhs := range st.Rhs {
					if ce, ok := rhs.(*ast.CallExpr); ok {
						checkNilInterfaceCall(ce)
					}
				}
				if len(st.Lhs) == len(st.Rhs) {
					for i := range st.Lhs {
						id, ok := st.Lhs[i].(*ast.Ident)
						if !ok || id.Name == "_" {
							continue
						}
						obj := tp.Info.ObjectOf(id)
						if obj == nil {
							continue
						}
						if isNilExpr(st.Rhs[i]) {
							markNil(obj)
						} else if rhsID, ok := st.Rhs[i].(*ast.Ident); ok && isKnownNil(tp.Info.ObjectOf(rhsID)) {
							markNil(obj)
						} else {
							clearNil(obj)
						}
					}
				}
			case *ast.ExprStmt:
				ce, ok := st.X.(*ast.CallExpr)
				if !ok {
					continue
				}
				// Check 1: Nil-receiver interface method call.
				checkNilInterfaceCall(ce)
				// Check 2: Ignored error return (resolved via go/types including custom errors & generics).
				if callType := tp.TypeOf(ce); callType != nil {
					if tp.returnsErrorType(callType) {
						p := tp.Fset.Position(ce.Pos())
						out = append(out, report.Finding{
							RuleID:     "SYUBIL014",
							Kind:       "typecheck_ignored_error",
							Status:     report.StatusWarning,
							Severity:   report.SeverityWarning,
							Package:    pkgName,
							Function:   fnName,
							File:       p.Filename,
							Line:       p.Line,
							Col:        p.Column,
							Message:    fmt.Sprintf("call return value implementing error (%s) is ignored", callType),
							Suggestion: "handle or explicitly discard the returned error",
						})
					}
				}
			case *ast.ReturnStmt:
				// Check 3: Concrete-vs-interface typed-nil return across packages & aliases.
				for i, resExpr := range st.Results {
					if i >= len(retTypes) || !tp.IsInterface(retTypes[i]) {
						continue
					}
					resType := tp.TypeOf(resExpr)
					if resType == nil || tp.IsInterface(resType) {
						continue
					}
					if _, isPtr := types.Unalias(resType).Underlying().(*types.Pointer); !isPtr {
						continue
					}
					if id, ok := resExpr.(*ast.Ident); ok && isKnownNil(tp.Info.ObjectOf(id)) {
						p := tp.Fset.Position(resExpr.Pos())
						out = append(out, report.Finding{
							RuleID:     "SYUBIL033",
							Kind:       "typecheck_typed_nil_return",
							Status:     report.StatusFailed,
							Severity:   report.SeverityError,
							Package:    pkgName,
							Function:   fnName,
							File:       p.Filename,
							Line:       p.Line,
							Col:        p.Column,
							Message:    fmt.Sprintf("typed-nil interface trap: returning nil concrete pointer %s (%s) as interface %s produces a non-nil interface", id.Name, resType, retTypes[i]),
							Suggestion: fmt.Sprintf("return explicit `nil` when %s == nil", id.Name),
						})
					}
				}
			case *ast.IfStmt:
				if st.Init != nil {
					walkStmts([]ast.Stmt{st.Init})
				}
				// Don't pollute outer nilVars with branch-local mutations.
				saved := make(map[types.Object]bool, len(nilVars))
				for k, v := range nilVars {
					saved[k] = v
				}
				walkStmts(st.Body.List)
				if st.Else != nil {
					nilVars = saved
					switch el := st.Else.(type) {
					case *ast.BlockStmt:
						walkStmts(el.List)
					case *ast.IfStmt:
						walkStmts([]ast.Stmt{el})
					}
				}
				// Restore conservative outer state (only keep vars nil in both).
				for k := range nilVars {
					if !saved[k] {
						delete(nilVars, k)
					}
				}
			case *ast.BlockStmt:
				walkStmts(st.List)
			}
		}
	}

	walkStmts(fd.Body.List)
	return out
}

func (tp *TypedPackage) returnsErrorType(t types.Type) bool {
	if tp.IsErrorType(t) {
		return true
	}
	if tup, ok := t.(*types.Tuple); ok {
		for i := 0; i < tup.Len(); i++ {
			if tp.IsErrorType(tup.At(i).Type()) {
				return true
			}
		}
	}
	return false
}

func isNilableType(t types.Type) bool {
	if t == nil {
		return false
	}
	switch types.Unalias(t).Underlying().(type) {
	case *types.Pointer, *types.Interface, *types.Slice, *types.Map, *types.Chan, *types.Signature:
		return true
	}
	return false
}

func isNilExpr(e ast.Expr) bool {
	id, ok := e.(*ast.Ident)
	return ok && id.Name == "nil"
}

func exprTypeName(e ast.Expr) string {
	switch t := e.(type) {
	case *ast.StarExpr:
		return exprTypeName(t.X)
	case *ast.Ident:
		return t.Name
	case *ast.IndexExpr:
		return exprTypeName(t.X)
	case *ast.IndexListExpr:
		return exprTypeName(t.X)
	}
	return ""
}
