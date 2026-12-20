// SPDX-License-Identifier: Apache-2.0

package nilflow

import (
	"fmt"
	"go/ast"
	"go/token"
	"strings"

	"github.com/NullPunktsystems/syubil/pkg/report"
)

const (
	kindTypedNilInterface = "nilflow_typed_nil_interface"
	kindDerefAfterNil     = "nilflow_deref_after_nil_check"
	kindNilMapWrite       = "nilflow_nil_map_write"
	kindNilContext        = "nilflow_nil_context"
)

type pkgMetadata struct {
	interfaces   map[string]bool  // same-package interface type names
	ctxParamIdx  map[string][]int // same-package func name -> indices of context.Context params
	ctxMethIdx   map[string][]int // same-package method name -> indices of context.Context params
}

func collectPkgInfo(files []*ast.File) pkgMetadata {
	meta := pkgMetadata{
		interfaces:  make(map[string]bool),
		ctxParamIdx: make(map[string][]int),
		ctxMethIdx:  make(map[string][]int),
	}
	for _, f := range files {
		im := buildImportMap(f)
		for _, decl := range f.Decls {
			switch d := decl.(type) {
			case *ast.GenDecl:
				if d.Tok != token.TYPE {
					continue
				}
				for _, spec := range d.Specs {
					ts, ok := spec.(*ast.TypeSpec)
					if !ok || ts.Name == nil {
						continue
					}
					if _, isIface := ts.Type.(*ast.InterfaceType); isIface {
						meta.interfaces[ts.Name.Name] = true
					}
				}
			case *ast.FuncDecl:
				if d.Name == nil || d.Type == nil || d.Type.Params == nil {
					continue
				}
				idxs := contextParamIndices(d.Type.Params, im)
				if len(idxs) == 0 {
					continue
				}
				if d.Recv == nil {
					meta.ctxParamIdx[d.Name.Name] = idxs
				} else {
					meta.ctxMethIdx[d.Name.Name] = idxs
				}
			}
		}
	}
	return meta
}

func contextParamIndices(params *ast.FieldList, im importMap) []int {
	var idxs []int
	pos := 0
	for _, field := range params.List {
		count := len(field.Names)
		if count == 0 {
			count = 1
		}
		if isContextType(field.Type, im) {
			for i := 0; i < count; i++ {
				idxs = append(idxs, pos+i)
			}
		}
		pos += count
	}
	return idxs
}

func isContextType(expr ast.Expr, im importMap) bool {
	sel, ok := expr.(*ast.SelectorExpr)
	if !ok || sel.Sel == nil || sel.Sel.Name != "Context" {
		return false
	}
	return im.pkgPathOf(sel.X) == "context"
}

func checkFileNilFlow(fset *token.FileSet, pkgName string, f *ast.File, im importMap, meta pkgMetadata) []report.Finding {
	var out []report.Finding
	for _, decl := range f.Decls {
		fd, ok := decl.(*ast.FuncDecl)
		if !ok || fd.Body == nil {
			continue
		}
		fnName := formatFuncName(fd)
		out = append(out, checkFuncBody(fset, pkgName, fnName, fd.Type, fd.Body, im, meta)...)
	}
	return out
}

func checkFuncBody(fset *token.FileSet, pkgName, fnName string, ftype *ast.FuncType, body *ast.BlockStmt, im importMap, meta pkgMetadata) []report.Finding {
	var out []report.Finding

	ifaceRetPos := interfaceReturnPositions(ftype, im, meta)

	// Track concrete pointer variables that may currently be nil (typed-nil trap candidates).
	// Value: true means "definitely or possibly nil concrete pointer".
	concreteNilPtrs := make(map[string]bool)
	// Track uninitialized nil maps: true means "declared var m map[K]V and not yet initialized".
	nilMaps := make(map[string]bool)

	var walkBlock func(stmts []ast.Stmt, guardedNonNil map[string]bool)
	var walkStmt func(s ast.Stmt, rest []ast.Stmt, guardedNonNil map[string]bool)
	var checkExprs func(n ast.Node)

	checkExprs = func(n ast.Node) {
		if n == nil {
			return
		}
		ast.Inspect(n, func(sub ast.Node) bool {
			if fl, ok := sub.(*ast.FuncLit); ok {
				if fl.Body != nil {
					out = append(out, checkFuncBody(fset, pkgName, fnName+"$func", fl.Type, fl.Body, im, meta)...)
				}
				return false
			}
			ce, ok := sub.(*ast.CallExpr)
			if !ok {
				return true
			}
			// Rule 4: Passing nil as context.Context.
			if idx, label, ok := findNilContextArg(ce, im, meta); ok {
				out = append(out, makeFinding(
					fset, kindNilContext, pkgName, fnName, ce.Args[idx].Pos(), report.SeverityError,
					fmt.Sprintf("passing nil as context.Context to %s panics or violates context contract", label),
					"pass context.Background() or context.TODO() instead of nil",
				))
			}
			return true
		})
	}

	walkBlock = func(stmts []ast.Stmt, guardedNonNil map[string]bool) {
		for i, s := range stmts {
			walkStmt(s, stmts[i+1:], guardedNonNil)
		}
	}

	walkStmt = func(s ast.Stmt, rest []ast.Stmt, guardedNonNil map[string]bool) {
		if s == nil {
			return
		}
		switch st := s.(type) {
		case *ast.BlockStmt:
			walkBlock(st.List, copyMap(guardedNonNil))

		case *ast.DeclStmt:
			gd, ok := st.Decl.(*ast.GenDecl)
			if !ok || gd.Tok != token.VAR {
				return
			}
			for _, spec := range gd.Specs {
				vs, ok := spec.(*ast.ValueSpec)
				if !ok {
					continue
				}
				_, isPtr := vs.Type.(*ast.StarExpr)
				_, isMap := vs.Type.(*ast.MapType)
				for i, name := range vs.Names {
					if i < len(vs.Values) {
						val := vs.Values[i]
						checkExprs(val)
						if isPtr && isNilIdent(val) {
							concreteNilPtrs[name.Name] = true
						} else if isTypedNilCast(val) {
							concreteNilPtrs[name.Name] = true
						} else if isPtr {
							delete(concreteNilPtrs, name.Name)
						}
						if isMap && isNilIdent(val) {
							nilMaps[name.Name] = true
						} else if isMap {
							delete(nilMaps, name.Name)
						}
					} else {
						if isPtr {
							concreteNilPtrs[name.Name] = true
						}
						if isMap {
							nilMaps[name.Name] = true
						}
					}
				}
			}

		case *ast.AssignStmt:
			for _, rhs := range st.Rhs {
				checkExprs(rhs)
			}
			// Rule 3: Write to uninitialized nil map: m[k] = v.
			for _, lhs := range st.Lhs {
				if idx, ok := lhs.(*ast.IndexExpr); ok {
					if id, ok := idx.X.(*ast.Ident); ok && nilMaps[id.Name] {
						out = append(out, makeFinding(
							fset, kindNilMapWrite, pkgName, fnName, lhs.Pos(), report.SeverityError,
							fmt.Sprintf("assignment to entry in uninitialized nil map %q panics at runtime", id.Name),
							fmt.Sprintf("initialize %s with make(map[...]) or a map literal before writing", id.Name),
						))
					}
				}
			}
			// Track assignments to concrete pointer variables & maps.
			for i, lhs := range st.Lhs {
				id, ok := lhs.(*ast.Ident)
				if !ok || id.Name == "_" {
					continue
				}
				if i < len(st.Rhs) {
					rhs := st.Rhs[i]
					if isTypedNilCast(rhs) {
						concreteNilPtrs[id.Name] = true
					} else if _, tracked := concreteNilPtrs[id.Name]; tracked {
						if isNilIdent(rhs) {
							concreteNilPtrs[id.Name] = true
						} else if isDefinitelyNonNilExpr(rhs) {
							delete(concreteNilPtrs, id.Name)
						}
					}
					if nilMaps[id.Name] && !isNilIdent(rhs) {
						delete(nilMaps, id.Name)
					}
				}
			}

		case *ast.IncDecStmt:
			checkExprs(st.X)
			if idx, ok := st.X.(*ast.IndexExpr); ok {
				if id, ok := idx.X.(*ast.Ident); ok && nilMaps[id.Name] {
					out = append(out, makeFinding(
						fset, kindNilMapWrite, pkgName, fnName, st.Pos(), report.SeverityError,
						fmt.Sprintf("modifying entry in uninitialized nil map %q panics at runtime", id.Name),
						fmt.Sprintf("initialize %s with make(map[...]) before modifying entries", id.Name),
					))
				}
			}

		case *ast.ReturnStmt:
			for i, res := range st.Results {
				checkExprs(res)
				if !ifaceRetPos[i] {
					continue
				}
				// Rule 1a: Direct typed-nil cast return, e.g. return (*MyErr)(nil).
				if isTypedNilCast(res) {
					out = append(out, makeFinding(
						fset, kindTypedNilInterface, pkgName, fnName, res.Pos(), report.SeverityError,
						"returning typed nil pointer in an interface return position produces a non-nil interface value",
						"return untyped nil instead of a typed nil pointer",
					))
					continue
				}
				// Rule 1b: Returning a concrete pointer variable that may be nil.
				if id, ok := res.(*ast.Ident); ok && concreteNilPtrs[id.Name] && !guardedNonNil[id.Name] {
					out = append(out, makeFinding(
						fset, kindTypedNilInterface, pkgName, fnName, res.Pos(), report.SeverityError,
						fmt.Sprintf("returning concrete pointer variable %q (which may be nil) in an interface return position causes Go's typed-nil interface trap", id.Name),
						fmt.Sprintf("guard with `if %s != nil { return %s }; return nil` or declare %s with the interface type", id.Name, id.Name, id.Name),
					))
				}
			}

		case *ast.ExprStmt:
			checkExprs(st.X)
		case *ast.DeferStmt:
			checkExprs(st.Call)
		case *ast.GoStmt:
			checkExprs(st.Call)

		case *ast.IfStmt:
			if st.Init != nil {
				walkStmt(st.Init, nil, guardedNonNil)
			}
			checkExprs(st.Cond)

			// Save maps/ptrs before conditional branches so conditional assignments don't falsely clear outer nil-ness
			// UNLESS the if-branch initializes the map/pointer specifically when it is nil.
			savedPtrs := copyMap(concreteNilPtrs)
			savedMaps := copyMap(nilMaps)

			// Rule 2: `if x == nil { log(...) }` missing return/continue/break/reassign followed by deref of x.
			if checkedVar, ok := isVarEqNil(st.Cond); ok {
				if st.Else == nil && !blockTerminates(st.Body, im) && !blockAssignsVar(st.Body, checkedVar) {
					if derefPos, desc := findFirstDerefBeforeReassign(rest, checkedVar); derefPos != token.NoPos {
						out = append(out, makeFinding(
							fset, kindDerefAfterNil, pkgName, fnName, derefPos, report.SeverityError,
							fmt.Sprintf("possible nil pointer dereference (%s) after `if %s == nil` block that does not return, break, continue, or reassign %s", desc, checkedVar, checkedVar),
							fmt.Sprintf("add return/continue/break inside the `if %s == nil` block, or move the dereference into an else branch", checkedVar),
						))
					}
				}
				// If `if m == nil { m = make(...) }`, m is now initialized after the if.
				if blockAssignsVar(st.Body, checkedVar) && nilMaps[checkedVar] {
					delete(savedMaps, checkedVar)
				}
			}

			bodyGuard := copyMap(guardedNonNil)
			if nonNilVar, ok := isVarNeqNil(st.Cond); ok {
				bodyGuard[nonNilVar] = true
			}
			walkBlock(st.Body.List, bodyGuard)

			// Restore before else branch.
			concreteNilPtrs = copyMap(savedPtrs)
			nilMaps = copyMap(savedMaps)
			if st.Else != nil {
				elseGuard := copyMap(guardedNonNil)
				if checkedVar, ok := isVarEqNil(st.Cond); ok {
					elseGuard[checkedVar] = true
				}
				walkStmt(st.Else, rest, elseGuard)
			}
			// After conditional if, a concrete pointer that was nil before may still be nil
			// unless BOTH branches assigned it non-nil (conservative: restore savedPtrs).
			concreteNilPtrs = savedPtrs
			nilMaps = savedMaps

		case *ast.ForStmt:
			if st.Init != nil {
				walkStmt(st.Init, nil, guardedNonNil)
			}
			checkExprs(st.Cond)
			walkBlock(st.Body.List, copyMap(guardedNonNil))
		case *ast.RangeStmt:
			checkExprs(st.X)
			walkBlock(st.Body.List, copyMap(guardedNonNil))
		case *ast.SwitchStmt:
			if st.Init != nil {
				walkStmt(st.Init, nil, guardedNonNil)
			}
			checkExprs(st.Tag)
			walkBlock(st.Body.List, copyMap(guardedNonNil))
		case *ast.TypeSwitchStmt:
			if st.Init != nil {
				walkStmt(st.Init, nil, guardedNonNil)
			}
			walkBlock(st.Body.List, copyMap(guardedNonNil))
		case *ast.CaseClause:
			for _, e := range st.List {
				checkExprs(e)
			}
			walkBlock(st.Body, copyMap(guardedNonNil))
		case *ast.SelectStmt:
			walkBlock(st.Body.List, copyMap(guardedNonNil))
		case *ast.CommClause:
			walkBlock(st.Body, copyMap(guardedNonNil))
		case *ast.LabeledStmt:
			walkStmt(st.Stmt, rest, guardedNonNil)
		}
	}

	walkBlock(body.List, make(map[string]bool))
	return out
}

func interfaceReturnPositions(ft *ast.FuncType, im importMap, meta pkgMetadata) map[int]bool {
	res := make(map[int]bool)
	if ft == nil || ft.Results == nil {
		return res
	}
	idx := 0
	for _, field := range ft.Results.List {
		count := len(field.Names)
		if count == 0 {
			count = 1
		}
		if isInterfaceReturnType(field.Type, im, meta) {
			for i := 0; i < count; i++ {
				res[idx+i] = true
			}
		}
		idx += count
	}
	return res
}

func isInterfaceReturnType(expr ast.Expr, im importMap, meta pkgMetadata) bool {
	switch t := expr.(type) {
	case *ast.InterfaceType:
		return true
	case *ast.Ident:
		return t.Name == "error" || t.Name == "any" || meta.interfaces[t.Name]
	case *ast.SelectorExpr:
		p := im.pkgPathOf(t.X)
		switch p + "." + t.Sel.Name {
		case "io.Reader", "io.Writer", "io.Closer", "io.ReadCloser", "io.WriteCloser", "io.ReadWriter", "io.ReadWriteCloser",
			"fmt.Stringer", "context.Context", "net.Conn", "net.Listener", "net/http.Handler", "net/http.ResponseWriter":
			return true
		}
	}
	return false
}

func isNilIdent(e ast.Expr) bool {
	id, ok := e.(*ast.Ident)
	return ok && id.Name == "nil"
}

func isTypedNilCast(e ast.Expr) bool {
	ce, ok := e.(*ast.CallExpr)
	if !ok || len(ce.Args) != 1 || !isNilIdent(ce.Args[0]) {
		return false
	}
	fn := ce.Fun
	if p, ok := fn.(*ast.ParenExpr); ok {
		fn = p.X
	}
	_, isPtr := fn.(*ast.StarExpr)
	return isPtr
}

func isDefinitelyNonNilExpr(e ast.Expr) bool {
	switch x := e.(type) {
	case *ast.UnaryExpr:
		return x.Op == token.AND
	case *ast.CallExpr:
		if id, ok := x.Fun.(*ast.Ident); ok && id.Name == "new" {
			return true
		}
	}
	return false
}

func isVarEqNil(cond ast.Expr) (string, bool) {
	bin, ok := cond.(*ast.BinaryExpr)
	if !ok || bin.Op != token.EQL {
		return "", false
	}
	if id, ok := bin.X.(*ast.Ident); ok && isNilIdent(bin.Y) {
		return id.Name, true
	}
	if id, ok := bin.Y.(*ast.Ident); ok && isNilIdent(bin.X) {
		return id.Name, true
	}
	return "", false
}

func isVarNeqNil(cond ast.Expr) (string, bool) {
	bin, ok := cond.(*ast.BinaryExpr)
	if !ok || bin.Op != token.NEQ {
		return "", false
	}
	if id, ok := bin.X.(*ast.Ident); ok && isNilIdent(bin.Y) {
		return id.Name, true
	}
	if id, ok := bin.Y.(*ast.Ident); ok && isNilIdent(bin.X) {
		return id.Name, true
	}
	return "", false
}

func blockTerminates(b *ast.BlockStmt, im importMap) bool {
	if b == nil || len(b.List) == 0 {
		return false
	}
	last := b.List[len(b.List)-1]
	switch st := last.(type) {
	case *ast.ReturnStmt, *ast.BranchStmt:
		return true
	case *ast.ExprStmt:
		return isTerminatingCall(st.X, im)
	case *ast.BlockStmt:
		return blockTerminates(st, im)
	}
	return false
}

func isTerminatingCall(e ast.Expr, im importMap) bool {
	ce, ok := e.(*ast.CallExpr)
	if !ok {
		return false
	}
	if id, ok := ce.Fun.(*ast.Ident); ok && id.Name == "panic" {
		return true
	}
	if sel, ok := ce.Fun.(*ast.SelectorExpr); ok && sel.Sel != nil {
		name := sel.Sel.Name
		p := im.pkgPathOf(sel.X)
		if p == "os" && name == "Exit" {
			return true
		}
		if strings.HasPrefix(name, "Fatal") || name == "FailNow" {
			return true
		}
	}
	return false
}

func blockAssignsVar(b *ast.BlockStmt, varName string) bool {
	assigned := false
	ast.Inspect(b, func(n ast.Node) bool {
		if assigned {
			return false
		}
		if as, ok := n.(*ast.AssignStmt); ok {
			for _, lhs := range as.Lhs {
				if id, ok := lhs.(*ast.Ident); ok && id.Name == varName {
					assigned = true
					return false
				}
			}
		}
		return true
	})
	return assigned
}

func findFirstDerefBeforeReassign(stmts []ast.Stmt, varName string) (token.Pos, string) {
	for _, s := range stmts {
		// If this statement is an `if x != nil` or `if x == nil`, stop scanning that variable.
		if ifs, ok := s.(*ast.IfStmt); ok {
			if v, ok := isVarNeqNil(ifs.Cond); ok && v == varName {
				return token.NoPos, ""
			}
			if v, ok := isVarEqNil(ifs.Cond); ok && v == varName {
				return token.NoPos, ""
			}
		}
		// Check for dereference inside statement BEFORE checking if statement reassigns varName
		// (e.g. `y := x.Field` or `x = x.Next`).
		var derefPos token.Pos
		var derefDesc string
		ast.Inspect(s, func(n ast.Node) bool {
			if derefPos != token.NoPos {
				return false
			}
			switch x := n.(type) {
			case *ast.FuncLit:
				return false
			case *ast.SelectorExpr:
				if id, ok := x.X.(*ast.Ident); ok && id.Name == varName {
					derefPos = x.Pos()
					derefDesc = varName + "." + x.Sel.Name
					return false
				}
			case *ast.StarExpr:
				if id, ok := x.X.(*ast.Ident); ok && id.Name == varName {
					derefPos = x.Pos()
					derefDesc = "*" + varName
					return false
				}
			}
			return true
		})
		if derefPos != token.NoPos {
			return derefPos, derefDesc
		}
		// If statement reassigns varName (e.g. `x = getVal()`), stop scanning.
		if as, ok := s.(*ast.AssignStmt); ok {
			for _, lhs := range as.Lhs {
				if id, ok := lhs.(*ast.Ident); ok && id.Name == varName {
					return token.NoPos, ""
				}
			}
		}
	}
	return token.NoPos, ""
}

// stdlibContextArg0 lists well-known stdlib functions taking context.Context as arg 0.
var stdlibContextArg0 = map[string]bool{
	"context.WithCancel":          true,
	"context.WithCancelCause":     true,
	"context.WithDeadline":        true,
	"context.WithDeadlineCause":   true,
	"context.WithTimeout":         true,
	"context.WithTimeoutCause":    true,
	"context.WithValue":           true,
	"context.WithoutCancel":       true,
	"context.AfterFunc":           true,
	"net/http.NewRequestWithContext": true,
	"os/exec.CommandContext":      true,
}

func findNilContextArg(ce *ast.CallExpr, im importMap, meta pkgMetadata) (int, string, bool) {
	if len(ce.Args) == 0 {
		return -1, "", false
	}
	switch fun := ce.Fun.(type) {
	case *ast.Ident:
		if idxs, ok := meta.ctxParamIdx[fun.Name]; ok {
			for _, idx := range idxs {
				if idx < len(ce.Args) && isNilIdent(ce.Args[idx]) {
					return idx, fun.Name + "()", true
				}
			}
		}
	case *ast.SelectorExpr:
		method := fun.Sel.Name
		if pkgPath := im.pkgPathOf(fun.X); pkgPath != "" {
			key := pkgPath + "." + method
			if stdlibContextArg0[key] && isNilIdent(ce.Args[0]) {
				return 0, method + "()", true
			}
			return -1, "", false
		}
		if idxs, ok := meta.ctxMethIdx[method]; ok {
			for _, idx := range idxs {
				if idx < len(ce.Args) && isNilIdent(ce.Args[idx]) {
					return idx, method + "()", true
				}
			}
		}
		if (strings.HasSuffix(method, "Context") || method == "BeginTx") && isNilIdent(ce.Args[0]) {
			return 0, method + "()", true
		}
	}
	return -1, "", false
}

func copyMap(m map[string]bool) map[string]bool {
	out := make(map[string]bool, len(m))
	for k, v := range m {
		out[k] = v
	}
	return out
}
