// SPDX-License-Identifier: Apache-2.0

package cgocheck

import (
	"fmt"
	"go/ast"
	"go/token"

	"github.com/NullPunktsystems/syubil/pkg/report"
)

const (
	kindUnpinnedPtr   = "cgo_unpinned_pointer"
	kindCMemLeak      = "cgo_memory_leak"
	kindPinnerLeak    = "cgo_pinner_leak"
	kindBadUintptr    = "cgo_invalid_uintptr_conversion"
)

func checkFileCGO(fset *token.FileSet, pkgName string, f *ast.File, im importMap) []report.Finding {
	var out []report.Finding
	for _, decl := range f.Decls {
		fd, ok := decl.(*ast.FuncDecl)
		if !ok || fd.Body == nil {
			continue
		}
		fnName := formatFuncName(fd)
		out = append(out, checkFuncBody(fset, pkgName, fnName, fd.Type, fd.Body, im)...)
	}
	return out
}

type cAllocInfo struct {
	fn  string
	pos token.Pos
}

type pinnerInfo struct {
	pinPos     token.Pos
	hasDefer   bool
	hasUnpin   bool
	earlyRetOK bool
}

func checkFuncBody(fset *token.FileSet, pkgName, fnName string, ftype *ast.FuncType, body *ast.BlockStmt, im importMap) []report.Finding {
	var out []report.Finding

	// Track per-function state.
	goPtrVars := make(map[string]bool)    // variables holding Go pointers (unsafe.StringData/SliceData, &x[0], *T, string, slice)
	goValPtrTypes := make(map[string]bool) // variables of pointer/slice/string/map/chan/func type
	cAllocVars := make(map[string]cAllocInfo)
	freedVars := make(map[string]bool)
	returnedOrStoredVars := make(map[string]bool)
	pinnedVars := make(map[string]bool)
	pinnerVars := make(map[string]bool)
	pinnersUsed := make(map[string]*pinnerInfo)
	uintptrVars := make(map[string]bool) // uintptr variables (non-syscall) that must not be converted back to unsafe.Pointer

	// Seed parameter types.
	if ftype != nil && ftype.Params != nil {
		for _, field := range ftype.Params.List {
			isPtrLike := isGoPointerContainingType(field.Type)
			isUintptr := isUintptrType(field.Type)
			isPinner := isRuntimePinnerType(field.Type, im)
			for _, name := range field.Names {
				if isPtrLike {
					goValPtrTypes[name.Name] = true
				}
				if isUintptr {
					uintptrVars[name.Name] = true
				}
				if isPinner {
					pinnerVars[name.Name] = true
				}
			}
		}
	}

	// First pass: collect frees, unpins, returns, and struct-field escapes across the body (including nested defers/closures).
	ast.Inspect(body, func(n ast.Node) bool {
		switch x := n.(type) {
		case *ast.DeferStmt:
			if x.Call != nil {
				if fn, ok := im.isCCall(x.Call); ok && fn == "free" {
					for _, arg := range x.Call.Args {
						if name := unwrapIdent(arg, im); name != "" {
							freedVars[name] = true
						}
					}
				}
				if sel, ok := x.Call.Fun.(*ast.SelectorExpr); ok && sel.Sel.Name == "Unpin" {
					if id, ok := sel.X.(*ast.Ident); ok {
						info := getOrCreatePinner(pinnersUsed, id.Name)
						info.hasDefer = true
						info.hasUnpin = true
					}
				}
			}
		case *ast.CallExpr:
			if fn, ok := im.isCCall(x); ok && fn == "free" {
				for _, arg := range x.Args {
					if name := unwrapIdent(arg, im); name != "" {
						freedVars[name] = true
					}
				}
			}
			if sel, ok := x.Fun.(*ast.SelectorExpr); ok && sel.Sel.Name == "Unpin" {
				if id, ok := sel.X.(*ast.Ident); ok {
					info := getOrCreatePinner(pinnersUsed, id.Name)
					info.hasUnpin = true
				}
			}
		case *ast.ReturnStmt:
			for _, res := range x.Results {
				collectReturnedIdents(res, returnedOrStoredVars)
			}
		case *ast.AssignStmt:
			// Storing into a field (s.ptr = cstr) or slice/map transfers ownership.
			for i, lhs := range x.Lhs {
				if i >= len(x.Rhs) {
					break
				}
				switch lhs.(type) {
				case *ast.SelectorExpr, *ast.IndexExpr, *ast.StarExpr:
					collectReturnedIdents(x.Rhs[i], returnedOrStoredVars)
				}
			}
		}
		return true
	})

	// Second pass: sequential walk of statements to track definitions, pins, C calls, and unsafe.Pointer conversions.
	var walkStmt func(s ast.Stmt)
	var walkExpr func(e ast.Expr)

	walkExpr = func(e ast.Expr) {
		if e == nil {
			return
		}
		ast.Inspect(e, func(n ast.Node) bool {
			if fl, ok := n.(*ast.FuncLit); ok {
				if fl.Body != nil {
					out = append(out, checkFuncBody(fset, pkgName, fnName+"$func", fl.Type, fl.Body, im)...)
				}
				return false
			}
			ce, ok := n.(*ast.CallExpr)
			if !ok {
				return true
			}

			// 1. Check invalid unsafe.Pointer(uintptrVar) conversions.
			if im.matchCall(ce, "unsafe", "Pointer") && len(ce.Args) == 1 {
				if reason := checkUnsafePointerArg(ce.Args[0], uintptrVars, im); reason != "" {
					out = append(out, makeFinding(
						fset, kindBadUintptr, pkgName, fnName, ce.Pos(), report.SeverityError,
						fmt.Sprintf("invalid unsafe.Pointer conversion: %s", reason),
						"perform pointer arithmetic in a single expression unsafe.Pointer(uintptr(unsafe.Pointer(p)) + offset) instead of storing uintptr in a variable",
					))
				}
			}

			// 2. Check runtime.Pinner.Pin calls.
			if sel, ok := ce.Fun.(*ast.SelectorExpr); ok && sel.Sel.Name == "Pin" {
				if id, ok := sel.X.(*ast.Ident); ok && (pinnerVars[id.Name] || im.hasRuntimeImport()) {
					info := getOrCreatePinner(pinnersUsed, id.Name)
					if info.pinPos == token.NoPos {
						info.pinPos = ce.Pos()
					}
					for _, arg := range ce.Args {
						if name := unwrapIdent(arg, im); name != "" {
							pinnedVars[name] = true
						}
						// Also mark the underlying variable of &x[0], unsafe.StringData(s), etc.
						markPinnedExpr(arg, pinnedVars)
					}
				}
			}

			// 3. Check C.* calls.
			if cFn, ok := im.isCCall(ce); ok {
				// 3a. Inline C.CString/C.CBytes/C.malloc passed directly into another C.* call is immediately leaked.
				for _, arg := range ce.Args {
					if innerCall, ok := unwrapCall(arg, im); ok {
						if innerFn, ok := im.isCCall(innerCall); ok && isCAllocFunc(innerFn) && cFn != "free" {
							out = append(out, makeFinding(
								fset, kindCMemLeak, pkgName, fnName, innerCall.Pos(), report.SeverityError,
								fmt.Sprintf("C.%s result passed directly to C.%s without being stored or freed", innerFn, cFn),
								fmt.Sprintf("assign C.%s(...) to a variable and call defer C.free(unsafe.Pointer(v))", innerFn),
							))
						}
					}
				}

				// 3b. Unpinned Go-pointer-to-Go-pointer passed into C.* call.
				if cFn != "free" && !isCAllocFunc(cFn) {
					for _, arg := range ce.Args {
						if reason := checkCGOArgUnpinned(arg, goPtrVars, goValPtrTypes, cAllocVars, pinnedVars, im); reason != "" {
							out = append(out, makeFinding(
								fset, kindUnpinnedPtr, pkgName, fnName, arg.Pos(), report.SeverityError,
								fmt.Sprintf("passing unpinned Go pointer to Go pointer into C.%s (%s) violates CGO pointer rules and panics at runtime", cFn, reason),
								"pin the Go pointer with runtime.Pinner (var p runtime.Pinner; defer p.Unpin(); p.Pin(...)) or copy into C memory with C.CString / C.CBytes",
							))
						}
					}
				}
			}
			return true
		})
	}

	walkStmt = func(s ast.Stmt) {
		if s == nil {
			return
		}
		switch st := s.(type) {
		case *ast.BlockStmt:
			for _, sub := range st.List {
				walkStmt(sub)
			}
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
				isPinner := isRuntimePinnerType(vs.Type, im)
				isUintptr := isUintptrType(vs.Type)
				isPtrLike := isGoPointerContainingType(vs.Type)
				for i, name := range vs.Names {
					if isPinner {
						pinnerVars[name.Name] = true
					}
					if isUintptr {
						uintptrVars[name.Name] = true
					}
					if isPtrLike {
						goValPtrTypes[name.Name] = true
					}
					if i < len(vs.Values) {
						val := vs.Values[i]
						walkExpr(val)
						classifyAssignedVar(name.Name, val, goPtrVars, goValPtrTypes, cAllocVars, pinnerVars, uintptrVars, im)
					}
				}
			}
		case *ast.AssignStmt:
			for _, rhs := range st.Rhs {
				walkExpr(rhs)
			}
			for i, lhs := range st.Lhs {
				id, ok := lhs.(*ast.Ident)
				if !ok || id.Name == "_" {
					continue
				}
				if i < len(st.Rhs) {
					classifyAssignedVar(id.Name, st.Rhs[i], goPtrVars, goValPtrTypes, cAllocVars, pinnerVars, uintptrVars, im)
				}
			}
		case *ast.ExprStmt:
			// Bare C.CString(...) without assignment is a leak.
			if ce, ok := st.X.(*ast.CallExpr); ok {
				if cFn, ok := im.isCCall(ce); ok && isCAllocFunc(cFn) {
					out = append(out, makeFinding(
						fset, kindCMemLeak, pkgName, fnName, ce.Pos(), report.SeverityError,
						fmt.Sprintf("C.%s result is discarded without C.free", cFn),
						fmt.Sprintf("assign C.%s(...) to a variable and call defer C.free(unsafe.Pointer(v))", cFn),
					))
				}
			}
			walkExpr(st.X)
		case *ast.DeferStmt:
			walkExpr(st.Call)
		case *ast.GoStmt:
			walkExpr(st.Call)
		case *ast.ReturnStmt:
			for _, r := range st.Results {
				walkExpr(r)
			}
		case *ast.IfStmt:
			walkStmt(st.Init)
			walkExpr(st.Cond)
			walkStmt(st.Body)
			walkStmt(st.Else)
		case *ast.ForStmt:
			walkStmt(st.Init)
			walkExpr(st.Cond)
			walkStmt(st.Post)
			walkStmt(st.Body)
		case *ast.RangeStmt:
			walkExpr(st.X)
			walkStmt(st.Body)
		case *ast.SwitchStmt:
			walkStmt(st.Init)
			walkExpr(st.Tag)
			walkStmt(st.Body)
		case *ast.TypeSwitchStmt:
			walkStmt(st.Init)
			walkStmt(st.Assign)
			walkStmt(st.Body)
		case *ast.CaseClause:
			for _, e := range st.List {
				walkExpr(e)
			}
			for _, sub := range st.Body {
				walkStmt(sub)
			}
		case *ast.SelectStmt:
			walkStmt(st.Body)
		case *ast.CommClause:
			walkStmt(st.Comm)
			for _, sub := range st.Body {
				walkStmt(sub)
			}
		case *ast.LabeledStmt:
			walkStmt(st.Stmt)
		}
	}

	walkStmt(body)

	// 4. Report unfreed C.CString / C.CBytes / C.malloc variables.
	for name, info := range cAllocVars {
		if freedVars[name] || returnedOrStoredVars[name] {
			continue
		}
		out = append(out, makeFinding(
			fset, kindCMemLeak, pkgName, fnName, info.pos, report.SeverityError,
			fmt.Sprintf("C.%s allocation %q is never released with C.free", info.fn, name),
			fmt.Sprintf("add defer C.free(unsafe.Pointer(%s)) immediately after allocating", name),
		))
	}

	// 5. Report runtime.Pinner.Pin without defer pinner.Unpin().
	hasEarlyReturn := countReturns(body) > 1 || hasConditionalReturn(body)
	for name, info := range pinnersUsed {
		if info.pinPos == token.NoPos {
			continue
		}
		if info.hasDefer {
			continue
		}
		if !info.hasUnpin {
			out = append(out, makeFinding(
				fset, kindPinnerLeak, pkgName, fnName, info.pinPos, report.SeverityError,
				fmt.Sprintf("runtime.Pinner %q calls Pin() without a matching defer %s.Unpin()", name, name),
				fmt.Sprintf("add defer %s.Unpin() immediately after creating or pinning with %s", name, name),
			))
		} else if hasEarlyReturn {
			out = append(out, makeFinding(
				fset, kindPinnerLeak, pkgName, fnName, info.pinPos, report.SeverityWarning,
				fmt.Sprintf("runtime.Pinner %q calls Unpin() without defer in a function with early returns", name),
				fmt.Sprintf("use defer %s.Unpin() so pinned memory is always unpinned on every return path", name),
			))
		}
	}

	return out
}

func (im importMap) hasRuntimeImport() bool {
	for _, p := range im.aliasToPath {
		if p == "runtime" {
			return true
		}
	}
	return false
}

func getOrCreatePinner(m map[string]*pinnerInfo, name string) *pinnerInfo {
	info, ok := m[name]
	if !ok {
		info = &pinnerInfo{}
		m[name] = info
	}
	return info
}

func isCAllocFunc(name string) bool {
	switch name {
	case "CString", "CBytes", "malloc", "calloc":
		return true
	}
	return false
}

func isRuntimePinnerType(expr ast.Expr, im importMap) bool {
	if expr == nil {
		return false
	}
	if star, ok := expr.(*ast.StarExpr); ok {
		expr = star.X
	}
	sel, ok := expr.(*ast.SelectorExpr)
	if !ok || sel.Sel == nil || sel.Sel.Name != "Pinner" {
		return false
	}
	return im.pkgPathOf(sel.X) == "runtime"
}

func isUintptrType(expr ast.Expr) bool {
	id, ok := expr.(*ast.Ident)
	return ok && id.Name == "uintptr"
}

func isGoPointerContainingType(expr ast.Expr) bool {
	switch t := expr.(type) {
	case *ast.StarExpr, *ast.ArrayType, *ast.MapType, *ast.ChanType, *ast.FuncType:
		return true
	case *ast.Ident:
		return t.Name == "string"
	}
	return false
}

func classifyAssignedVar(
	name string,
	rhs ast.Expr,
	goPtrVars map[string]bool,
	goValPtrTypes map[string]bool,
	cAllocVars map[string]cAllocInfo,
	pinnerVars map[string]bool,
	uintptrVars map[string]bool,
	im importMap,
) {
	// Unwrap type conversion like (*C.char)(unsafe.Pointer(...))
	inner := unwrapParens(rhs)

	// Check C.CString / C.CBytes / C.malloc.
	if ce, ok := inner.(*ast.CallExpr); ok {
		if cFn, ok := im.isCCall(ce); ok && isCAllocFunc(cFn) {
			cAllocVars[name] = cAllocInfo{fn: cFn, pos: ce.Pos()}
			delete(goPtrVars, name)
			return
		}
		// Check runtime.Pinner via new(runtime.Pinner)
		if id, ok := ce.Fun.(*ast.Ident); ok && id.Name == "new" && len(ce.Args) == 1 && isRuntimePinnerType(ce.Args[0], im) {
			pinnerVars[name] = true
			return
		}
		// Check unsafe.StringData / unsafe.SliceData -> Go pointer!
		if im.matchCall(ce, "unsafe", "StringData") || im.matchCall(ce, "unsafe", "SliceData") {
			goPtrVars[name] = true
			return
		}
		// Check uintptr(...) conversion (non-syscall) -> stored uintptr!
		if id, ok := ce.Fun.(*ast.Ident); ok && id.Name == "uintptr" && len(ce.Args) == 1 {
			uintptrVars[name] = true
			return
		}
		// Check type conversion wrapping unsafe.StringData/SliceData or Go pointer: (*C.char)(unsafe.Pointer(unsafe.StringData(s)))
		if exprContainsGoPtr(ce, goPtrVars, im) {
			goPtrVars[name] = true
			return
		}
	}

	// Check runtime.Pinner composite literal: runtime.Pinner{} or &runtime.Pinner{}
	if cl, ok := inner.(*ast.CompositeLit); ok && isRuntimePinnerType(cl.Type, im) {
		pinnerVars[name] = true
		return
	}
	if u, ok := inner.(*ast.UnaryExpr); ok && u.Op == token.AND {
		if cl, ok := u.X.(*ast.CompositeLit); ok && isRuntimePinnerType(cl.Type, im) {
			pinnerVars[name] = true
			return
		}
		// &buf[0] or &localVar -> Go pointer!
		goPtrVars[name] = true
		return
	}

	// Binary expr involving a uintptr var keeps it a uintptr var.
	if _, ok := inner.(*ast.BinaryExpr); ok {
		if exprUsesAny(inner, uintptrVars) {
			uintptrVars[name] = true
			return
		}
	}

	// Propagate Go pointer from another Go pointer variable.
	if id, ok := inner.(*ast.Ident); ok {
		if goPtrVars[id.Name] {
			goPtrVars[name] = true
		}
		if goValPtrTypes[id.Name] {
			goValPtrTypes[name] = true
		}
	}
}

func exprContainsGoPtr(e ast.Expr, goPtrVars map[string]bool, im importMap) bool {
	found := false
	ast.Inspect(e, func(n ast.Node) bool {
		if found {
			return false
		}
		switch x := n.(type) {
		case *ast.CallExpr:
			if im.matchCall(x, "unsafe", "StringData") || im.matchCall(x, "unsafe", "SliceData") {
				found = true
				return false
			}
		case *ast.UnaryExpr:
			if x.Op == token.AND {
				if _, ok := x.X.(*ast.IndexExpr); ok {
					found = true
					return false
				}
			}
		case *ast.Ident:
			if goPtrVars[x.Name] {
				found = true
				return false
			}
		}
		return true
	})
	return found
}

// checkCGOArgUnpinned detects Go-pointer-to-Go-pointer passed into C.* without pinning.
func checkCGOArgUnpinned(
	arg ast.Expr,
	goPtrVars map[string]bool,
	goValPtrTypes map[string]bool,
	cAllocVars map[string]cAllocInfo,
	pinnedVars map[string]bool,
	im importMap,
) string {
	// Unwrap casts like (**C.char)(unsafe.Pointer(&p)) or unsafe.Pointer(&p).
	cur := unwrapCasts(arg, im)

	// Case 1: &p where p is a Go pointer (e.g. p := unsafe.StringData(s); C.fn(&p))
	// or &s where s is a string/slice/pointer variable.
	if u, ok := cur.(*ast.UnaryExpr); ok && u.Op == token.AND {
		target := unwrapParens(u.X)
		if id, ok := target.(*ast.Ident); ok {
			if _, isC := cAllocVars[id.Name]; isC {
				return ""
			}
			if pinnedVars[id.Name] {
				return ""
			}
			if goPtrVars[id.Name] {
				return fmt.Sprintf("&%s where %s holds an unpinned Go pointer", id.Name, id.Name)
			}
			if goValPtrTypes[id.Name] {
				return fmt.Sprintf("&%s where %s contains a Go pointer", id.Name, id.Name)
			}
		}
		// &Struct{Field: goPtr}
		if cl, ok := target.(*ast.CompositeLit); ok {
			for _, elt := range cl.Elts {
				val := elt
				if kv, ok := elt.(*ast.KeyValueExpr); ok {
					val = kv.Value
				}
				if hasUnpinnedGoPtr(val, goPtrVars, cAllocVars, pinnedVars, im) {
					return "address of struct literal containing an unpinned Go pointer"
				}
			}
		}
	}

	// Case 2: composite literal containing unpinned Go pointers passed by value/pointer.
	if cl, ok := cur.(*ast.CompositeLit); ok {
		for _, elt := range cl.Elts {
			val := elt
			if kv, ok := elt.(*ast.KeyValueExpr); ok {
				val = kv.Value
			}
			if hasUnpinnedGoPtr(val, goPtrVars, cAllocVars, pinnedVars, im) {
				return "struct literal containing an unpinned Go pointer"
			}
		}
	}

	return ""
}

func hasUnpinnedGoPtr(
	e ast.Expr,
	goPtrVars map[string]bool,
	cAllocVars map[string]cAllocInfo,
	pinnedVars map[string]bool,
	im importMap,
) bool {
	unpinned := false
	ast.Inspect(e, func(n ast.Node) bool {
		if unpinned {
			return false
		}
		switch x := n.(type) {
		case *ast.CallExpr:
			if im.matchCall(x, "unsafe", "StringData") || im.matchCall(x, "unsafe", "SliceData") {
				// Check if its argument was pinned.
				if len(x.Args) == 1 {
					if id, ok := unwrapParens(x.Args[0]).(*ast.Ident); ok && pinnedVars[id.Name] {
						return false
					}
				}
				unpinned = true
				return false
			}
		case *ast.Ident:
			if goPtrVars[x.Name] && !pinnedVars[x.Name] {
				if _, isC := cAllocVars[x.Name]; !isC {
					unpinned = true
					return false
				}
			}
		}
		return true
	})
	return unpinned
}

// checkUnsafePointerArg checks for invalid unsafe.Pointer(uintptr(...)) conversions.
func checkUnsafePointerArg(arg ast.Expr, uintptrVars map[string]bool, im importMap) string {
	cur := unwrapParens(arg)

	// Valid Rule 3: single-expression unsafe.Pointer(uintptr(unsafe.Pointer(x)) + offset)
	if bin, ok := cur.(*ast.BinaryExpr); ok {
		if isDirectUintptrOfUnsafePtr(bin.X, im) || isDirectUintptrOfUnsafePtr(bin.Y, im) {
			return ""
		}
		if exprUsesAny(bin, uintptrVars) {
			return "converting arithmetic on a stored uintptr variable back to unsafe.Pointer"
		}
		return ""
	}

	// Stored uintptr variable: unsafe.Pointer(u)
	if id, ok := cur.(*ast.Ident); ok {
		if uintptrVars[id.Name] {
			return fmt.Sprintf("converting stored uintptr variable %q back to unsafe.Pointer", id.Name)
		}
		return ""
	}

	// Direct unsafe.Pointer(uintptr(x)):
	// - unsafe.Pointer(uintptr(0)) is allowed (NULL)
	// - unsafe.Pointer(uintptr(unsafe.Pointer(p))) is redundant but valid
	// - unsafe.Pointer(uintptr(u)) where u is a uintptr variable is invalid
	if ce, ok := cur.(*ast.CallExpr); ok {
		if id, ok := ce.Fun.(*ast.Ident); ok && id.Name == "uintptr" && len(ce.Args) == 1 {
			inner := unwrapParens(ce.Args[0])
			if lit, ok := inner.(*ast.BasicLit); ok && lit.Kind == token.INT && lit.Value == "0" {
				return ""
			}
			if innerCall, ok := inner.(*ast.CallExpr); ok && im.matchCall(innerCall, "unsafe", "Pointer") {
				return ""
			}
			if innerID, ok := inner.(*ast.Ident); ok && uintptrVars[innerID.Name] {
				return fmt.Sprintf("converting stored uintptr variable %q via uintptr() back to unsafe.Pointer", innerID.Name)
			}
			// Non-pointer integer expression converted directly to unsafe.Pointer(uintptr(n)).
			if _, ok := inner.(*ast.BasicLit); ok {
				return "converting non-zero integer constant via uintptr() to unsafe.Pointer"
			}
		}
	}

	return ""
}

func isDirectUintptrOfUnsafePtr(e ast.Expr, im importMap) bool {
	ce, ok := unwrapParens(e).(*ast.CallExpr)
	if !ok || len(ce.Args) != 1 {
		return false
	}
	id, ok := ce.Fun.(*ast.Ident)
	if !ok || id.Name != "uintptr" {
		return false
	}
	inner, ok := unwrapParens(ce.Args[0]).(*ast.CallExpr)
	if !ok {
		return false
	}
	return im.matchCall(inner, "unsafe", "Pointer")
}

func unwrapParens(e ast.Expr) ast.Expr {
	for {
		p, ok := e.(*ast.ParenExpr)
		if !ok {
			return e
		}
		e = p.X
	}
}

func unwrapCasts(e ast.Expr, im importMap) ast.Expr {
	for {
		e = unwrapParens(e)
		ce, ok := e.(*ast.CallExpr)
		if !ok || len(ce.Args) != 1 {
			return e
		}
		if im.matchCall(ce, "unsafe", "Pointer") {
			e = ce.Args[0]
			continue
		}
		// Type cast like (*C.char)(x) or (**C.char)(x)
		if _, ok := unwrapParens(ce.Fun).(*ast.StarExpr); ok {
			e = ce.Args[0]
			continue
		}
		return e
	}
}

func unwrapIdent(e ast.Expr, im importMap) string {
	cur := unwrapCasts(e, im)
	if id, ok := cur.(*ast.Ident); ok {
		return id.Name
	}
	return ""
}

func unwrapCall(e ast.Expr, im importMap) (*ast.CallExpr, bool) {
	cur := unwrapCasts(e, im)
	ce, ok := cur.(*ast.CallExpr)
	return ce, ok
}

func markPinnedExpr(e ast.Expr, pinned map[string]bool) {
	ast.Inspect(e, func(n ast.Node) bool {
		if id, ok := n.(*ast.Ident); ok {
			pinned[id.Name] = true
		}
		return true
	})
}

func collectReturnedIdents(e ast.Expr, out map[string]bool) {
	ast.Inspect(e, func(n ast.Node) bool {
		if id, ok := n.(*ast.Ident); ok {
			out[id.Name] = true
		}
		return true
	})
}

func exprUsesAny(e ast.Expr, vars map[string]bool) bool {
	found := false
	ast.Inspect(e, func(n ast.Node) bool {
		if found {
			return false
		}
		if id, ok := n.(*ast.Ident); ok && vars[id.Name] {
			found = true
			return false
		}
		return true
	})
	return found
}

func countReturns(body *ast.BlockStmt) int {
	n := 0
	ast.Inspect(body, func(node ast.Node) bool {
		if _, ok := node.(*ast.FuncLit); ok {
			return false
		}
		if _, ok := node.(*ast.ReturnStmt); ok {
			n++
		}
		return true
	})
	return n
}

func hasConditionalReturn(body *ast.BlockStmt) bool {
	found := false
	ast.Inspect(body, func(node ast.Node) bool {
		if found {
			return false
		}
		if _, ok := node.(*ast.FuncLit); ok {
			return false
		}
		if ifs, ok := node.(*ast.IfStmt); ok {
			if countReturns(ifs.Body) > 0 {
				found = true
				return false
			}
		}
		return true
	})
	return found
}
