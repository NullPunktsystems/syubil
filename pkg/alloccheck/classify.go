// SPDX-License-Identifier: Apache-2.0

package alloccheck

import (
	"fmt"
	"go/ast"
	"go/token"
	"strconv"
)

func (a *allocAnalyzer) inferExprKind(e ast.Expr) varKind {
	if e == nil {
		return varUnknown
	}
	switch v := e.(type) {
	case *ast.BasicLit:
		switch v.Kind {
		case token.STRING:
			return varString
		case token.INT, token.FLOAT, token.IMAG, token.CHAR:
			return varNumeric
		}
	case *ast.Ident:
		if k, ok := a.vars[v.Name]; ok {
			return k
		}
	case *ast.IndexExpr:
		if id, ok := v.X.(*ast.Ident); ok {
			if ek, ok := a.elemKinds[id.Name]; ok && ek != varUnknown {
				return ek
			}
		}
	case *ast.CompositeLit:
		return classifyType(v.Type)
	case *ast.CallExpr:
		if id, ok := v.Fun.(*ast.Ident); ok {
			switch id.Name {
			case "make":
				if len(v.Args) > 0 {
					return classifyType(v.Args[0])
				}
			case "string":
				return varString
			case "len", "cap", "int", "int64", "int32", "uint", "uint64", "float64", "float32":
				return varNumeric
			}
		}
		if isByteSliceType(v.Fun) {
			return varByteSlice
		}
	case *ast.BinaryExpr:
		kx := a.inferExprKind(v.X)
		ky := a.inferExprKind(v.Y)
		if kx == varString || ky == varString {
			return varString
		}
		if kx == varNumeric || ky == varNumeric {
			return varNumeric
		}
	case *ast.ParenExpr:
		return a.inferExprKind(v.X)
	}
	return varUnknown
}

func classifyType(e ast.Expr) varKind {
	if e == nil {
		return varUnknown
	}
	switch t := e.(type) {
	case *ast.ArrayType:
		if t.Len == nil {
			if id, ok := t.Elt.(*ast.Ident); ok && (id.Name == "byte" || id.Name == "uint8") {
				return varByteSlice
			}
			if isAnyType(t.Elt) {
				return varAny
			}
			return varSlice
		}
		return varOther
	case *ast.MapType:
		if isAnyType(t.Value) {
			return varAny
		}
		return varMap
	case *ast.InterfaceType:
		if t.Methods == nil || len(t.Methods.List) == 0 {
			return varAny
		}
		return varOther
	case *ast.Ident:
		switch t.Name {
		case "string":
			return varString
		case "any":
			return varAny
		case "int", "int8", "int16", "int32", "int64",
			"uint", "uint8", "uint16", "uint32", "uint64", "uintptr",
			"float32", "float64", "complex64", "complex128", "byte", "rune":
			return varNumeric
		}
	}
	return varOther
}

func classifyElemType(e ast.Expr) varKind {
	if e == nil {
		return varUnknown
	}
	switch t := e.(type) {
	case *ast.ArrayType:
		return classifyType(t.Elt)
	case *ast.MapType:
		return classifyType(t.Value)
	}
	return varUnknown
}

func isAnyType(e ast.Expr) bool {
	if id, ok := e.(*ast.Ident); ok && id.Name == "any" {
		return true
	}
	if it, ok := e.(*ast.InterfaceType); ok && (it.Methods == nil || len(it.Methods.List) == 0) {
		return true
	}
	return false
}

func isByteSliceType(e ast.Expr) bool {
	at, ok := e.(*ast.ArrayType)
	if !ok || at.Len != nil {
		return false
	}
	id, ok := at.Elt.(*ast.Ident)
	return ok && (id.Name == "byte" || id.Name == "uint8")
}

func isByteSliceExpr(e ast.Expr, vars map[string]varKind) bool {
	switch v := e.(type) {
	case *ast.Ident:
		return vars[v.Name] == varByteSlice
	case *ast.SliceExpr:
		return isByteSliceExpr(v.X, vars)
	}
	return false
}

func isStringLit(e ast.Expr) bool {
	bl, ok := e.(*ast.BasicLit)
	return ok && bl.Kind == token.STRING
}

func isConstStringExpr(e ast.Expr) bool {
	switch v := e.(type) {
	case *ast.BasicLit:
		return v.Kind == token.STRING
	case *ast.BinaryExpr:
		return v.Op == token.ADD && isConstStringExpr(v.X) && isConstStringExpr(v.Y)
	case *ast.ParenExpr:
		return isConstStringExpr(v.X)
	}
	return false
}

// isZeroAllocStringConv returns true for Go compiler-optimized zero-alloc `string(b)` forms:
//   - map lookup: `m[string(b)]`
//   - equality comparison: `string(b) == "lit"` or `string(b) != "lit"`
func isZeroAllocStringConv(ce *ast.CallExpr, parent ast.Node) bool {
	switch p := parent.(type) {
	case *ast.IndexExpr:
		return p.Index == ce
	case *ast.BinaryExpr:
		if p.Op == token.EQL || p.Op == token.NEQ {
			if p.X == ce && isStringLit(p.Y) {
				return true
			}
			if p.Y == ce && isStringLit(p.X) {
				return true
			}
		}
	}
	return false
}

func isIdentCall(ce *ast.CallExpr, name string) bool {
	id, ok := ce.Fun.(*ast.Ident)
	return ok && id.Name == name
}

func isUnpreallocatedSliceInit(e ast.Expr) bool {
	if e == nil {
		return false
	}
	switch v := e.(type) {
	case *ast.CompositeLit:
		if at, ok := v.Type.(*ast.ArrayType); ok && at.Len == nil && len(v.Elts) == 0 {
			return true
		}
	case *ast.CallExpr:
		if isIdentCall(v, "make") && len(v.Args) == 2 {
			if at, ok := v.Args[0].(*ast.ArrayType); ok && at.Len == nil {
				if bl, ok := v.Args[1].(*ast.BasicLit); ok && bl.Kind == token.INT && bl.Value == "0" {
					return true
				}
			}
		}
	}
	return false
}

func isPreallocatedSliceInit(e ast.Expr) bool {
	ce, ok := e.(*ast.CallExpr)
	if !ok || !isIdentCall(ce, "make") || len(ce.Args) < 2 {
		return false
	}
	if at, ok := ce.Args[0].(*ast.ArrayType); ok && at.Len == nil {
		if len(ce.Args) >= 3 {
			return true
		}
		if bl, ok := ce.Args[1].(*ast.BasicLit); !ok || bl.Value != "0" {
			return true
		}
	}
	return false
}

func extractForBound(s *ast.ForStmt) string {
	be, ok := s.Cond.(*ast.BinaryExpr)
	if !ok {
		return ""
	}
	if be.Op != token.LSS && be.Op != token.LEQ {
		return ""
	}
	switch y := be.Y.(type) {
	case *ast.Ident:
		return y.Name
	case *ast.BasicLit:
		if y.Kind == token.INT {
			if n, err := strconv.Atoi(y.Value); err == nil && n > 8 {
				return y.Value
			}
		}
	case *ast.CallExpr:
		if isIdentCall(y, "len") && len(y.Args) == 1 {
			if id, ok := y.Args[0].(*ast.Ident); ok {
				return "len(" + id.Name + ")"
			}
		}
	}
	return ""
}

func extractRangeBound(s *ast.RangeStmt) string {
	switch x := s.X.(type) {
	case *ast.Ident:
		return "len(" + x.Name + ")"
	case *ast.SelectorExpr:
		if id, ok := x.X.(*ast.Ident); ok && x.Sel != nil {
			return fmt.Sprintf("len(%s.%s)", id.Name, x.Sel.Name)
		}
	}
	return ""
}

func isNumericForLoop(s *ast.ForStmt) bool {
	if s.Post == nil {
		return false
	}
	if _, ok := s.Post.(*ast.IncDecStmt); ok {
		return true
	}
	if as, ok := s.Post.(*ast.AssignStmt); ok && (as.Tok == token.ADD_ASSIGN || as.Tok == token.SUB_ASSIGN) {
		return true
	}
	return false
}

func isNumericRange(s *ast.RangeStmt, vars map[string]varKind) bool {
	if bl, ok := s.X.(*ast.BasicLit); ok && bl.Kind == token.INT {
		return true
	}
	if id, ok := s.X.(*ast.Ident); ok && vars[id.Name] == varNumeric {
		return true
	}
	return false
}

func isErrNotNilCond(cond ast.Expr) bool {
	be, ok := cond.(*ast.BinaryExpr)
	if !ok || be.Op != token.NEQ {
		return false
	}
	isErr := func(e ast.Expr) bool {
		id, ok := e.(*ast.Ident)
		return ok && (id.Name == "err" || id.Name == "e")
	}
	isNil := func(e ast.Expr) bool {
		id, ok := e.(*ast.Ident)
		return ok && id.Name == "nil"
	}
	return (isErr(be.X) && isNil(be.Y)) || (isNil(be.X) && isErr(be.Y))
}
