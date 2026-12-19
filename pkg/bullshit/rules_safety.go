package bullshit

import (
	"fmt"
	"go/ast"
	"go/token"
	"strings"

	"github.com/NullPunktsystems/syubil/pkg/report"
)

// SYUBIL007: Unsafe Slice & Backing-Array Aliasing Prover.
// Detects:
//   - unsafe.Slice(ptr, n) with unguarded/overflow-prone length or alignment cast
//   - append(base[:k], ...) without 3-index slice cap base[:k:k] when assigned to
//     a different variable or returned (mutates caller's backing array!)
func checkUnsafeAndAliasing(fset *token.FileSet, pkgName, fnName string, fd *ast.FuncDecl) []report.Finding {
	var findings []report.Finding

	guardedVars := collectGuardedVars(fd.Body)

	// Walk statements to track assignment LHS vs append(base[:k], ...) aliasing.
	ast.Inspect(fd.Body, func(n ast.Node) bool {
		switch node := n.(type) {
		case *ast.CallExpr:
			if isSelectorCall(node, "unsafe", "Slice") && len(node.Args) == 2 {
				lenExpr := node.Args[1]
				if !isConstantLiteral(lenExpr) && !isExprGuardedAt(lenExpr, guardedVars, node.Pos()) {
					findings = append(findings, makeFinding(
						fset, RuleUnsafeAliasing, "unsafe_slice_bounds", pkgName, fnName, node.Pos(),
						report.SeverityError,
						"unsafe.Slice called with unguarded length expression (risk of len < 0 or len > MaxInt/sizeof(T) overflow)",
						"validate `n >= 0 && n <= math.MaxInt/int(unsafe.Sizeof(T{}))` before calling unsafe.Slice",
					))
				}
				if hasWiderAlignmentCast(node.Args[0]) && !hasAlignmentCheck(fd.Body) {
					findings = append(findings, makeFinding(
						fset, RuleUnsafeAliasing, "unsafe_slice_alignment", pkgName, fnName, node.Pos(),
						report.SeverityError,
						"unsafe.Slice casts pointer to wider-aligned type without verifying pointer alignment",
						"verify `uintptr(ptr)%unsafe.Alignof(T{}) == 0` before casting",
					))
				}
			}

		case *ast.AssignStmt:
			for i, rhs := range node.Rhs {
				ce, ok := rhs.(*ast.CallExpr)
				if !ok || !isIdentCall(ce, "append") || len(ce.Args) < 2 {
					continue
				}
				sl, ok := ce.Args[0].(*ast.SliceExpr)
				if !ok || sl.Slice3 || sl.High == nil {
					continue
				}
				baseName := exprIdentName(sl.X)
				if baseName == "" {
					continue
				}
				// Reassigning back to the same slice (`s = append(s[:k], ...)`) is idiomatic in-place mutation.
				if i < len(node.Lhs) && exprIdentName(node.Lhs[i]) == baseName {
					continue
				}
				findings = append(findings, makeFinding(
					fset, RuleUnsafeAliasing, "backing_array_aliasing", pkgName, fnName, ce.Pos(),
					report.SeverityError,
					fmt.Sprintf("append on 2-index subslice %s[:k] silently overwrites caller backing array", baseName),
					fmt.Sprintf("use a 3-index slice `%s[:k:k]` to cap capacity and force a fresh backing array", baseName),
				))
			}

		case *ast.ReturnStmt:
			for _, res := range node.Results {
				ce, ok := res.(*ast.CallExpr)
				if !ok || !isIdentCall(ce, "append") || len(ce.Args) < 2 {
					continue
				}
				sl, ok := ce.Args[0].(*ast.SliceExpr)
				if !ok || sl.Slice3 || sl.High == nil {
					continue
				}
				baseName := exprIdentName(sl.X)
				if baseName == "" {
					continue
				}
				findings = append(findings, makeFinding(
					fset, RuleUnsafeAliasing, "backing_array_aliasing", pkgName, fnName, ce.Pos(),
					report.SeverityError,
					fmt.Sprintf("returning append on 2-index subslice %s[:k] silently mutates backing array", baseName),
					fmt.Sprintf("use a 3-index slice `%s[:k:k]` to cap capacity", baseName),
				))
			}
		}
		return true
	})

	return findings
}

// SYUBIL009: Integer Overflow & Unbounded Allocation / Zip-Bomb Prover.
// Detects:
//   - make([]T, w*h) / make([]byte, w*h*4) without prior bounds/overflow guard
//   - io.ReadAll(r) on http.Response.Body, gzip/zlib/flate/zip readers without io.LimitReader
func checkAllocAndZipBomb(fset *token.FileSet, pkgName, fnName string, fd *ast.FuncDecl) []report.Finding {
	var findings []report.Finding

	guardedVars := collectGuardedVars(fd.Body)
	untrustedReaders := make(map[string]string) // varName -> source description
	limitedReaders := make(map[string]bool)

	ast.Inspect(fd.Body, func(n ast.Node) bool {
		switch node := n.(type) {
		case *ast.AssignStmt:
			if len(node.Rhs) == 1 && len(node.Lhs) >= 1 {
				lhsName := exprIdentName(node.Lhs[0])
				if lhsName == "" {
					return true
				}
				if ce, ok := node.Rhs[0].(*ast.CallExpr); ok {
					if isSelectorCall(ce, "io", "LimitReader") {
						limitedReaders[lhsName] = true
						delete(untrustedReaders, lhsName)
					} else if src := untrustedReaderSource(ce); src != "" {
						untrustedReaders[lhsName] = src
						delete(limitedReaders, lhsName)
					}
				} else if sel, ok := node.Rhs[0].(*ast.SelectorExpr); ok && sel.Sel.Name == "Body" {
					untrustedReaders[lhsName] = "HTTP Body"
					delete(limitedReaders, lhsName)
				}
			}

		case *ast.CallExpr:
			// 1. Unchecked multiplicative allocation: make([]T, a*b)
			if isIdentCall(node, "make") && len(node.Args) >= 2 {
				if _, isSlice := node.Args[0].(*ast.ArrayType); isSlice {
					for _, szArg := range node.Args[1:] {
						if hasVariableMultiply(szArg) && !isExprGuardedAt(szArg, guardedVars, node.Pos()) {
							findings = append(findings, makeFinding(
								fset, RuleAllocOverflow, "unchecked_mul_alloc", pkgName, fnName, node.Pos(),
								report.SeverityError,
								"slice allocation size multiplies unguarded variables (risk of integer overflow or OOM)",
								"check operand bounds (e.g. `w <= 0 || h <= 0 || w > maxW`) before multiplying in make()",
							))
							break
						}
					}
				}
			}

			// 2. Unbounded io.ReadAll / ioutil.ReadAll on untrusted/compressed reader.
			if (isSelectorCall(node, "io", "ReadAll") || isSelectorCall(node, "ioutil", "ReadAll")) && len(node.Args) == 1 {
				arg := node.Args[0]
				if isLimitedReaderExpr(arg, limitedReaders) {
					return true
				}
				if src := classifyUntrustedReadAllArg(arg, untrustedReaders); src != "" {
					findings = append(findings, makeFinding(
						fset, RuleAllocOverflow, "unbounded_read_all", pkgName, fnName, node.Pos(),
						report.SeverityError,
						fmt.Sprintf("unbounded io.ReadAll on %s without io.LimitReader (OOM / zip-bomb risk)", src),
						"wrap reader with `io.LimitReader(r, maxBytes)` before calling io.ReadAll",
					))
				}
			}
		}
		return true
	})

	return findings
}

func collectGuardedVars(body *ast.BlockStmt) map[string]token.Pos {
	guarded := make(map[string]token.Pos)
	ast.Inspect(body, func(n ast.Node) bool {
		ifs, ok := n.(*ast.IfStmt)
		if !ok {
			return true
		}
		ifPos := ifs.Pos()
		ast.Inspect(ifs.Cond, func(cn ast.Node) bool {
			if id, ok := cn.(*ast.Ident); ok {
				if prev, exists := guarded[id.Name]; !exists || ifPos < prev {
					guarded[id.Name] = ifPos
				}
			}
			return true
		})
		return true
	})
	return guarded
}

func isConstantLiteral(e ast.Expr) bool {
	switch x := e.(type) {
	case *ast.BasicLit:
		return true
	case *ast.ParenExpr:
		return isConstantLiteral(x.X)
	case *ast.UnaryExpr:
		return isConstantLiteral(x.X)
	case *ast.BinaryExpr:
		return isConstantLiteral(x.X) && isConstantLiteral(x.Y)
	}
	return false
}

func isExprGuardedAt(e ast.Expr, guarded map[string]token.Pos, usePos token.Pos) bool {
	hasVar := false
	allGuarded := true
	ast.Inspect(e, func(n ast.Node) bool {
		switch x := n.(type) {
		case *ast.CallExpr:
			// Skip function name ident (e.g. len(s), int(x)); inspect args only.
			for _, arg := range x.Args {
				if !isExprGuardedAt(arg, guarded, usePos) {
					allGuarded = false
				}
			}
			return false
		case *ast.Ident:
			// Ignore type names or built-ins if any.
			if x.Name == "int" || x.Name == "int64" || x.Name == "uint" || x.Name == "uint64" || x.Name == "uintptr" {
				return true
			}
			hasVar = true
			if gPos, ok := guarded[x.Name]; !ok || gPos >= usePos {
				allGuarded = false
			}
		}
		return true
	})
	return hasVar && allGuarded
}

func hasVariableMultiply(e ast.Expr) bool {
	found := false
	ast.Inspect(e, func(n ast.Node) bool {
		be, ok := n.(*ast.BinaryExpr)
		if ok && be.Op == token.MUL {
			if !isConstantLiteral(be.X) || !isConstantLiteral(be.Y) {
				found = true
				return false
			}
		}
		return true
	})
	return found
}

func hasWiderAlignmentCast(ptrExpr ast.Expr) bool {
	ce, ok := ptrExpr.(*ast.CallExpr)
	if !ok {
		return false
	}
	// Look for (*uint64)(unsafe.Pointer(...)) or (*float64)(...) or (*int64)(...) or (*uint32)(...)
	pe, ok := ce.Fun.(*ast.ParenExpr)
	if !ok {
		return false
	}
	se, ok := pe.X.(*ast.StarExpr)
	if !ok {
		return false
	}
	id, ok := se.X.(*ast.Ident)
	if !ok {
		return false
	}
	switch id.Name {
	case "uint16", "int16", "uint32", "int32", "float32", "uint64", "int64", "float64", "complex64", "complex128":
		return true
	}
	return false
}

func hasAlignmentCheck(body *ast.BlockStmt) bool {
	found := false
	ast.Inspect(body, func(n ast.Node) bool {
		if sel, ok := n.(*ast.SelectorExpr); ok && sel.Sel.Name == "Alignof" {
			found = true
			return false
		}
		if be, ok := n.(*ast.BinaryExpr); ok && (be.Op == token.REM || be.Op == token.AND) {
			if strings.Contains(exprToDebugString(be.X), "uintptr") {
				found = true
				return false
			}
		}
		return true
	})
	return found
}

func exprToDebugString(e ast.Expr) string {
	switch x := e.(type) {
	case *ast.Ident:
		return x.Name
	case *ast.CallExpr:
		return exprToDebugString(x.Fun)
	case *ast.SelectorExpr:
		return exprToDebugString(x.X) + "." + x.Sel.Name
	}
	return ""
}

func untrustedReaderSource(ce *ast.CallExpr) string {
	sel, ok := ce.Fun.(*ast.SelectorExpr)
	if !ok {
		return ""
	}
	if id, ok := sel.X.(*ast.Ident); ok {
		switch id.Name + "." + sel.Sel.Name {
		case "gzip.NewReader":
			return "gzip.Reader"
		case "zlib.NewReader":
			return "zlib.Reader"
		case "flate.NewReader":
			return "flate.Reader"
		}
	}
	// zip.File.Open()
	if sel.Sel.Name == "Open" {
		if id, ok := sel.X.(*ast.Ident); ok {
			low := strings.ToLower(id.Name)
			if strings.Contains(low, "zip") || strings.Contains(low, "zf") || strings.Contains(low, "entry") {
				return "zip.File"
			}
		}
	}
	return ""
}

func isLimitedReaderExpr(e ast.Expr, limitedVars map[string]bool) bool {
	if id, ok := e.(*ast.Ident); ok && limitedVars[id.Name] {
		return true
	}
	if ce, ok := e.(*ast.CallExpr); ok && isSelectorCall(ce, "io", "LimitReader") {
		return true
	}
	return false
}

func classifyUntrustedReadAllArg(e ast.Expr, untrusted map[string]string) string {
	if sel, ok := e.(*ast.SelectorExpr); ok && sel.Sel.Name == "Body" {
		return "HTTP Body"
	}
	if id, ok := e.(*ast.Ident); ok {
		if src, exists := untrusted[id.Name]; exists {
			return src
		}
	}
	return ""
}
