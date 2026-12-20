// SPDX-License-Identifier: Apache-2.0

package structcheck

import (
	"fmt"
	"go/ast"
	"go/token"

	"github.com/NullPunktsystems/syubil/pkg/report"
)

const (
	kindShadowedErr    = "structcheck_shadowed_err"
	kindUnkeyedLiteral = "structcheck_unkeyed_literal"
	kindRangeMutation  = "structcheck_range_mutation"
)

func checkFileStruct(fset *token.FileSet, pkgName string, f *ast.File, im importMap) []report.Finding {
	var out []report.Finding

	// Check package-level declarations for unkeyed external literals.
	for _, decl := range f.Decls {
		switch d := decl.(type) {
		case *ast.GenDecl:
			out = append(out, checkUnkeyedLiterals(fset, pkgName, "", d, im)...)
		case *ast.FuncDecl:
			fnName := formatFuncName(d)
			if d.Body == nil {
				continue
			}
			// Rule 2: Unkeyed external composite literals inside function body.
			out = append(out, checkUnkeyedLiterals(fset, pkgName, fnName, d.Body, im)...)
			// Rule 1: Shadowed err variables.
			out = append(out, checkShadowedErr(fset, pkgName, fnName, d.Type, d.Body)...)
			// Rule 3: Inconsistent slice/map mutation during range.
			out = append(out, checkRangeMutations(fset, pkgName, fnName, d.Body)...)
		}
	}

	return out
}

// Rule 2: Unkeyed struct composite literals from external packages.
func checkUnkeyedLiterals(fset *token.FileSet, pkgName, fnName string, root ast.Node, im importMap) []report.Finding {
	var out []report.Finding
	ast.Inspect(root, func(n ast.Node) bool {
		cl, ok := n.(*ast.CompositeLit)
		if !ok || cl.Type == nil || len(cl.Elts) == 0 {
			return true
		}
		sel, ok := cl.Type.(*ast.SelectorExpr)
		if !ok || sel.Sel == nil {
			return true
		}
		pkgPath := im.pkgPathOf(sel.X)
		if pkgPath == "" {
			return true
		}
		hasUnkeyed := false
		for _, elt := range cl.Elts {
			if _, isKV := elt.(*ast.KeyValueExpr); !isKV {
				hasUnkeyed = true
				break
			}
		}
		if hasUnkeyed {
			typeName := fmt.Sprintf("%s.%s", sel.X.(*ast.Ident).Name, sel.Sel.Name)
			out = append(out, makeFinding(
				fset, kindUnkeyedLiteral, pkgName, fnName, cl.Pos(), report.SeverityWarning,
				fmt.Sprintf("composite literal of external type %s uses unkeyed fields", typeName),
				fmt.Sprintf("use explicit field names in %s{Field: value, ...}", typeName),
			))
		}
		return true
	})
	return out
}

// Rule 1: Shadowed `err` variable in nested blocks.
func checkShadowedErr(fset *token.FileSet, pkgName, fnName string, ftype *ast.FuncType, body *ast.BlockStmt) []report.Finding {
	var out []report.Finding

	namedErrReturn := false
	outerErrInScope := false
	if ftype != nil {
		if ftype.Results != nil {
			for _, field := range ftype.Results.List {
				for _, name := range field.Names {
					if name.Name == "err" {
						namedErrReturn = true
						outerErrInScope = true
					}
				}
			}
		}
		if ftype.Params != nil {
			for _, field := range ftype.Params.List {
				for _, name := range field.Names {
					if name.Name == "err" {
						outerErrInScope = true
					}
				}
			}
		}
	}

	var walkBlock func(stmts []ast.Stmt, outerHasErr bool, depth int)
	walkBlock = func(stmts []ast.Stmt, outerHasErr bool, depth int) {
		hasErr := outerHasErr
		for i, s := range stmts {
			rest := stmts[i+1:]
			switch st := s.(type) {
			case *ast.DeclStmt:
				if declaresErrVar(st) {
					if outerHasErr && depth > 0 && (namedErrReturn || stmtsReferenceErr(rest)) {
						out = append(out, makeFinding(
							fset, kindShadowedErr, pkgName, fnName, st.Pos(), report.SeverityError,
							"var err declaration shadows outer err variable",
							"reuse the outer err variable with = instead of redeclaring it",
						))
					}
					hasErr = true
				}
			case *ast.AssignStmt:
				if st.Tok == token.DEFINE && definesErr(st) {
					if outerHasErr && depth > 0 {
						// Flag when inside a nested block and either outer err is a named return
						// or outer err is used/returned after this block.
						out = append(out, makeFinding(
							fset, kindShadowedErr, pkgName, fnName, st.Pos(), report.SeverityError,
							"short variable declaration := shadows outer err variable",
							"declare other variables beforehand and assign with = to avoid shadowing outer err",
						))
					}
					hasErr = true
				}
			case *ast.BlockStmt:
				innerOuter := hasErr && (namedErrReturn || stmtsReferenceErr(rest))
				walkBlock(st.List, innerOuter, depth+1)
			case *ast.IfStmt:
				innerOuter := hasErr && (namedErrReturn || stmtsReferenceErr(rest))
				if st.Init != nil {
					if as, ok := st.Init.(*ast.AssignStmt); ok && as.Tok == token.DEFINE && definesErr(as) {
						if innerOuter {
							out = append(out, makeFinding(
								fset, kindShadowedErr, pkgName, fnName, as.Pos(), report.SeverityError,
								"if-init short declaration shadows outer err variable that is later referenced or returned",
								"avoid shadowing outer err in nested if-init when outer err is returned afterwards",
							))
						}
					}
				}
				walkBlock(st.Body.List, innerOuter, depth+1)
				if st.Else != nil {
					if eb, ok := st.Else.(*ast.BlockStmt); ok {
						walkBlock(eb.List, innerOuter, depth+1)
					} else {
						walkBlock([]ast.Stmt{st.Else}, innerOuter, depth+1)
					}
				}
			case *ast.ForStmt:
				innerOuter := hasErr && (namedErrReturn || stmtsReferenceErr(rest))
				walkBlock(st.Body.List, innerOuter, depth+1)
			case *ast.RangeStmt:
				innerOuter := hasErr && (namedErrReturn || stmtsReferenceErr(rest))
				walkBlock(st.Body.List, innerOuter, depth+1)
			case *ast.SwitchStmt:
				innerOuter := hasErr && (namedErrReturn || stmtsReferenceErr(rest))
				walkBlock(st.Body.List, innerOuter, depth+1)
			case *ast.TypeSwitchStmt:
				innerOuter := hasErr && (namedErrReturn || stmtsReferenceErr(rest))
				walkBlock(st.Body.List, innerOuter, depth+1)
			case *ast.CaseClause:
				walkBlock(st.Body, hasErr, depth)
			case *ast.SelectStmt:
				innerOuter := hasErr && (namedErrReturn || stmtsReferenceErr(rest))
				walkBlock(st.Body.List, innerOuter, depth+1)
			case *ast.CommClause:
				walkBlock(st.Body, hasErr, depth)
			case *ast.LabeledStmt:
				walkBlock([]ast.Stmt{st.Stmt}, hasErr, depth)
			}
		}
	}

	walkBlock(body.List, outerErrInScope, 0)
	return out
}

func declaresErrVar(ds *ast.DeclStmt) bool {
	gd, ok := ds.Decl.(*ast.GenDecl)
	if !ok || gd.Tok != token.VAR {
		return false
	}
	for _, spec := range gd.Specs {
		vs, ok := spec.(*ast.ValueSpec)
		if !ok {
			continue
		}
		for _, n := range vs.Names {
			if n.Name == "err" {
				return true
			}
		}
	}
	return false
}

func definesErr(as *ast.AssignStmt) bool {
	for _, lhs := range as.Lhs {
		if id, ok := lhs.(*ast.Ident); ok && id.Name == "err" {
			return true
		}
	}
	return false
}

func stmtsReferenceErr(stmts []ast.Stmt) bool {
	found := false
	for _, s := range stmts {
		ast.Inspect(s, func(n ast.Node) bool {
			if found {
				return false
			}
			if _, ok := n.(*ast.FuncLit); ok {
				return false
			}
			if id, ok := n.(*ast.Ident); ok && id.Name == "err" {
				found = true
				return false
			}
			return true
		})
		if found {
			return true
		}
	}
	return false
}

// Rule 3: Inconsistent slice/map mutation during for-range iteration.
func checkRangeMutations(fset *token.FileSet, pkgName, fnName string, body *ast.BlockStmt) []report.Finding {
	var out []report.Finding

	ast.Inspect(body, func(n ast.Node) bool {
		rs, ok := n.(*ast.RangeStmt)
		if !ok || rs.Body == nil {
			return true
		}
		target := exprKey(rs.X)
		if target == "" {
			return true
		}
		keyVar := ""
		if id, ok := rs.Key.(*ast.Ident); ok && id.Name != "_" {
			keyVar = id.Name
		}

		ast.Inspect(rs.Body, func(inner ast.Node) bool {
			if _, ok := inner.(*ast.FuncLit); ok {
				return false
			}
			switch st := inner.(type) {
			case *ast.AssignStmt:
				for i, lhs := range st.Lhs {
					// Case A: target = append(target, ...) or target = target[...]
					if exprKey(lhs) == target && i < len(st.Rhs) {
						rhs := st.Rhs[i]
						if isAppendTo(rhs, target) {
							out = append(out, makeFinding(
								fset, kindRangeMutation, pkgName, fnName, st.Pos(), report.SeverityWarning,
								fmt.Sprintf("appending to %s while ranging over %s; newly appended elements are not visited", target, target),
								"iterate with an index loop (for i := 0; i < len(s); i++) or collect new elements into a separate slice",
							))
						} else if sl, ok := rhs.(*ast.SliceExpr); ok && exprKey(sl.X) == target {
							out = append(out, makeFinding(
								fset, kindRangeMutation, pkgName, fnName, st.Pos(), report.SeverityWarning,
								fmt.Sprintf("reslicing %s while ranging over %s causes inconsistent iteration", target, target),
								"collect surviving elements into a new slice or use an explicit index loop",
							))
						}
					}
					// Case B: target[otherKey] = val inside `for k := range target` (non-deterministic map insertion).
					if idx, ok := lhs.(*ast.IndexExpr); ok && exprKey(idx.X) == target {
						if keyVar != "" && !isSameIdent(idx.Index, keyVar) && !isIntLiteral(idx.Index) {
							out = append(out, makeFinding(
								fset, kindRangeMutation, pkgName, fnName, st.Pos(), report.SeverityWarning,
								fmt.Sprintf("mutating %s with key other than range key %q during range iteration is non-deterministic for maps", target, keyVar),
								"stage new entries in a separate map or slice and apply them after the range loop",
							))
						}
					}
				}
			case *ast.CallExpr:
				// Case C: delete(target, otherKey) inside `for k := range target`.
				if id, ok := st.Fun.(*ast.Ident); ok && id.Name == "delete" && len(st.Args) == 2 {
					if exprKey(st.Args[0]) == target && keyVar != "" && !isSameIdent(st.Args[1], keyVar) {
						out = append(out, makeFinding(
							fset, kindRangeMutation, pkgName, fnName, st.Pos(), report.SeverityWarning,
							fmt.Sprintf("deleting non-current key from %s during range iteration over %q", target, keyVar),
							"only delete the current range key or collect keys to delete after the loop",
						))
					}
				}
			}
			return true
		})
		return true
	})

	return out
}

func exprKey(e ast.Expr) string {
	switch x := e.(type) {
	case *ast.Ident:
		return x.Name
	case *ast.SelectorExpr:
		base := exprKey(x.X)
		if base == "" {
			return ""
		}
		return base + "." + x.Sel.Name
	}
	return ""
}

func isAppendTo(rhs ast.Expr, target string) bool {
	ce, ok := rhs.(*ast.CallExpr)
	if !ok || len(ce.Args) < 1 {
		return false
	}
	id, ok := ce.Fun.(*ast.Ident)
	if !ok || id.Name != "append" {
		return false
	}
	return exprKey(ce.Args[0]) == target
}

func isSameIdent(e ast.Expr, name string) bool {
	id, ok := e.(*ast.Ident)
	return ok && id.Name == name
}

func isIntLiteral(e ast.Expr) bool {
	lit, ok := e.(*ast.BasicLit)
	return ok && lit.Kind == token.INT
}
