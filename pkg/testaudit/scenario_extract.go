// SPDX-License-Identifier: Apache-2.0

package testaudit

import (
	"fmt"
	"go/ast"
	"go/token"
	"strings"
)

// hasTableDrivenLoop reports whether body contains a Go table-driven test
// pattern (`[]struct{...}{...}` iterated with `for ... range`).
func hasTableDrivenLoop(body *ast.BlockStmt) bool {
	hasTable := false
	hasRange := false
	ast.Inspect(body, func(n ast.Node) bool {
		switch x := n.(type) {
		case *ast.CompositeLit:
			if arr, ok := x.Type.(*ast.ArrayType); ok {
				if _, isSt := arr.Elt.(*ast.StructType); isSt && len(x.Elts) >= 2 {
					hasTable = true
				}
			}
		case *ast.RangeStmt:
			hasRange = true
		}
		return !(hasTable && hasRange)
	})
	return hasTable && hasRange
}

// extractScenarioDirective synthesizes a compact `//syubil:scenario <name>: ...`
// directive from a pure in-memory unit test (constructor + method calls + assertions).
func extractScenarioDirective(fset *token.FileSet, testName string, body *ast.BlockStmt, pidx *pkgIndex) string {
	var steps []string
	for _, stmt := range body.List {
		switch s := stmt.(type) {
		case *ast.ExprStmt:
			// Skip t.Parallel() / t.Helper()
			if call, ok := s.X.(*ast.CallExpr); ok {
				if sel, ok := call.Fun.(*ast.SelectorExpr); ok {
					if id, ok := sel.X.(*ast.Ident); ok && id.Name == "t" {
						continue
					}
				}
			}
			raw := cleanSingleLine(exprStr(fset, s.X), pidx)
			if raw != "" && len(raw) <= 120 {
				steps = append(steps, raw)
			}
		case *ast.AssignStmt:
			raw := cleanSingleLine(stmtStr(fset, s), pidx)
			if raw != "" && len(raw) <= 120 {
				steps = append(steps, raw)
			}
		case *ast.IfStmt:
			if !containsTestFail(s.Body) {
				continue
			}
			if as, ok := s.Init.(*ast.AssignStmt); ok {
				if raw := cleanSingleLine(stmtStr(fset, as), pidx); raw != "" && len(raw) <= 120 {
					steps = append(steps, raw)
				}
			}
			if cond := invertCondition(fset, s.Cond, pidx); cond != "" && len(cond) <= 120 {
				steps = append(steps, "assert "+cond)
			}
		}
		if len(steps) >= 6 {
			break
		}
	}
	if len(steps) == 0 {
		return ""
	}
	scName := strings.TrimPrefix(testName, "Test")
	if scName == "" {
		scName = testName
	}
	return fmt.Sprintf("//syubil:scenario %s: %s", scName, strings.Join(steps, "; "))
}

func invertCondition(fset *token.FileSet, cond ast.Expr, pidx *pkgIndex) string {
	switch c := cond.(type) {
	case *ast.BinaryExpr:
		invOp := ""
		switch c.Op {
		case token.EQL:
			invOp = "!="
		case token.NEQ:
			invOp = "=="
		case token.LSS:
			invOp = ">="
		case token.LEQ:
			invOp = ">"
		case token.GTR:
			invOp = "<="
		case token.GEQ:
			invOp = "<"
		}
		if invOp != "" {
			return fmt.Sprintf("%s %s %s", cleanSingleLine(exprStr(fset, c.X), pidx), invOp, cleanSingleLine(exprStr(fset, c.Y), pidx))
		}
	case *ast.UnaryExpr:
		if c.Op == token.NOT {
			return cleanSingleLine(exprStr(fset, c.X), pidx)
		}
	}
	return "!(" + cleanSingleLine(exprStr(fset, cond), pidx) + ")"
}

func stmtStr(fset *token.FileSet, s ast.Stmt) string {
	return nodeStr(fset, s)
}

func cleanSingleLine(s string, pidx *pkgIndex) string {
	s = strings.Join(strings.Fields(s), " ")
	if pidx != nil && pidx.pkgName != "" {
		s = strings.ReplaceAll(s, pidx.pkgName+".", "")
	}
	return s
}

func isStaticSafetyTest(testName string, body *ast.BlockStmt) bool {
	lower := strings.ToLower(testName)
	for _, kw := range []string{"nil", "bounds", "oob", "divzero", "dividebyzero", "overflow", "underflow", "nan", "inf"} {
		if strings.Contains(lower, kw) && isPanicOrBoundsCheckOnly(body) {
			return true
		}
	}
	return false
}
