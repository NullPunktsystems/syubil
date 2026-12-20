// SPDX-License-Identifier: Apache-2.0

package pitfall

import (
	"fmt"
	"go/ast"
	"go/token"
	"strconv"

	"github.com/NullPunktsystems/syubil/pkg/report"
)

const (
	kindRawNanosecondDuration = "pitfall_raw_nanosecond_duration"
	kindNonDetMapReturn       = "pitfall_nondet_map_return"
)

// checkRawNanosecondDuration flags bare positive integer literals passed as
// time.Duration to time.Sleep, time.NewTimer, time.NewTicker, time.After,
// time.AfterFunc, and context.WithTimeout.
func checkRawNanosecondDuration(fset *token.FileSet, pkgName, fnName string, ce *ast.CallExpr) (report.Finding, bool) {
	sel, ok := ce.Fun.(*ast.SelectorExpr)
	if !ok {
		return report.Finding{}, false
	}
	pkgID, ok := sel.X.(*ast.Ident)
	if !ok {
		return report.Finding{}, false
	}

	durIdx := -1
	switch pkgID.Name {
	case "time":
		switch sel.Sel.Name {
		case "Sleep", "NewTimer", "NewTicker", "After", "AfterFunc":
			durIdx = 0
		}
	case "context":
		if sel.Sel.Name == "WithTimeout" {
			durIdx = 1
		}
	}
	if durIdx < 0 || len(ce.Args) <= durIdx {
		return report.Finding{}, false
	}

	bl, ok := ce.Args[durIdx].(*ast.BasicLit)
	if !ok || bl.Kind != token.INT {
		return report.Finding{}, false
	}
	val, err := strconv.ParseInt(bl.Value, 0, 64)
	if err != nil || val <= 0 {
		return report.Finding{}, false
	}
	return makeFinding(fset, pkgName, fnName, bl.Pos(), kindRawNanosecondDuration,
		report.StatusWarning, report.SeverityWarning,
		fmt.Sprintf("%s.%s receives raw integer %d (%d nanoseconds), missing time unit multiplier",
			pkgID.Name, sel.Sel.Name, val, val),
		fmt.Sprintf("Multiply by an explicit unit such as `%d * time.Millisecond` or `%d * time.Second`.", val, val)), true
}

// collectMapVars collects names of parameters and local variables known to have map type.
func collectMapVars(fn *ast.FuncDecl) map[string]bool {
	maps := make(map[string]bool)
	if fn.Type != nil && fn.Type.Params != nil {
		for _, p := range fn.Type.Params.List {
			if _, isMap := p.Type.(*ast.MapType); isMap {
				for _, nm := range p.Names {
					maps[nm.Name] = true
				}
			}
		}
	}
	if fn.Body != nil {
		ast.Inspect(fn.Body, func(n ast.Node) bool {
			switch x := n.(type) {
			case *ast.ValueSpec:
				if _, isMap := x.Type.(*ast.MapType); isMap {
					for _, nm := range x.Names {
						maps[nm.Name] = true
					}
				}
			case *ast.AssignStmt:
				for i, rhs := range x.Rhs {
					if i >= len(x.Lhs) {
						continue
					}
					id, ok := x.Lhs[i].(*ast.Ident)
					if !ok {
						continue
					}
					if isMapExpr(rhs) {
						maps[id.Name] = true
					}
				}
			}
			return true
		})
	}
	return maps
}

func isMapExpr(e ast.Expr) bool {
	switch x := e.(type) {
	case *ast.CompositeLit:
		_, ok := x.Type.(*ast.MapType)
		return ok
	case *ast.CallExpr:
		if id, ok := x.Fun.(*ast.Ident); ok && id.Name == "make" && len(x.Args) >= 1 {
			_, ok := x.Args[0].(*ast.MapType)
			return ok
		}
	}
	return false
}

// checkNonDetMapReturn flags `for k := range m { return k }` on a map variable
// where Go's randomized map iteration makes the returned element non-deterministic.
func checkNonDetMapReturn(fset *token.FileSet, pkgName, fnName string, rs *ast.RangeStmt, mapVars map[string]bool) (report.Finding, bool) {
	if rs.Body == nil || len(rs.Body.List) != 1 {
		return report.Finding{}, false
	}
	if _, isRet := rs.Body.List[0].(*ast.ReturnStmt); !isRet {
		return report.Finding{}, false
	}
	id, ok := rs.X.(*ast.Ident)
	if !ok || !mapVars[id.Name] {
		return report.Finding{}, false
	}
	return makeFinding(fset, pkgName, fnName, rs.Pos(), kindNonDetMapReturn,
		report.StatusWarning, report.SeverityWarning,
		fmt.Sprintf("returning directly from first iteration of map %q is non-deterministic because Go randomizes map iteration order", id.Name),
		"Sort keys deterministically before picking an element, or document if arbitrary selection is intentional."), true
}
