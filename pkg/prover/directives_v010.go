// SPDX-License-Identifier: Apache-2.0

package prover

import (
	"fmt"
	"go/ast"
	"go/token"
	"strings"
)

var impurePackages = map[string]bool{
	"os":      true,
	"net":     true,
	"http":    true,
	"log":     true,
	"syscall": true,
	"exec":    true,
	"io":      true,
}

var impureFmtFuncs = map[string]bool{
	"Print":   true,
	"Printf":  true,
	"Println": true,
	"Fprint":  true,
	"Fprintf": true,
	"Fprintln": true,
	"Scan":    true,
	"Scanf":   true,
	"Scanln":  true,
}

func (a *funcAnalyzer) checkV010Directives() {
	if a.fn == nil || a.fn.Body == nil {
		return
	}
	if a.fc.Pure {
		a.checkPureContract()
	}
	if a.fc.NoPanic {
		a.checkNoPanicContract()
	}
}

func (a *funcAnalyzer) checkPureContract() {
	a.checks++
	// Collect locally declared variable names (params, recv, named returns, local decls/short assigns).
	localVars := make(map[string]bool)
	addFieldNames := func(fl *ast.FieldList) {
		if fl == nil {
			return
		}
		for _, f := range fl.List {
			for _, nm := range f.Names {
				localVars[nm.Name] = true
			}
		}
	}
	addFieldNames(a.fn.Recv)
	if a.fn.Type != nil {
		addFieldNames(a.fn.Type.Params)
		addFieldNames(a.fn.Type.Results)
	}
	ast.Inspect(a.fn.Body, func(n ast.Node) bool {
		switch x := n.(type) {
		case *ast.ValueSpec:
			for _, nm := range x.Names {
				localVars[nm.Name] = true
			}
		case *ast.AssignStmt:
			if x.Tok == token.DEFINE {
				for _, lhs := range x.Lhs {
					if id, ok := lhs.(*ast.Ident); ok {
						localVars[id.Name] = true
					}
				}
			}
		case *ast.RangeStmt:
			if id, ok := x.Key.(*ast.Ident); ok && x.Tok == token.DEFINE {
				localVars[id.Name] = true
			}
			if id, ok := x.Value.(*ast.Ident); ok && x.Tok == token.DEFINE {
				localVars[id.Name] = true
			}
		}
		return true
	})

	ast.Inspect(a.fn.Body, func(n ast.Node) bool {
		switch x := n.(type) {
		case *ast.GoStmt:
			a.addFinding(x.Pos(), "pure", "pure function launches a goroutine", "")
		case *ast.SendStmt:
			a.addFinding(x.Pos(), "pure", "pure function sends on a channel", "")
		case *ast.UnaryExpr:
			if x.Op == token.ARROW {
				a.addFinding(x.Pos(), "pure", "pure function receives from a channel", "")
			}
		case *ast.AssignStmt:
			if x.Tok != token.DEFINE {
				for _, lhs := range x.Lhs {
					if id, ok := lhs.(*ast.Ident); ok && id.Name != "_" && !localVars[id.Name] {
						a.addFinding(x.Pos(), "pure", fmt.Sprintf("pure function mutates non-local variable %q", id.Name), "")
					}
				}
			}
		case *ast.IncDecStmt:
			if id, ok := x.X.(*ast.Ident); ok && !localVars[id.Name] {
				a.addFinding(x.Pos(), "pure", fmt.Sprintf("pure function mutates non-local variable %q", id.Name), "")
			}
		case *ast.CallExpr:
			if sel, ok := x.Fun.(*ast.SelectorExpr); ok {
				if pkgID, ok := sel.X.(*ast.Ident); ok {
					if impurePackages[pkgID.Name] {
						a.addFinding(x.Pos(), "pure", fmt.Sprintf("pure function performs I/O via %s.%s", pkgID.Name, sel.Sel.Name), "")
					} else if pkgID.Name == "fmt" && impureFmtFuncs[sel.Sel.Name] {
						a.addFinding(x.Pos(), "pure", fmt.Sprintf("pure function performs I/O via fmt.%s", sel.Sel.Name), "")
					}
				}
			}
		}
		return true
	})
}

func (a *funcAnalyzer) checkNoPanicContract() {
	a.checks++
	ast.Inspect(a.fn.Body, func(n ast.Node) bool {
		ce, ok := n.(*ast.CallExpr)
		if !ok {
			return true
		}
		switch fn := ce.Fun.(type) {
		case *ast.Ident:
			if fn.Name == "panic" {
				a.addFinding(ce.Pos(), "no_panic", "function marked //syubil:no_panic calls panic()", "")
			}
		case *ast.SelectorExpr:
			if strings.HasPrefix(fn.Sel.Name, "Must") {
				a.addFinding(ce.Pos(), "no_panic", fmt.Sprintf("function marked //syubil:no_panic calls panicking helper %s()", fn.Sel.Name), "")
			}
		}
		return true
	})
}
