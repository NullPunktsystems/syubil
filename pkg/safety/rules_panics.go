package safety

import (
	"fmt"
	"go/ast"
	"go/token"

	"github.com/NullPunktsystems/syubil/pkg/report"
)

// SYUBIL010: Panic-Prone Type Assertion & Writable-File Close/Write Prover.
// Detects:
//   - unchecked type assertions `v.(T)` without `, ok`
//   - ignored errors on Write/WriteString/Close of writable files (os.Create/CreateTemp/OpenFile)
//
// Nil-map writes are owned by pkg/nilflow (SYUBIL033).
// Hot-loop heap escapes and //syubil:no_alloc/zero_alloc are owned by pkg/alloccheck (SYUBIL011).
func checkPanicProne(fset *token.FileSet, pkgName, fnName string, fd *ast.FuncDecl) []report.Finding {
	var findings []report.Finding

	// Track which TypeAssertExpr nodes are safely bound with 2-value `, ok`.
	checkedAsserts := make(map[*ast.TypeAssertExpr]bool)
	writableFiles := make(map[string]bool)

	// Pass 1: find safe 2-value assertions and writable file handles.
	ast.Inspect(fd.Body, func(n ast.Node) bool {
		switch node := n.(type) {
		case *ast.AssignStmt:
			if len(node.Lhs) == 2 && len(node.Rhs) == 1 {
				if ta, ok := node.Rhs[0].(*ast.TypeAssertExpr); ok {
					checkedAsserts[ta] = true
				}
			}
			// Track writable file opens: f, err := os.Create(...) / os.CreateTemp(...) / os.OpenFile(...)
			if len(node.Rhs) == 1 && len(node.Lhs) >= 1 {
				if ce, ok := node.Rhs[0].(*ast.CallExpr); ok && isWritableFileOpen(ce) {
					if name := exprIdentName(node.Lhs[0]); name != "" && name != "_" {
						writableFiles[name] = true
					}
				}
			}

		case *ast.DeclStmt:
			gd, ok := node.Decl.(*ast.GenDecl)
			if !ok || gd.Tok != token.VAR {
				return true
			}
			for _, spec := range gd.Specs {
				vs, ok := spec.(*ast.ValueSpec)
				if !ok {
					continue
				}
				if len(vs.Names) == 2 && len(vs.Values) == 1 {
					if ta, ok := vs.Values[0].(*ast.TypeAssertExpr); ok {
						checkedAsserts[ta] = true
					}
				}
			}
		}
		return true
	})

	// Pass 2: flag unchecked type assertions and ignored writable-file Close/Write errors.
	ast.Inspect(fd.Body, func(n ast.Node) bool {
		switch node := n.(type) {
		case *ast.TypeAssertExpr:
			if node.Type == nil {
				return true // v.(type) inside a type switch is always safe
			}
			if !checkedAsserts[node] {
				findings = append(findings, makeFinding(
					fset, RulePanicProne, "unchecked_type_assert", pkgName, fnName, node.Pos(),
					report.SeverityError,
					"unchecked type assertion `v.(T)` panics if dynamic type does not match",
					"use comma-ok form `val, ok := v.(T)` and handle `!ok`",
				))
			}

		case *ast.ExprStmt:
			ce, ok := node.X.(*ast.CallExpr)
			if !ok {
				return true
			}
			if sel, ok := ce.Fun.(*ast.SelectorExpr); ok {
				if recv := exprIdentName(sel.X); writableFiles[recv] {
					switch sel.Sel.Name {
					case "Close", "Write", "WriteString":
						findings = append(findings, makeFinding(
							fset, RulePanicProne, "ignored_file_error", pkgName, fnName, node.Pos(),
							report.SeverityError,
							fmt.Sprintf("ignored error from writable file %s.%s() can hide silent data loss / disk-full failures", recv, sel.Sel.Name),
							fmt.Sprintf("check and handle the error returned by `%s.%s()`", recv, sel.Sel.Name),
						))
					}
				}
			}

		case *ast.DeferStmt:
			if sel, ok := node.Call.Fun.(*ast.SelectorExpr); ok && sel.Sel.Name == "Close" {
				if recv := exprIdentName(sel.X); writableFiles[recv] {
					findings = append(findings, makeFinding(
						fset, RulePanicProne, "ignored_file_close_error", pkgName, fnName, node.Pos(),
						report.SeverityWarning,
						fmt.Sprintf("`defer %s.Close()` discards flush/close error on writable file", recv),
						fmt.Sprintf("close %s explicitly and check its error before returning", recv),
					))
				}
			}
		}
		return true
	})

	return findings
}

func isWritableFileOpen(ce *ast.CallExpr) bool {
	if isSelectorCall(ce, "os", "Create") || isSelectorCall(ce, "os", "CreateTemp") {
		return true
	}
	if isSelectorCall(ce, "os", "OpenFile") && len(ce.Args) >= 2 {
		writable := false
		ast.Inspect(ce.Args[1], func(n ast.Node) bool {
			if sel, ok := n.(*ast.SelectorExpr); ok {
				switch sel.Sel.Name {
				case "O_WRONLY", "O_RDWR", "O_CREATE", "O_APPEND", "O_TRUNC":
					writable = true
					return false
				}
			}
			return true
		})
		return writable
	}
	return false
}
