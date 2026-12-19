package bullshit

import (
	"fmt"
	"go/ast"
	"go/token"
	"strings"

	"github.com/NullPunktsystems/syubil/pkg/report"
)

// SYUBIL010: Panic-Prone Nil, Type Assertion & Writable-File Close/Write Prover.
// Detects:
//   - unchecked type assertions `v.(T)` without `, ok`
//   - writes to uninitialized nil maps (`var m map[K]V; m[k] = v`)
//   - ignored errors on Write/WriteString/Close of writable files (os.Create/CreateTemp/OpenFile)
func checkPanicProne(fset *token.FileSet, pkgName, fnName string, fd *ast.FuncDecl) []report.Finding {
	var findings []report.Finding

	// Track which TypeAssertExpr nodes are safely bound with 2-value `, ok`.
	checkedAsserts := make(map[*ast.TypeAssertExpr]bool)
	nilMaps := make(map[string]token.Pos)
	writableFiles := make(map[string]bool)

	// Pass 1: find safe 2-value assertions, nil-map declarations, and writable file handles.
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
			// Check for map initialization or nil-map write.
			for i, lhs := range node.Lhs {
				if idx, ok := lhs.(*ast.IndexExpr); ok {
					if mName := exprIdentName(idx.X); mName != "" {
						if _, isNil := nilMaps[mName]; isNil {
							findings = append(findings, makeFinding(
								fset, RulePanicProne, "nil_map_write", pkgName, fnName, idx.Pos(),
								report.SeverityError,
								fmt.Sprintf("assignment to entry in nil map %q will panic at runtime", mName),
								fmt.Sprintf("initialize with `%s = make(...)` before writing entries", mName),
							))
						}
					}
				} else if id, ok := lhs.(*ast.Ident); ok {
					// If m is assigned a non-nil value, remove from nilMaps.
					if i < len(node.Rhs) && !isNilIdent(node.Rhs[i]) {
						delete(nilMaps, id.Name)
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
				if _, isMap := vs.Type.(*ast.MapType); isMap && len(vs.Values) == 0 {
					for _, name := range vs.Names {
						nilMaps[name.Name] = name.Pos()
					}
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
		// Check if flags include O_WRONLY, O_RDWR, O_CREATE, or O_APPEND.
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

func isNilIdent(e ast.Expr) bool {
	id, ok := e.(*ast.Ident)
	return ok && id.Name == "nil"
}

// hasNoAllocDirective reports whether fd carries a //syubil:no_alloc or //prove:no_alloc comment.
func hasNoAllocDirective(fd *ast.FuncDecl) bool {
	if fd.Doc == nil {
		return false
	}
	for _, c := range fd.Doc.List {
		t := strings.TrimSpace(strings.TrimPrefix(c.Text, "//"))
		if t == "syubil:no_alloc" || t == "prove:no_alloc" ||
			strings.HasPrefix(t, "syubil:no_alloc ") || strings.HasPrefix(t, "prove:no_alloc ") {
			return true
		}
	}
	return false
}

// SYUBIL011: Static //syubil:no_alloc Prover.
// Flags heap-allocating operations inside functions annotated with //syubil:no_alloc.
func checkNoAlloc(fset *token.FileSet, pkgName, fnName string, fd *ast.FuncDecl) []report.Finding {
	var findings []report.Finding

	var walk func(n ast.Node, inLoop bool)
	walk = func(n ast.Node, inLoop bool) {
		if n == nil {
			return
		}
		switch node := n.(type) {
		case *ast.ForStmt:
			if node.Init != nil {
				walk(node.Init, inLoop)
			}
			if node.Cond != nil {
				walk(node.Cond, true)
			}
			if node.Post != nil {
				walk(node.Post, true)
			}
			walk(node.Body, true)
			return

		case *ast.RangeStmt:
			walk(node.X, inLoop)
			walk(node.Body, true)
			return

		case *ast.CallExpr:
			if isIdentCall(node, "make") {
				findings = append(findings, makeFinding(
					fset, RuleNoAlloc, "no_alloc_make", pkgName, fnName, node.Pos(),
					report.SeverityError,
					"make() allocates in function annotated //syubil:no_alloc",
					"reuse a caller-provided scratch buffer or pre-allocated slice",
				))
			} else if isIdentCall(node, "new") {
				findings = append(findings, makeFinding(
					fset, RuleNoAlloc, "no_alloc_new", pkgName, fnName, node.Pos(),
					report.SeverityError,
					"new() allocates in function annotated //syubil:no_alloc",
					"use a stack value or caller-provided pointer",
				))
			} else if isIdentCall(node, "append") {
				findings = append(findings, makeFinding(
					fset, RuleNoAlloc, "no_alloc_append", pkgName, fnName, node.Pos(),
					report.SeverityError,
					"append() may allocate on slice growth in function annotated //syubil:no_alloc",
					"write into a pre-sized slice by index",
				))
			} else if isAllocatingStdlibCall(node) {
				findings = append(findings, makeFinding(
					fset, RuleNoAlloc, "no_alloc_stdlib", pkgName, fnName, node.Pos(),
					report.SeverityError,
					"allocating formatting/string call in function annotated //syubil:no_alloc",
					"use strconv.Append* into a fixed-size byte buffer",
				))
			} else if isStringByteConversion(node) {
				findings = append(findings, makeFinding(
					fset, RuleNoAlloc, "no_alloc_conversion", pkgName, fnName, node.Pos(),
					report.SeverityError,
					"string/[]byte conversion allocates a copy in function annotated //syubil:no_alloc",
					"operate directly on []byte without converting to/from string",
				))
			}

		case *ast.BinaryExpr:
			if inLoop && node.Op == token.ADD && (isStringLit(node.X) || isStringLit(node.Y)) {
				findings = append(findings, makeFinding(
					fset, RuleNoAlloc, "no_alloc_string_concat", pkgName, fnName, node.Pos(),
					report.SeverityError,
					"string '+' concatenation in loop allocates in function annotated //syubil:no_alloc",
					"append bytes into a pre-allocated []byte buffer",
				))
			}

		case *ast.AssignStmt:
			if inLoop && node.Tok == token.ADD_ASSIGN && len(node.Rhs) == 1 && isStringLit(node.Rhs[0]) {
				findings = append(findings, makeFinding(
					fset, RuleNoAlloc, "no_alloc_string_concat", pkgName, fnName, node.Pos(),
					report.SeverityError,
					"string '+=' concatenation in loop allocates in function annotated //syubil:no_alloc",
					"append bytes into a pre-allocated []byte buffer",
				))
			}

		case *ast.FuncLit:
			if inLoop {
				findings = append(findings, makeFinding(
					fset, RuleNoAlloc, "no_alloc_closure_in_loop", pkgName, fnName, node.Pos(),
					report.SeverityError,
					"closure literal inside loop may allocate in function annotated //syubil:no_alloc",
					"hoist closure out of the loop or use a method/helper",
				))
			}
		}

		ast.Inspect(n, func(child ast.Node) bool {
			if child == n || child == nil {
				return true
			}
			walk(child, inLoop)
			return false
		})
	}

	walk(fd.Body, false)
	return findings
}

func isAllocatingStdlibCall(ce *ast.CallExpr) bool {
	sel, ok := ce.Fun.(*ast.SelectorExpr)
	if !ok {
		return false
	}
	id, ok := sel.X.(*ast.Ident)
	if !ok {
		return false
	}
	switch id.Name + "." + sel.Sel.Name {
	case "fmt.Sprintf", "fmt.Errorf", "fmt.Sprint", "fmt.Sprintln",
		"strings.Join", "strings.Repeat", "strings.ReplaceAll":
		return true
	}
	return false
}

func isStringByteConversion(ce *ast.CallExpr) bool {
	if len(ce.Args) != 1 {
		return false
	}
	if id, ok := ce.Fun.(*ast.Ident); ok && id.Name == "string" {
		return true
	}
	if at, ok := ce.Fun.(*ast.ArrayType); ok && at.Len == nil {
		if id, ok := at.Elt.(*ast.Ident); ok && id.Name == "byte" {
			return true
		}
	}
	return false
}

func isStringLit(e ast.Expr) bool {
	bl, ok := e.(*ast.BasicLit)
	return ok && bl.Kind == token.STRING
}
