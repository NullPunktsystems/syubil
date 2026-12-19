package sqlcheck

import (
	"fmt"
	"go/ast"
	"go/token"

	"github.com/NullPunktsystems/syubil/pkg/report"
)

type trackedRows struct {
	name     string
	pos      token.Pos
	closed   bool
	escaped  bool
	iterated bool
	errCheck bool
	nextPos  token.Pos
}

type trackedTx struct {
	name       string
	pos        token.Pos
	rolledBack bool
	escaped    bool
}

func checkFuncSQL(fset *token.FileSet, pkgName, fnName string, fd *ast.FuncDecl, imports importMap) []report.Finding {
	var out []report.Finding

	dynamicQueries := make(map[string]bool)
	rowsMap := make(map[string]*trackedRows)
	txMap := make(map[string]*trackedTx)

	ast.Inspect(fd.Body, func(n ast.Node) bool {
		if n == nil {
			return false
		}
		switch x := n.(type) {
		case *ast.AssignStmt:
			// Track dynamic SQL query strings (e.g. q := fmt.Sprintf(...) or q := "SELECT..." + id).
			if len(x.Lhs) == len(x.Rhs) {
				for i, lhs := range x.Lhs {
					if id, ok := lhs.(*ast.Ident); ok && id.Name != "_" {
						if isDynamicQueryExpr(x.Rhs[i], imports, dynamicQueries) {
							dynamicQueries[id.Name] = true
						}
					}
				}
			}
			// Track `rows, err := db.Query(...)` and `tx, err := db.Begin(...)`.
			if len(x.Rhs) == 1 && len(x.Lhs) >= 1 {
				if ce, ok := x.Rhs[0].(*ast.CallExpr); ok {
					if id, ok := x.Lhs[0].(*ast.Ident); ok && id.Name != "_" {
						if sel, ok := ce.Fun.(*ast.SelectorExpr); ok {
							switch sel.Sel.Name {
							case "Query", "QueryContext":
								rowsMap[id.Name] = &trackedRows{name: id.Name, pos: x.Pos()}
							case "Begin", "BeginTx":
								txMap[id.Name] = &trackedTx{name: id.Name, pos: x.Pos()}
							}
						}
					}
				}
			}

		case *ast.ReturnStmt:
			for _, r := range x.Results {
				markEscaped(r, rowsMap, txMap)
			}

		case *ast.ForStmt:
			if ce, ok := x.Cond.(*ast.CallExpr); ok {
				if sel, ok := ce.Fun.(*ast.SelectorExpr); ok && sel.Sel.Name == "Next" {
					if name := identName(sel.X); name != "" {
						if r, ok := rowsMap[name]; ok {
							r.iterated = true
							r.nextPos = x.Pos()
						}
					}
				}
			}

		case *ast.CallExpr:
			// Check if rows/tx is passed to a helper function (escapes ownership).
			for _, arg := range x.Args {
				markEscaped(arg, rowsMap, txMap)
			}

			sel, ok := x.Fun.(*ast.SelectorExpr)
			if !ok {
				return true
			}
			recvName := identName(sel.X)
			method := sel.Sel.Name

			// Track Close / Err / Rollback.
			if r, ok := rowsMap[recvName]; ok {
				switch method {
				case "Close":
					r.closed = true
				case "Err":
					r.errCheck = true
				}
			}
			if tx, ok := txMap[recvName]; ok {
				if method == "Rollback" {
					tx.rolledBack = true
				}
			}

			// 1. SQL injection check on Query/Exec/QueryRow/Prepare (+ *Context).
			qIdx := sqlQueryArgIndex(method, len(x.Args))
			if qIdx >= 0 && isDynamicQueryExpr(x.Args[qIdx], imports, dynamicQueries) {
				out = append(out, makeFinding(
					fset, "sql_injection", pkgName, fnName, x.Pos(), report.SeverityError,
					fmt.Sprintf("dynamic SQL query passed to %s() is vulnerable to SQL injection", method),
					"Use parameterized placeholders ($1, ?) and pass dynamic values as query arguments instead of string concatenation or fmt.Sprintf.",
				))
			}
		}
		return true
	})

	// 2 & 3. Unclosed *sql.Rows and missing rows.Err().
	for _, r := range rowsMap {
		if r.escaped {
			continue
		}
		if !r.closed {
			out = append(out, makeFinding(
				fset, "unclosed_sql_rows", pkgName, fnName, r.pos, report.SeverityError,
				fmt.Sprintf("*sql.Rows %q is never closed, leaking database connections", r.name),
				fmt.Sprintf("Add `defer %s.Close()` immediately after checking the query error.", r.name),
			))
		}
		if r.iterated && !r.errCheck {
			out = append(out, makeFinding(
				fset, "missing_rows_err", pkgName, fnName, r.nextPos, report.SeverityWarning,
				fmt.Sprintf("missing %s.Err() check after `for %s.Next()` loop", r.name, r.name),
				fmt.Sprintf("Check `if err := %s.Err(); err != nil { return err }` after the iteration loop.", r.name),
			))
		}
	}

	// 4. Unfinalized *sql.Tx (missing defer tx.Rollback()).
	for _, tx := range txMap {
		if tx.escaped {
			continue
		}
		if !tx.rolledBack {
			out = append(out, makeFinding(
				fset, "unfinalized_sql_tx", pkgName, fnName, tx.pos, report.SeverityError,
				fmt.Sprintf("*sql.Tx %q has no Rollback() call; early returns will leak open transactions", tx.name),
				fmt.Sprintf("Add `defer %s.Rollback()` immediately after Begin/BeginTx (a no-op after Commit).", tx.name),
			))
		}
	}

	return out
}

func sqlQueryArgIndex(method string, numArgs int) int {
	switch method {
	case "Query", "QueryRow", "Exec", "Prepare":
		if numArgs >= 1 {
			return 0
		}
	case "QueryContext", "QueryRowContext", "ExecContext", "PrepareContext":
		if numArgs >= 2 {
			return 1
		}
	}
	return -1
}

func isDynamicQueryExpr(e ast.Expr, imports importMap, dynamicVars map[string]bool) bool {
	if e == nil {
		return false
	}
	switch x := e.(type) {
	case *ast.ParenExpr:
		return isDynamicQueryExpr(x.X, imports, dynamicVars)
	case *ast.Ident:
		return dynamicVars[x.Name]
	case *ast.BinaryExpr:
		if x.Op == token.ADD {
			return !isAllConstString(x)
		}
	case *ast.CallExpr:
		if imports.matchCall(x, "fmt", "Sprintf") || imports.matchCall(x, "fmt", "Sprint") {
			return true
		}
	}
	return false
}

func isAllConstString(e ast.Expr) bool {
	switch x := e.(type) {
	case *ast.BasicLit:
		return x.Kind == token.STRING
	case *ast.ParenExpr:
		return isAllConstString(x.X)
	case *ast.BinaryExpr:
		return x.Op == token.ADD && isAllConstString(x.X) && isAllConstString(x.Y)
	}
	return false
}

func markEscaped(e ast.Expr, rowsMap map[string]*trackedRows, txMap map[string]*trackedTx) {
	if id, ok := e.(*ast.Ident); ok {
		if r, ok := rowsMap[id.Name]; ok {
			r.escaped = true
		}
		if tx, ok := txMap[id.Name]; ok {
			tx.escaped = true
		}
	}
}

func identName(e ast.Expr) string {
	if id, ok := e.(*ast.Ident); ok {
		return id.Name
	}
	return ""
}
