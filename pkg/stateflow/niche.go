// SPDX-License-Identifier: Apache-2.0

package stateflow

import (
	"fmt"
	"go/ast"
	"go/token"

	"github.com/NullPunktsystems/syubil/pkg/report"
)

const (
	kindUncheckedIndexNeg1 = "stateflow_unchecked_index_neg1"
	kindMismatchedLock     = "stateflow_mismatched_lock"
)

// checkUncheckedIndexNeg1 flags `i := strings.Index(...)` (or bytes/slices Index*)
// followed directly by slicing/indexing `s[:i]` / `s[i:]` / `s[i]` without an
// `i >= 0` or `i != -1` guard.
func checkUncheckedIndexNeg1(fset *token.FileSet, pkgName, fnName string, body *ast.BlockStmt) []report.Finding {
	var out []report.Finding

	var walk func(stmts []ast.Stmt)
	walk = func(stmts []ast.Stmt) {
		uncheckedIdx := make(map[string]string) // varName -> origin call (e.g. "strings.Index")

		for _, stmt := range stmts {
			if as, ok := stmt.(*ast.AssignStmt); ok && len(as.Lhs) == 1 && len(as.Rhs) == 1 {
				if id, ok := as.Lhs[0].(*ast.Ident); ok && id.Name != "_" {
					// First check if RHS slices/indexes with an already-unchecked index var.
					out = append(out, checkSliceUseOfIndexVar(fset, pkgName, fnName, as.Rhs[0], uncheckedIdx)...)
					if origin, ok := isIndexNeg1Call(as.Rhs[0]); ok {
						uncheckedIdx[id.Name] = origin
						continue
					}
					delete(uncheckedIdx, id.Name)
				}
			}

			if ifs, ok := stmt.(*ast.IfStmt); ok {
				if ifs.Init != nil {
					if as, ok := ifs.Init.(*ast.AssignStmt); ok && len(as.Lhs) == 1 && len(as.Rhs) == 1 {
						if id, ok := as.Lhs[0].(*ast.Ident); ok {
							if origin, ok := isIndexNeg1Call(as.Rhs[0]); ok {
								// If condition checks id, it's guarded.
								if !exprMentionsIdent(ifs.Cond, id.Name) {
									uncheckedIdx[id.Name] = origin
								}
							}
						}
					}
				}
				for v := range uncheckedIdx {
					if exprMentionsIdent(ifs.Cond, v) {
						delete(uncheckedIdx, v)
					}
				}
				walk(ifs.Body.List)
				if eb, ok := ifs.Else.(*ast.BlockStmt); ok {
					walk(eb.List)
				} else if ei, ok := ifs.Else.(*ast.IfStmt); ok {
					walk([]ast.Stmt{ei})
				}
				continue
			}

			// Check direct expression use of any unchecked index var in slice/index ops.
			out = append(out, checkSliceUseOfIndexVar(fset, pkgName, fnName, stmt, uncheckedIdx)...)

			switch s := stmt.(type) {
			case *ast.ForStmt:
				walk(s.Body.List)
			case *ast.RangeStmt:
				walk(s.Body.List)
			case *ast.SwitchStmt:
				for _, c := range s.Body.List {
					if cc, ok := c.(*ast.CaseClause); ok {
						walk(cc.Body)
					}
				}
			case *ast.BlockStmt:
				walk(s.List)
			}
		}
	}

	walk(body.List)
	return out
}

func isIndexNeg1Call(e ast.Expr) (string, bool) {
	ce, ok := e.(*ast.CallExpr)
	if !ok {
		return "", false
	}
	sel, ok := ce.Fun.(*ast.SelectorExpr)
	if !ok {
		return "", false
	}
	pkgID, ok := sel.X.(*ast.Ident)
	if !ok {
		return "", false
	}
	switch pkgID.Name {
	case "strings", "bytes":
		switch sel.Sel.Name {
		case "Index", "LastIndex", "IndexByte", "LastIndexByte", "IndexRune", "IndexAny", "LastIndexAny", "IndexFunc", "LastIndexFunc":
			return pkgID.Name + "." + sel.Sel.Name, true
		}
	case "slices":
		switch sel.Sel.Name {
		case "Index", "IndexFunc":
			return pkgID.Name + "." + sel.Sel.Name, true
		}
	}
	return "", false
}

func checkSliceUseOfIndexVar(fset *token.FileSet, pkgName, fnName string, node ast.Node, unchecked map[string]string) []report.Finding {
	if len(unchecked) == 0 {
		return nil
	}
	var out []report.Finding
	ast.Inspect(node, func(n ast.Node) bool {
		switch x := n.(type) {
		case *ast.BlockStmt, *ast.FuncLit:
			return false
		case *ast.SliceExpr:
			for _, bound := range []ast.Expr{x.Low, x.High, x.Max} {
				if id, ok := bound.(*ast.Ident); ok {
					if origin, bad := unchecked[id.Name]; bad {
						out = append(out, makeFinding(fset, pkgName, fnName, x.Pos(), kindUncheckedIndexNeg1,
							report.StatusFailed, report.SeverityError,
							fmt.Sprintf("unchecked index %q from %s (may be -1) used in slice expression (runtime panic if not found)", id.Name, origin),
							fmt.Sprintf("Guard with `if %s >= 0` (or `if %s != -1`) before slicing.", id.Name, id.Name)))
						delete(unchecked, id.Name)
					}
				}
			}
		case *ast.IndexExpr:
			if id, ok := x.Index.(*ast.Ident); ok {
				if origin, bad := unchecked[id.Name]; bad {
					out = append(out, makeFinding(fset, pkgName, fnName, x.Pos(), kindUncheckedIndexNeg1,
						report.StatusFailed, report.SeverityError,
						fmt.Sprintf("unchecked index %q from %s (may be -1) used to index slice (runtime panic if not found)", id.Name, origin),
						fmt.Sprintf("Guard with `if %s >= 0` before indexing.", id.Name)))
					delete(unchecked, id.Name)
				}
			}
		}
		return true
	})
	return out
}

// checkMismatchedLockUnlock detects:
//   - mu.RLock() paired with mu.Unlock()
//   - mu.Lock() paired with mu.RUnlock()
//   - muA.Lock() paired with muB.Unlock() when muB was never locked in the function
func checkMismatchedLockUnlock(fset *token.FileSet, pkgName, fnName string, body *ast.BlockStmt) []report.Finding {
	type lockRecord struct {
		expr string
		mode string // "Lock" or "RLock"
		pos  token.Pos
	}
	held := make(map[string]lockRecord)
	var heldOrder []string
	var out []report.Finding

	handleCall := func(ce *ast.CallExpr) {
		sel, ok := ce.Fun.(*ast.SelectorExpr)
		if !ok || len(ce.Args) != 0 {
			return
		}
		lk := lockExprKey(sel.X)
		if lk == "" {
			return
		}
		switch sel.Sel.Name {
		case "Lock", "RLock":
			held[lk] = lockRecord{expr: lk, mode: sel.Sel.Name, pos: ce.Pos()}
			heldOrder = append(heldOrder, lk)
		case "Unlock", "RUnlock":
			wantMode := "Lock"
			if sel.Sel.Name == "RUnlock" {
				wantMode = "RLock"
			}
			if rec, ok := held[lk]; ok {
				if rec.mode != wantMode {
					out = append(out, makeFinding(fset, pkgName, fnName, ce.Pos(), kindMismatchedLock,
						report.StatusFailed, report.SeverityError,
						fmt.Sprintf("mismatched lock/unlock: %s.%s() paired with %s.%s() (fatal runtime error)",
							lk, rec.mode, lk, sel.Sel.Name),
						fmt.Sprintf("Use %s.%s() to match %s.%s().", lk, matchingUnlock(rec.mode), lk, rec.mode)))
				}
				delete(held, lk)
			} else if len(held) > 0 {
				// Unlocked a different mutex while another mutex was locked in this function!
				other := ""
				for i := len(heldOrder) - 1; i >= 0; i-- {
					if _, still := held[heldOrder[i]]; still {
						other = heldOrder[i]
						break
					}
				}
				if other != "" && other != lk {
					out = append(out, makeFinding(fset, pkgName, fnName, ce.Pos(), kindMismatchedLock,
						report.StatusFailed, report.SeverityError,
						fmt.Sprintf("mismatched mutex unlock: %s.%s() called while %s.%s() is held",
							lk, sel.Sel.Name, other, held[other].mode),
						fmt.Sprintf("Unlock %s instead of %s.", other, lk)))
				}
			}
		}
	}

	ast.Inspect(body, func(n ast.Node) bool {
		if _, ok := n.(*ast.FuncLit); ok {
			return false
		}
		switch s := n.(type) {
		case *ast.ExprStmt:
			if ce, ok := s.X.(*ast.CallExpr); ok {
				handleCall(ce)
			}
		case *ast.DeferStmt:
			if s.Call != nil {
				handleCall(s.Call)
			}
		}
		return true
	})

	return out
}

func matchingUnlock(mode string) string {
	if mode == "RLock" {
		return "RUnlock"
	}
	return "Unlock"
}

func lockExprKey(e ast.Expr) string {
	switch x := e.(type) {
	case *ast.Ident:
		return x.Name
	case *ast.SelectorExpr:
		base := lockExprKey(x.X)
		if base == "" {
			return x.Sel.Name
		}
		return base + "." + x.Sel.Name
	default:
		return ""
	}
}
