// SPDX-License-Identifier: Apache-2.0

package deadcode

import (
	"fmt"
	"go/ast"
	"go/token"

	"github.com/NullPunktsystems/syubil/pkg/report"
)

func collectPackageGlobals(files []*ast.File) map[string]bool {
	globals := make(map[string]bool)
	for _, f := range files {
		for _, decl := range f.Decls {
			gd, ok := decl.(*ast.GenDecl)
			if !ok || gd.Tok != token.VAR {
				continue
			}
			for _, spec := range gd.Specs {
				vs, ok := spec.(*ast.ValueSpec)
				if !ok {
					continue
				}
				for _, name := range vs.Names {
					if name != nil && name.Name != "_" {
						globals[name.Name] = true
					}
				}
			}
		}
	}
	return globals
}

type pendingStore struct {
	pos token.Pos
}

// analyzeDeadStores detects intra-block overwritten local variable assignments
// where a pure store `x = expr1` is unconditionally overwritten by `x = expr2`
// before `x` is ever read.
//
// Zero-FP exclusions:
//   - package globals, named return values, blank `_`
//   - variables whose address is taken (`&x`) or captured by any closure/defer
//   - stores whose RHS may have side effects (calls, channel receives)
//   - multi-value assignments (e.g., `v, err := f()`)
func analyzeDeadStores(fset *token.FileSet, pkgName, fnName string, fd *ast.FuncDecl, pkgGlobals map[string]bool) []report.Finding {
	if fd.Body == nil {
		return nil
	}

	excluded := make(map[string]bool, len(pkgGlobals))
	for g := range pkgGlobals {
		excluded[g] = true
	}

	// Exclude named return values (their final store is implicitly read by naked return).
	if fd.Type != nil && fd.Type.Results != nil {
		for _, field := range fd.Type.Results.List {
			for _, name := range field.Names {
				if name != nil && name.Name != "_" {
					excluded[name.Name] = true
				}
			}
		}
	}

	// Exclude receiver name (mutating value/pointer receiver is often intentional).
	if fd.Recv != nil {
		for _, field := range fd.Recv.List {
			for _, name := range field.Names {
				if name != nil && name.Name != "_" {
					excluded[name.Name] = true
				}
			}
		}
	}

	// Exclude any variable whose address is taken, or referenced inside a closure or defer.
	ast.Inspect(fd.Body, func(n ast.Node) bool {
		switch v := n.(type) {
		case *ast.UnaryExpr:
			if v.Op == token.AND {
				if id, ok := stripParens(v.X).(*ast.Ident); ok {
					excluded[id.Name] = true
				}
			}
		case *ast.FuncLit:
			markAllIdents(v.Body, excluded)
			return false
		case *ast.DeferStmt:
			markAllIdents(v.Call, excluded)
			return false
		}
		return true
	})

	var findings []report.Finding
	var walkBlock func(stmts []ast.Stmt)
	walkBlock = func(stmts []ast.Stmt) {
		pending := make(map[string]pendingStore)

		markRead := func(node ast.Node) {
			if node == nil {
				return
			}
			ast.Inspect(node, func(n ast.Node) bool {
				if id, ok := n.(*ast.Ident); ok {
					delete(pending, id.Name)
				}
				return true
			})
		}

		for _, stmt := range stmts {
			if ls, ok := stmt.(*ast.LabeledStmt); ok {
				// Control could jump here from elsewhere; clear pending.
				clear(pending)
				stmt = ls.Stmt
				if stmt == nil {
					continue
				}
			}

			switch s := stmt.(type) {
			case *ast.AssignStmt:
				// First, all RHS expressions are evaluated (reads happen before writes).
				for _, rhs := range s.Rhs {
					markRead(rhs)
				}
				// For compound assignments (+=, -=, etc.) or non-ident LHS (a[i] = ...), LHS is also read.
				for _, lhs := range s.Lhs {
					if s.Tok != token.ASSIGN && s.Tok != token.DEFINE {
						markRead(lhs)
					} else if _, isID := lhs.(*ast.Ident); !isID {
						markRead(lhs)
					}
				}

				// Now process pure single-variable overwrites.
				if (s.Tok == token.ASSIGN || s.Tok == token.DEFINE) && len(s.Lhs) == 1 && len(s.Rhs) == 1 {
					if id, ok := s.Lhs[0].(*ast.Ident); ok && id.Name != "_" && !excluded[id.Name] {
						if prev, exists := pending[id.Name]; exists {
							findings = append(findings, makeFinding(
								fset,
								"dead_store",
								pkgName,
								fnName,
								prev.pos,
								report.SeverityWarning,
								fmt.Sprintf("dead store to %q: value is overwritten before being read", id.Name),
								fmt.Sprintf("Remove the redundant assignment to %q or use its value before overwriting", id.Name),
							))
						}
						if isPureExpr(s.Rhs[0]) {
							pending[id.Name] = pendingStore{pos: id.Pos()}
						} else {
							delete(pending, id.Name)
						}
					}
				} else {
					for _, lhs := range s.Lhs {
						if id, ok := lhs.(*ast.Ident); ok {
							delete(pending, id.Name)
						}
					}
				}

			case *ast.DeclStmt:
				gd, ok := s.Decl.(*ast.GenDecl)
				if ok && gd.Tok == token.VAR {
					for _, spec := range gd.Specs {
						vs, ok := spec.(*ast.ValueSpec)
						if !ok {
							continue
						}
						for _, val := range vs.Values {
							markRead(val)
						}
						if len(vs.Names) == 1 && len(vs.Values) == 1 {
							id := vs.Names[0]
							if id != nil && id.Name != "_" && !excluded[id.Name] && isPureExpr(vs.Values[0]) {
								pending[id.Name] = pendingStore{pos: id.Pos()}
							}
						}
					}
				}

			case *ast.IfStmt:
				markRead(s.Init)
				markRead(s.Cond)
				markRead(s.Body)
				markRead(s.Else)
				walkBlock(s.Body.List)
				if el, ok := s.Else.(*ast.BlockStmt); ok {
					walkBlock(el.List)
				} else if elif, ok := s.Else.(*ast.IfStmt); ok {
					walkBlock([]ast.Stmt{elif})
				}

			case *ast.ForStmt:
				markRead(s.Init)
				markRead(s.Cond)
				markRead(s.Post)
				markRead(s.Body)
				walkBlock(s.Body.List)

			case *ast.RangeStmt:
				markRead(s.X)
				markRead(s.Body)
				walkBlock(s.Body.List)

			case *ast.SwitchStmt:
				markRead(s.Init)
				markRead(s.Tag)
				markRead(s.Body)
				for _, item := range s.Body.List {
					if cc, ok := item.(*ast.CaseClause); ok {
						walkBlock(cc.Body)
					}
				}

			case *ast.BlockStmt:
				markRead(s)
				walkBlock(s.List)

			default:
				markRead(stmt)
			}
		}
	}

	walkBlock(fd.Body.List)
	return findings
}

func markAllIdents(node ast.Node, dst map[string]bool) {
	if node == nil {
		return
	}
	ast.Inspect(node, func(n ast.Node) bool {
		if id, ok := n.(*ast.Ident); ok && id.Name != "_" {
			dst[id.Name] = true
		}
		return true
	})
}

// isPureExpr conservatively returns true only for expressions guaranteed to have
// no observable side effects (literals, identifiers, arithmetic/boolean ops,
// field/index reads, composite literals of pure elements).
func isPureExpr(e ast.Expr) bool {
	if e == nil {
		return false
	}
	pure := true
	ast.Inspect(e, func(n ast.Node) bool {
		if !pure || n == nil {
			return false
		}
		switch v := n.(type) {
		case *ast.CallExpr, *ast.FuncLit:
			pure = false
			return false
		case *ast.UnaryExpr:
			if v.Op == token.ARROW { // channel receive <-ch
				pure = false
				return false
			}
		}
		return true
	})
	return pure
}
