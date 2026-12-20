// SPDX-License-Identifier: Apache-2.0

package stateflow

import (
	"fmt"
	"go/ast"
	"go/token"

	"github.com/NullPunktsystems/syubil/pkg/report"
)

const kindShadowedVar = "stateflow_shadowed_var"

var ignoredShadowNames = map[string]bool{
	"_": true, "err": true, "ok": true, "i": true, "j": true, "k": true,
	"v": true, "n": true, "b": true, "s": true, "c": true, "x": true, "y": true,
}

// checkLostOuterShadowing detects `x := ...` inside an if/for/switch/select
// block that shadows an outer non-err variable `x` which is subsequently read
// after the block (meaning the inner update was silently discarded).
func checkLostOuterShadowing(fset *token.FileSet, pkgName, fnName string, fn *ast.FuncDecl) []report.Finding {
	outerVars := make(map[string]bool)
	addFieldNames := func(fl *ast.FieldList) {
		if fl == nil {
			return
		}
		for _, f := range fl.List {
			for _, nm := range f.Names {
				if !isIgnoredShadowVar(nm.Name) {
					outerVars[nm.Name] = true
				}
			}
		}
	}
	if fn.Type != nil {
		addFieldNames(fn.Type.Params)
		addFieldNames(fn.Type.Results)
	}

	var out []report.Finding
	stmts := fn.Body.List
	for idx, stmt := range stmts {
		switch s := stmt.(type) {
		case *ast.DeclStmt:
			if gd, ok := s.Decl.(*ast.GenDecl); ok && gd.Tok == token.VAR {
				for _, sp := range gd.Specs {
					if vs, ok := sp.(*ast.ValueSpec); ok {
						for _, nm := range vs.Names {
							if !isIgnoredShadowVar(nm.Name) {
								outerVars[nm.Name] = true
							}
						}
					}
				}
			}
		case *ast.AssignStmt:
			if s.Tok == token.DEFINE {
				for _, lhs := range s.Lhs {
					if id, ok := lhs.(*ast.Ident); ok && !isIgnoredShadowVar(id.Name) {
						outerVars[id.Name] = true
					}
				}
			}
		case *ast.IfStmt:
			out = append(out, checkInnerBlockShadows(fset, pkgName, fnName, s.Body, outerVars, stmts[idx+1:])...)
			if eb, ok := s.Else.(*ast.BlockStmt); ok {
				out = append(out, checkInnerBlockShadows(fset, pkgName, fnName, eb, outerVars, stmts[idx+1:])...)
			}
		case *ast.ForStmt:
			out = append(out, checkInnerBlockShadows(fset, pkgName, fnName, s.Body, outerVars, stmts[idx+1:])...)
		case *ast.RangeStmt:
			out = append(out, checkInnerBlockShadows(fset, pkgName, fnName, s.Body, outerVars, stmts[idx+1:])...)
		case *ast.SwitchStmt:
			for _, c := range s.Body.List {
				if cc, ok := c.(*ast.CaseClause); ok {
					out = append(out, checkInnerStmtsShadows(fset, pkgName, fnName, cc.Body, outerVars, stmts[idx+1:])...)
				}
			}
		}
	}
	return out
}

func checkInnerBlockShadows(fset *token.FileSet, pkgName, fnName string, b *ast.BlockStmt, outerVars map[string]bool, tail []ast.Stmt) []report.Finding {
	if b == nil || len(tail) == 0 {
		return nil
	}
	return checkInnerStmtsShadows(fset, pkgName, fnName, b.List, outerVars, tail)
}

func checkInnerStmtsShadows(fset *token.FileSet, pkgName, fnName string, inner []ast.Stmt, outerVars map[string]bool, tail []ast.Stmt) []report.Finding {
	if len(inner) == 0 || len(tail) == 0 {
		return nil
	}
	// If the inner block unconditionally returns, the outer variable after the block
	// is not reached from this path.
	if _, endsRet := inner[len(inner)-1].(*ast.ReturnStmt); endsRet {
		return nil
	}

	var out []report.Finding
	reported := make(map[string]bool)
	for _, st := range inner {
		as, ok := st.(*ast.AssignStmt)
		if !ok || as.Tok != token.DEFINE {
			continue
		}
		for _, lhs := range as.Lhs {
			id, ok := lhs.(*ast.Ident)
			if !ok || !outerVars[id.Name] || reported[id.Name] {
				continue
			}
			// Only flag when the shadowed outer variable is actually read in tail before being overwritten.
			if isVarReadInTailBeforeWrite(id.Name, tail) {
				reported[id.Name] = true
				out = append(out, makeFinding(fset, pkgName, fnName, id.Pos(), kindShadowedVar,
					report.StatusWarning, report.SeverityWarning,
					fmt.Sprintf("variable %q shadows outer variable of the same name with :=; outer %q read after block will not see this update", id.Name, id.Name),
					fmt.Sprintf("Use assignment `=` instead of `:=` to update the outer %q, or rename the inner variable.", id.Name)))
			}
		}
	}
	return out
}

func isIgnoredShadowVar(name string) bool {
	return len(name) < 2 || ignoredShadowNames[name] || isErrVarName(name)
}

func isVarReadInTailBeforeWrite(name string, tail []ast.Stmt) bool {
	for _, st := range tail {
		// If st is a pure overwrite of name (without reading name on RHS), stop.
		if as, ok := st.(*ast.AssignStmt); ok && (as.Tok == token.ASSIGN || as.Tok == token.DEFINE) {
			readOnRHS := false
			for _, rhs := range as.Rhs {
				if exprMentionsIdent(rhs, name) {
					readOnRHS = true
					break
				}
			}
			if readOnRHS {
				return true
			}
			overwritten := false
			for _, lhs := range as.Lhs {
				if id, ok := lhs.(*ast.Ident); ok && id.Name == name {
					overwritten = true
					break
				}
			}
			if overwritten {
				return false
			}
			continue
		}
		read := false
		ast.Inspect(st, func(n ast.Node) bool {
			if id, ok := n.(*ast.Ident); ok && id.Name == name {
				read = true
				return false
			}
			return true
		})
		if read {
			return true
		}
	}
	return false
}
