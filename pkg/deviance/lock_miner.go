// SPDX-License-Identifier: Apache-2.0

package deviance

import (
	"fmt"
	"go/ast"
	"go/token"
	"sort"
	"strings"

	"github.com/NullPunktsystems/syubil/pkg/report"
)

type fieldKey struct {
	pkg   string
	typ   string
	field string
}

type fieldAccessSite struct {
	loc    siteLoc
	locked bool
}

func mineLockProtection(pkgs []PackageInput, opts Options) []report.Finding {
	mutexFields := make(map[fieldKey]bool)
	for _, p := range pkgs {
		for _, f := range p.Files {
			for _, decl := range f.Decls {
				gd, ok := decl.(*ast.GenDecl)
				if !ok || gd.Tok != token.TYPE {
					continue
				}
				for _, spec := range gd.Specs {
					ts, ok := spec.(*ast.TypeSpec)
					if !ok {
						continue
					}
					st, ok := ts.Type.(*ast.StructType)
					if !ok || st.Fields == nil {
						continue
					}
					for _, fld := range st.Fields.List {
						tn := typeBaseName(fld.Type)
						if tn == "Mutex" || tn == "RWMutex" {
							for _, nm := range fld.Names {
								mutexFields[fieldKey{pkg: p.PkgName, typ: ts.Name.Name, field: nm.Name}] = true
							}
						}
					}
				}
			}
		}
	}

	sites := make(map[fieldKey][]fieldAccessSite)
	for _, p := range pkgs {
		for _, f := range p.Files {
			for _, decl := range f.Decls {
				fn, ok := decl.(*ast.FuncDecl)
				if !ok || fn.Body == nil || fn.Recv == nil {
					continue
				}
				typ := recvTypeName(fn)
				rvar := recvVarName(fn)
				if typ == "" || rvar == "" || rvar == "_" {
					continue
				}
				if isUnlockedConventionMethod(fn.Name.Name) {
					continue
				}
				fnName := funcDisplayName(fn)
				collectMethodFieldAccesses(p.Fset, p.PkgName, fnName, typ, rvar, fn.Body, mutexFields, sites)
			}
		}
	}

	minSamples := opts.minSamples()
	minConf := opts.minConfidence()

	keys := make([]fieldKey, 0, len(sites))
	for k := range sites {
		keys = append(keys, k)
	}
	sort.Slice(keys, func(i, j int) bool {
		if keys[i].pkg != keys[j].pkg {
			return keys[i].pkg < keys[j].pkg
		}
		if keys[i].typ != keys[j].typ {
			return keys[i].typ < keys[j].typ
		}
		return keys[i].field < keys[j].field
	})

	var out []report.Finding
	for _, k := range keys {
		sym := k.typ + "." + k.field
		if opts.isIgnored(sym) || mutexFields[k] {
			continue
		}
		all := sites[k]
		if len(all) < minSamples {
			continue
		}
		locked := 0
		var unlocked []fieldAccessSite
		for _, s := range all {
			if s.locked {
				locked++
			} else {
				unlocked = append(unlocked, s)
			}
		}
		if len(unlocked) == 0 {
			continue
		}
		conf := float64(locked) / float64(len(all))
		if conf < minConf {
			continue
		}
		seenFn := make(map[string]bool)
		for _, u := range unlocked {
			fnKey := u.loc.file + ":" + u.loc.fn
			if seenFn[fnKey] {
				continue
			}
			seenFn[fnKey] = true
			out = append(out, report.Finding{
				RuleID:   RuleDeviance,
				Kind:     kindLockProtection,
				Status:   report.StatusWarning,
				Severity: report.SeverityWarning,
				Package:  u.loc.pkg,
				Function: u.loc.fn,
				File:     u.loc.file,
				Line:     u.loc.line,
				Col:      u.loc.col,
				Message: fmt.Sprintf(
					"deviant lock protection: %s.%s is accessed under lock in %d/%d (%.0f%%) sites, but accessed unlocked in %s",
					k.typ, k.field, locked, len(all), conf*100, u.loc.fn,
				),
				Suggestion: fmt.Sprintf("Acquire the struct mutex before accessing %s.%s, or rename %s to indicate caller-held locking.", k.typ, k.field, u.loc.fn),
			})
		}
	}
	return out
}

func isUnlockedConventionMethod(name string) bool {
	lower := strings.ToLower(name)
	return strings.HasSuffix(lower, "locked") ||
		strings.HasPrefix(lower, "locked") ||
		strings.HasSuffix(lower, "nolock") ||
		strings.HasSuffix(lower, "unsafe")
}

func collectMethodFieldAccesses(
	fset *token.FileSet,
	pkgName, fnName, typ, rvar string,
	body *ast.BlockStmt,
	mutexFields map[fieldKey]bool,
	sites map[fieldKey][]fieldAccessSite,
) {
	lockDepth := 0
	var walkBlock func(stmts []ast.Stmt)
	walkBlock = func(stmts []ast.Stmt) {
		saved := lockDepth
		for _, stmt := range stmts {
			if isRecvLockCall(stmt, rvar) {
				lockDepth++
				continue
			}
			if isRecvUnlockCall(stmt, rvar) {
				if lockDepth > 0 {
					lockDepth--
				}
				continue
			}
			if ds, ok := stmt.(*ast.DeferStmt); ok && isCallUnlockOnRecv(ds.Call, rvar) {
				continue
			}
			recordRecvFieldsInStmt(fset, pkgName, fnName, typ, rvar, stmt, lockDepth > 0, mutexFields, sites)

			switch s := stmt.(type) {
			case *ast.IfStmt:
				walkBlock(s.Body.List)
				if eb, ok := s.Else.(*ast.BlockStmt); ok {
					walkBlock(eb.List)
				} else if ei, ok := s.Else.(*ast.IfStmt); ok {
					walkBlock([]ast.Stmt{ei})
				}
			case *ast.ForStmt:
				walkBlock(s.Body.List)
			case *ast.RangeStmt:
				walkBlock(s.Body.List)
			case *ast.SwitchStmt:
				for _, c := range s.Body.List {
					if cc, ok := c.(*ast.CaseClause); ok {
						walkBlock(cc.Body)
					}
				}
			case *ast.TypeSwitchStmt:
				for _, c := range s.Body.List {
					if cc, ok := c.(*ast.CaseClause); ok {
						walkBlock(cc.Body)
					}
				}
			case *ast.SelectStmt:
				for _, c := range s.Body.List {
					if cc, ok := c.(*ast.CommClause); ok {
						walkBlock(cc.Body)
					}
				}
			case *ast.BlockStmt:
				walkBlock(s.List)
			}
		}
		lockDepth = saved
	}
	walkBlock(body.List)
}

func recordRecvFieldsInStmt(
	fset *token.FileSet,
	pkgName, fnName, typ, rvar string,
	stmt ast.Stmt,
	locked bool,
	mutexFields map[fieldKey]bool,
	sites map[fieldKey][]fieldAccessSite,
) {
	var inspectExpr func(n ast.Node)
	inspectExpr = func(n ast.Node) {
		if n == nil {
			return
		}
		ast.Inspect(n, func(cur ast.Node) bool {
			if cur == nil {
				return false
			}
			switch x := cur.(type) {
			case *ast.FuncLit, *ast.BlockStmt:
				return false
			case *ast.CallExpr:
				if sel, ok := x.Fun.(*ast.SelectorExpr); ok {
					if id, ok := sel.X.(*ast.Ident); ok && id.Name == rvar {
						for _, arg := range x.Args {
							inspectExpr(arg)
						}
						return false
					}
					if inner, ok := sel.X.(*ast.SelectorExpr); ok {
						if id, ok := inner.X.(*ast.Ident); ok && id.Name == rvar {
							if isLockMethodName(sel.Sel.Name) || isUnlockMethodName(sel.Sel.Name) {
								return false
							}
						}
					}
				}
			case *ast.SelectorExpr:
				if id, ok := x.X.(*ast.Ident); ok && id.Name == rvar {
					k := fieldKey{pkg: pkgName, typ: typ, field: x.Sel.Name}
					if !mutexFields[k] && !isLockFieldName(x.Sel.Name) {
						sites[k] = append(sites[k], fieldAccessSite{
							loc:    locFromPos(fset, pkgName, fnName, x.Pos()),
							locked: locked,
						})
					}
					return false
				}
			}
			return true
		})
	}

	switch s := stmt.(type) {
	case *ast.IfStmt:
		if s.Init != nil {
			recordRecvFieldsInStmt(fset, pkgName, fnName, typ, rvar, s.Init, locked, mutexFields, sites)
		}
		inspectExpr(s.Cond)
	case *ast.ForStmt:
		if s.Init != nil {
			recordRecvFieldsInStmt(fset, pkgName, fnName, typ, rvar, s.Init, locked, mutexFields, sites)
		}
		inspectExpr(s.Cond)
		if s.Post != nil {
			recordRecvFieldsInStmt(fset, pkgName, fnName, typ, rvar, s.Post, locked, mutexFields, sites)
		}
	case *ast.RangeStmt:
		inspectExpr(s.X)
	case *ast.SwitchStmt:
		if s.Init != nil {
			recordRecvFieldsInStmt(fset, pkgName, fnName, typ, rvar, s.Init, locked, mutexFields, sites)
		}
		inspectExpr(s.Tag)
	case *ast.TypeSwitchStmt:
		if s.Init != nil {
			recordRecvFieldsInStmt(fset, pkgName, fnName, typ, rvar, s.Init, locked, mutexFields, sites)
		}
		if s.Assign != nil {
			recordRecvFieldsInStmt(fset, pkgName, fnName, typ, rvar, s.Assign, locked, mutexFields, sites)
		}
	case *ast.SelectStmt, *ast.BlockStmt:
	default:
		inspectExpr(stmt)
	}
}

func isRecvLockCall(stmt ast.Stmt, rvar string) bool {
	es, ok := stmt.(*ast.ExprStmt)
	if !ok {
		return false
	}
	ce, ok := es.X.(*ast.CallExpr)
	return ok && isCallLockOnRecv(ce, rvar)
}

func isRecvUnlockCall(stmt ast.Stmt, rvar string) bool {
	es, ok := stmt.(*ast.ExprStmt)
	if !ok {
		return false
	}
	ce, ok := es.X.(*ast.CallExpr)
	return ok && isCallUnlockOnRecv(ce, rvar)
}

func isCallLockOnRecv(ce *ast.CallExpr, rvar string) bool {
	sel, ok := ce.Fun.(*ast.SelectorExpr)
	return ok && isLockMethodName(sel.Sel.Name) && isRecvOrRecvField(sel.X, rvar)
}

func isCallUnlockOnRecv(ce *ast.CallExpr, rvar string) bool {
	sel, ok := ce.Fun.(*ast.SelectorExpr)
	return ok && isUnlockMethodName(sel.Sel.Name) && isRecvOrRecvField(sel.X, rvar)
}

func isRecvOrRecvField(expr ast.Expr, rvar string) bool {
	switch x := expr.(type) {
	case *ast.Ident:
		return x.Name == rvar
	case *ast.SelectorExpr:
		id, ok := x.X.(*ast.Ident)
		return ok && id.Name == rvar
	}
	return false
}

func isLockMethodName(name string) bool   { return name == "Lock" || name == "RLock" }
func isUnlockMethodName(name string) bool { return name == "Unlock" || name == "RUnlock" }

func isLockFieldName(name string) bool {
	lower := strings.ToLower(name)
	return lower == "mu" || lower == "mtx" || lower == "mutex" || lower == "lock" || lower == "rwmu" || lower == "rwlock"
}
