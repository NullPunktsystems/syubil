// SPDX-License-Identifier: Apache-2.0

package policy

import (
	"fmt"
	"go/ast"
	"go/token"
	"strings"

	"github.com/NullPunktsystems/syubil/pkg/report"
)

func matchScope(relPath string, scopeGlobs, exceptGlobs []string) bool {
	if len(scopeGlobs) > 0 && !matchAnyFileGlob(scopeGlobs, relPath) {
		return false
	}
	if matchAnyFileGlob(exceptGlobs, relPath) {
		return false
	}
	return true
}

func checkV3Rules(files []string, p *Policy, cache *fileCache) []report.Finding {
	var findings []report.Finding
	if len(p.MustFollow) > 0 {
		findings = append(findings, checkMustFollowRules(files, p.MustFollow, cache)...)
	}
	if len(p.ForbidASTPatterns) > 0 {
		findings = append(findings, checkForbidASTPatterns(files, p.ForbidASTPatterns, cache)...)
	}
	if len(p.CustomTypestates) > 0 {
		findings = append(findings, checkCustomTypestates(files, p.CustomTypestates, cache)...)
	}
	if len(p.CustomTaint) > 0 {
		findings = append(findings, checkCustomTaint(files, p.CustomTaint, cache)...)
	}
	return findings
}

func checkMustFollowRules(files []string, rules []MustFollowRule, cache *fileCache) []report.Finding {
	var findings []report.Finding
	for _, relPath := range files {
		if !strings.HasSuffix(relPath, ".go") {
			continue
		}
		var active []MustFollowRule
		for _, r := range rules {
			if matchScope(relPath, r.ScopeGlobs, r.ExceptGlobs) {
				active = append(active, r)
			}
		}
		if len(active) == 0 {
			continue
		}
		gf, err := cache.parseGo(relPath)
		if err != nil || gf.astFile == nil {
			continue
		}
		for _, decl := range gf.astFile.Decls {
			fn, ok := decl.(*ast.FuncDecl)
			if !ok || fn.Body == nil {
				continue
			}
			for _, r := range active {
				allowDefer := r.AllowDefer == nil || *r.AllowDefer
				var firstPos token.Pos
				foundThen := false
				ast.Inspect(fn.Body, func(n ast.Node) bool {
					if ds, ok := n.(*ast.DeferStmt); ok && !allowDefer {
						if matchesCall(ds.Call, r.ThenPkg, r.ThenFunc) {
							return false
						}
					}
					call, ok := n.(*ast.CallExpr)
					if !ok {
						return true
					}
					if !firstPos.IsValid() && matchesCall(call, r.FirstPkg, r.FirstFunc) {
						firstPos = call.Pos()
					} else if firstPos.IsValid() && matchesCall(call, r.ThenPkg, r.ThenFunc) {
						foundThen = true
					}
					return true
				})
				if firstPos.IsValid() && !foundThen {
					pos := gf.fset.Position(firstPos)
					sev, status := resolveSeverity(r.Severity)
					msg := r.Message
					if msg == "" {
						msg = fmt.Sprintf("call to %s must be followed by %s in the same function", formatCallName(r.FirstPkg, r.FirstFunc), formatCallName(r.ThenPkg, r.ThenFunc))
					}
					findings = append(findings, report.Finding{
						RuleID:   RulePolicy,
						Kind:     "must_follow:" + r.ID,
						Severity: sev,
						Status:   status,
						Package:  gf.pkgRelPath,
						File:     relPath,
						Line:     pos.Line,
						Col:      pos.Column,
						Function: fn.Name.Name,
						Message:  formatRuleMessage(r.ID, r.Message, msg),
						Snippet:  lineAt(splitLines(gf.data), pos.Line),
					})
				}
			}
		}
	}
	return findings
}

func checkCustomTypestates(files []string, rules []CustomTypestateRule, cache *fileCache) []report.Finding {
	var findings []report.Finding
	for _, relPath := range files {
		if !strings.HasSuffix(relPath, ".go") {
			continue
		}
		var active []CustomTypestateRule
		for _, r := range rules {
			if matchScope(relPath, r.ScopeGlobs, r.ExceptGlobs) {
				active = append(active, r)
			}
		}
		if len(active) == 0 {
			continue
		}
		gf, err := cache.parseGo(relPath)
		if err != nil || gf.astFile == nil {
			continue
		}
		for _, decl := range gf.astFile.Decls {
			fn, ok := decl.(*ast.FuncDecl)
			if !ok || fn.Body == nil {
				continue
			}
			for _, r := range active {
				var acqPos token.Pos
				releases := 0
				var secondRelPos token.Pos
				ast.Inspect(fn.Body, func(n ast.Node) bool {
					call, ok := n.(*ast.CallExpr)
					if !ok {
						return true
					}
					name := callFuncShortName(call)
					if name == r.Acquire && !acqPos.IsValid() {
						acqPos = call.Pos()
					} else if name == r.Release {
						releases++
						if releases == 2 && !secondRelPos.IsValid() {
							secondRelPos = call.Pos()
						}
					}
					return true
				})
				sev, status := resolveSeverity(r.Severity)
				if acqPos.IsValid() && releases == 0 {
					pos := gf.fset.Position(acqPos)
					msg := r.Message
					if msg == "" {
						msg = fmt.Sprintf("typestate violation: %s acquired without matching %s", r.Acquire, r.Release)
					}
					findings = append(findings, report.Finding{
						RuleID:   RulePolicy,
						Kind:     "custom_typestate:" + r.ID,
						Severity: sev,
						Status:   status,
						Package:  gf.pkgRelPath,
						File:     relPath,
						Line:     pos.Line,
						Col:      pos.Column,
						Function: fn.Name.Name,
						Message:  formatRuleMessage(r.ID, r.Message, msg),
						Snippet:  lineAt(splitLines(gf.data), pos.Line),
					})
				}
				if secondRelPos.IsValid() {
					pos := gf.fset.Position(secondRelPos)
					findings = append(findings, report.Finding{
						RuleID:   RulePolicy,
						Kind:     "custom_typestate:" + r.ID,
						Severity: sev,
						Status:   status,
						Package:  gf.pkgRelPath,
						File:     relPath,
						Line:     pos.Line,
						Col:      pos.Column,
						Function: fn.Name.Name,
						Message:  fmt.Sprintf("[%s] typestate violation: duplicate %s call in %s", r.ID, r.Release, fn.Name.Name),
						Snippet:  lineAt(splitLines(gf.data), pos.Line),
					})
				}
			}
		}
	}
	return findings
}

func checkCustomTaint(files []string, rules []CustomTaintRule, cache *fileCache) []report.Finding {
	var findings []report.Finding
	for _, relPath := range files {
		if !strings.HasSuffix(relPath, ".go") {
			continue
		}
		var active []CustomTaintRule
		for _, r := range rules {
			if matchScope(relPath, r.ScopeGlobs, r.ExceptGlobs) {
				active = append(active, r)
			}
		}
		if len(active) == 0 {
			continue
		}
		gf, err := cache.parseGo(relPath)
		if err != nil || gf.astFile == nil {
			continue
		}
		for _, decl := range gf.astFile.Decls {
			fn, ok := decl.(*ast.FuncDecl)
			if !ok || fn.Body == nil {
				continue
			}
			for _, r := range active {
				tainted := make(map[string]bool)
				for _, stmt := range fn.Body.List {
					if assign, ok := stmt.(*ast.AssignStmt); ok {
						rhsTainted := exprMatchesAnyCall(assign.Rhs, r.Sources) || exprRefsTainted(assign.Rhs, tainted)
						rhsSanitized := exprMatchesAnyCall(assign.Rhs, r.Sanitizers)
						for _, lhs := range assign.Lhs {
							if id, ok := lhs.(*ast.Ident); ok && id.Name != "_" {
								if rhsSanitized {
									delete(tainted, id.Name)
								} else if rhsTainted {
									tainted[id.Name] = true
								}
							}
						}
					}
					ast.Inspect(stmt, func(n ast.Node) bool {
						call, ok := n.(*ast.CallExpr)
						if !ok {
							return true
						}
						if callMatchesAny(call, r.Sinks) {
							if exprMatchesAnyCall(call.Args, r.Sources) || exprRefsTainted(call.Args, tainted) {
								if !exprMatchesAnyCall(call.Args, r.Sanitizers) {
									pos := gf.fset.Position(call.Pos())
									sev, status := resolveSeverity(r.Severity)
									msg := r.Message
									if msg == "" {
										msg = fmt.Sprintf("custom taint flow reached sink %s without sanitization", callFullName(call))
									}
									findings = append(findings, report.Finding{
										RuleID:   RulePolicy,
										Kind:     "custom_taint:" + r.ID,
										Severity: sev,
										Status:   status,
										Package:  gf.pkgRelPath,
										File:     relPath,
										Line:     pos.Line,
										Col:      pos.Column,
										Function: fn.Name.Name,
										Message:  formatRuleMessage(r.ID, r.Message, msg),
										Snippet:  lineAt(splitLines(gf.data), pos.Line),
									})
								}
							}
						}
						return true
					})
				}
			}
		}
	}
	return findings
}

func checkForbidASTPatterns(files []string, rules []ForbidASTPatternRule, cache *fileCache) []report.Finding {
	var findings []report.Finding
	for _, relPath := range files {
		if !strings.HasSuffix(relPath, ".go") {
			continue
		}
		var active []ForbidASTPatternRule
		for _, r := range rules {
			if matchScope(relPath, r.ScopeGlobs, r.ExceptGlobs) {
				active = append(active, r)
			}
		}
		if len(active) == 0 {
			continue
		}
		gf, err := cache.parseGo(relPath)
		if err != nil || gf.astFile == nil {
			continue
		}
		for _, r := range active {
			pat := strings.ToLower(strings.TrimSpace(r.Pattern))
			sev, status := resolveSeverity(r.Severity)
			emit := func(pos token.Pos, fnName, defaultMsg string) {
				p := gf.fset.Position(pos)
				msg := r.Message
				if msg == "" {
					msg = defaultMsg
				}
				findings = append(findings, report.Finding{
					RuleID:   RulePolicy,
					Kind:     "forbid_ast_pattern:" + r.ID,
					Severity: sev,
					Status:   status,
					Package:  gf.pkgRelPath,
					File:     relPath,
					Line:     p.Line,
					Col:      p.Column,
					Function: fnName,
					Message:  formatRuleMessage(r.ID, r.Message, msg),
					Snippet:  lineAt(splitLines(gf.data), p.Line),
				})
			}

			switch pat {
			case "init_func":
				for _, decl := range gf.astFile.Decls {
					if fn, ok := decl.(*ast.FuncDecl); ok && fn.Recv == nil && fn.Name.Name == "init" {
						emit(fn.Pos(), "init", "init() function is forbidden by policy")
					}
				}
			case "global_mutable_var":
				for _, decl := range gf.astFile.Decls {
					gd, ok := decl.(*ast.GenDecl)
					if !ok || gd.Tok != token.VAR {
						continue
					}
					for _, spec := range gd.Specs {
						if vs, ok := spec.(*ast.ValueSpec); ok {
							emit(vs.Pos(), "", "package-level mutable var is forbidden by policy")
						}
					}
				}
			case "defer_in_loop":
				for _, decl := range gf.astFile.Decls {
					fn, ok := decl.(*ast.FuncDecl)
					if !ok || fn.Body == nil {
						continue
					}
					loopDepth := 0
					ast.Inspect(fn.Body, func(n ast.Node) bool {
						if n == nil {
							return false
						}
						switch x := n.(type) {
						case *ast.ForStmt:
							loopDepth++
							ast.Inspect(x.Body, func(inner ast.Node) bool {
								if ds, ok := inner.(*ast.DeferStmt); ok {
									emit(ds.Pos(), fn.Name.Name, "defer inside loop is forbidden by policy")
								}
								return true
							})
							loopDepth--
							return false
						case *ast.RangeStmt:
							loopDepth++
							ast.Inspect(x.Body, func(inner ast.Node) bool {
								if ds, ok := inner.(*ast.DeferStmt); ok {
									emit(ds.Pos(), fn.Name.Name, "defer inside range loop is forbidden by policy")
								}
								return true
							})
							loopDepth--
							return false
						}
						_ = loopDepth
						return true
					})
				}
			case "empty_branch":
				for _, decl := range gf.astFile.Decls {
					fn, ok := decl.(*ast.FuncDecl)
					if !ok || fn.Body == nil {
						continue
					}
					ast.Inspect(fn.Body, func(n ast.Node) bool {
						if ifs, ok := n.(*ast.IfStmt); ok {
							if ifs.Body != nil && len(ifs.Body.List) == 0 {
								emit(ifs.Pos(), fn.Name.Name, "empty if branch is forbidden by policy")
							}
						}
						return true
					})
				}
			case "naked_return":
				for _, decl := range gf.astFile.Decls {
					fn, ok := decl.(*ast.FuncDecl)
					if !ok || fn.Body == nil || fn.Type.Results == nil {
						continue
					}
					hasNamed := false
					for _, f := range fn.Type.Results.List {
						if len(f.Names) > 0 {
							hasNamed = true
							break
						}
					}
					if !hasNamed {
						continue
					}
					ast.Inspect(fn.Body, func(n ast.Node) bool {
						if _, ok := n.(*ast.FuncLit); ok {
							return false
						}
						if ret, ok := n.(*ast.ReturnStmt); ok && len(ret.Results) == 0 {
							emit(ret.Pos(), fn.Name.Name, "naked return in function with named results is forbidden by policy")
						}
						return true
					})
				}
			case "goroutine_no_recover":
				for _, decl := range gf.astFile.Decls {
					fn, ok := decl.(*ast.FuncDecl)
					if !ok || fn.Body == nil {
						continue
					}
					ast.Inspect(fn.Body, func(n ast.Node) bool {
						gs, ok := n.(*ast.GoStmt)
						if !ok {
							return true
						}
						if fl, ok := gs.Call.Fun.(*ast.FuncLit); ok {
							hasRecover := false
							ast.Inspect(fl.Body, func(inner ast.Node) bool {
								if c, ok := inner.(*ast.CallExpr); ok {
									if id, ok := c.Fun.(*ast.Ident); ok && id.Name == "recover" {
										hasRecover = true
									}
								}
								return true
							})
							if !hasRecover {
								emit(gs.Pos(), fn.Name.Name, "goroutine closure without recover() is forbidden by policy")
							}
						}
						return true
					})
				}
			case "interface_any":
				ast.Inspect(gf.astFile, func(n ast.Node) bool {
					if it, ok := n.(*ast.InterfaceType); ok && (it.Methods == nil || len(it.Methods.List) == 0) {
						emit(it.Pos(), "", "empty interface{} is forbidden; use `any` or a typed interface")
					}
					return true
				})
			}
		}
	}
	return findings
}

func matchesCall(call *ast.CallExpr, pkgName, funcName string) bool {
	if call == nil {
		return false
	}
	switch fn := call.Fun.(type) {
	case *ast.Ident:
		return pkgName == "" && matchNamePattern(funcName, fn.Name)
	case *ast.SelectorExpr:
		if !matchNamePattern(funcName, fn.Sel.Name) {
			return false
		}
		if pkgName == "" {
			return true
		}
		if x, ok := fn.X.(*ast.Ident); ok {
			return x.Name == pkgName || strings.HasSuffix(pkgName, "/"+x.Name)
		}
		return false
	}
	return false
}

func matchNamePattern(pattern, name string) bool {
	if strings.HasSuffix(pattern, "*") {
		return strings.HasPrefix(name, strings.TrimSuffix(pattern, "*"))
	}
	return pattern == name
}

func formatCallName(pkgName, funcName string) string {
	if pkgName == "" {
		return funcName
	}
	return pkgName + "." + funcName
}

func callFuncShortName(call *ast.CallExpr) string {
	switch fn := call.Fun.(type) {
	case *ast.Ident:
		return fn.Name
	case *ast.SelectorExpr:
		return fn.Sel.Name
	}
	return ""
}

func callFullName(call *ast.CallExpr) string {
	switch fn := call.Fun.(type) {
	case *ast.Ident:
		return fn.Name
	case *ast.SelectorExpr:
		if x, ok := fn.X.(*ast.Ident); ok {
			return x.Name + "." + fn.Sel.Name
		}
		return fn.Sel.Name
	}
	return ""
}

func callMatchesAny(call *ast.CallExpr, patterns []string) bool {
	full := callFullName(call)
	short := callFuncShortName(call)
	for _, pat := range patterns {
		if pat == full || pat == short || strings.HasSuffix(full, "."+pat) {
			return true
		}
	}
	return false
}

func exprMatchesAnyCall(exprs []ast.Expr, patterns []string) bool {
	if len(patterns) == 0 {
		return false
	}
	found := false
	for _, e := range exprs {
		ast.Inspect(e, func(n ast.Node) bool {
			if found {
				return false
			}
			if c, ok := n.(*ast.CallExpr); ok && callMatchesAny(c, patterns) {
				found = true
				return false
			}
			return true
		})
	}
	return found
}

func exprRefsTainted(exprs []ast.Expr, tainted map[string]bool) bool {
	if len(tainted) == 0 {
		return false
	}
	found := false
	for _, e := range exprs {
		ast.Inspect(e, func(n ast.Node) bool {
			if found {
				return false
			}
			if id, ok := n.(*ast.Ident); ok && tainted[id.Name] {
				found = true
				return false
			}
			return true
		})
	}
	return found
}
