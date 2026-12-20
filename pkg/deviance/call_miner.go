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

type callCheckSite struct {
	loc     siteLoc
	checked bool
}

var ignoredReturnCallees = map[string]bool{
	"append": true, "cap": true, "clear": true, "close": true, "complex": true,
	"copy": true, "delete": true, "imag": true, "len": true, "make": true,
	"max": true, "min": true, "new": true, "panic": true, "print": true,
	"println": true, "real": true, "recover": true,
	"fmt.Print": true, "fmt.Printf": true, "fmt.Println": true,
	"fmt.Fprint": true, "fmt.Fprintf": true, "fmt.Fprintln": true,
	"fmt.Sprint": true, "fmt.Sprintf": true, "fmt.Sprintln": true,
	"fmt.Errorf": true, "errors.New": true,
	"log.Print": true, "log.Printf": true, "log.Println": true,
	"log.Fatal": true, "log.Fatalf": true, "log.Fatalln": true,
	"strings.TrimSpace": true, "strings.ToLower": true, "strings.ToUpper": true,
	"strings.Join": true, "strings.Split": true, "strings.ReplaceAll": true,
}

func mineReturnChecks(pkgs []PackageInput, opts Options) []report.Finding {
	errSites := make(map[string][]callCheckSite)
	nilSites := make(map[string][]callCheckSite)

	for _, p := range pkgs {
		for _, f := range p.Files {
			for _, decl := range f.Decls {
				fn, ok := decl.(*ast.FuncDecl)
				if !ok || fn.Body == nil {
					continue
				}
				fnName := funcDisplayName(fn)
				collectReturnChecksInBlock(p.Fset, p.PkgName, fnName, fn.Body.List, nil, errSites, nilSites)
			}
		}
	}

	minSamples := opts.minSamples()
	minConf := opts.minConfidence()
	var out []report.Finding

	for _, callee := range sortedKeys(errSites) {
		if opts.isIgnored(callee) || ignoredReturnCallees[callee] {
			continue
		}
		sites := errSites[callee]
		if len(sites) < minSamples {
			continue
		}
		checked, unchecked := partitionCheckSites(sites)
		if len(unchecked) == 0 {
			continue
		}
		conf := float64(checked) / float64(len(sites))
		if conf < minConf {
			continue
		}
		for _, u := range unchecked {
			out = append(out, report.Finding{
				RuleID:   RuleDeviance,
				Kind:     kindUncheckedError,
				Status:   report.StatusWarning,
				Severity: report.SeverityWarning,
				Package:  u.loc.pkg,
				Function: u.loc.fn,
				File:     u.loc.file,
				Line:     u.loc.line,
				Col:      u.loc.col,
				Message: fmt.Sprintf(
					"deviant return check: %s is checked in %d/%d (%.0f%%) call sites, but its result is ignored here",
					callee, checked, len(sites), conf*100,
				),
				Suggestion: fmt.Sprintf("Check and handle the return value/error of %s consistently with other callers.", callee),
			})
		}
	}

	for _, callee := range sortedKeys(nilSites) {
		if opts.isIgnored(callee) || ignoredReturnCallees[callee] {
			continue
		}
		sites := nilSites[callee]
		if len(sites) < minSamples {
			continue
		}
		checked, unchecked := partitionCheckSites(sites)
		if len(unchecked) == 0 {
			continue
		}
		conf := float64(checked) / float64(len(sites))
		if conf < minConf {
			continue
		}
		for _, u := range unchecked {
			out = append(out, report.Finding{
				RuleID:   RuleDeviance,
				Kind:     kindUncheckedNil,
				Status:   report.StatusWarning,
				Severity: report.SeverityWarning,
				Package:  u.loc.pkg,
				Function: u.loc.fn,
				File:     u.loc.file,
				Line:     u.loc.line,
				Col:      u.loc.col,
				Message: fmt.Sprintf(
					"deviant nil check: result of %s is checked against nil in %d/%d (%.0f%%) call sites, but dereferenced unchecked here",
					callee, checked, len(sites), conf*100,
				),
				Suggestion: fmt.Sprintf("Check the return value of %s for nil before dereferencing it.", callee),
			})
		}
	}

	return out
}

func partitionCheckSites(sites []callCheckSite) (int, []callCheckSite) {
	checked := 0
	var unchecked []callCheckSite
	for _, s := range sites {
		if s.checked {
			checked++
		} else {
			unchecked = append(unchecked, s)
		}
	}
	return checked, unchecked
}

func collectReturnChecksInBlock(
	fset *token.FileSet,
	pkgName, fnName string,
	stmts []ast.Stmt,
	enclosingTail []ast.Stmt,
	errSites, nilSites map[string][]callCheckSite,
) {
	for i, stmt := range stmts {
		tail := stmts[i+1:]
		nextEnclosing := tail
		if len(enclosingTail) > 0 {
			nextEnclosing = make([]ast.Stmt, 0, len(tail)+len(enclosingTail))
			nextEnclosing = append(nextEnclosing, tail...)
			nextEnclosing = append(nextEnclosing, enclosingTail...)
		}
		switch s := stmt.(type) {
		case *ast.ExprStmt:
			if ce, ok := s.X.(*ast.CallExpr); ok {
				if callee := canonicalCallee(ce); callee != "" {
					errSites[callee] = append(errSites[callee], callCheckSite{
						loc:     locFromPos(fset, pkgName, fnName, ce.Pos()),
						checked: false,
					})
				}
			}
		case *ast.AssignStmt:
			if len(s.Rhs) == 1 {
				if ce, ok := s.Rhs[0].(*ast.CallExpr); ok {
					callee := canonicalCallee(ce)
					if callee == "" {
						break
					}
					loc := locFromPos(fset, pkgName, fnName, ce.Pos())
					lastLHS := s.Lhs[len(s.Lhs)-1]
					if id, ok := lastLHS.(*ast.Ident); ok {
						if id.Name == "_" {
							errSites[callee] = append(errSites[callee], callCheckSite{loc: loc, checked: false})
						} else if len(s.Lhs) >= 2 || isErrVarName(id.Name) {
							checked := isVarUsedOrCheckedInTail(id.Name, tail)
							if !checked && s.Tok == token.ASSIGN && len(enclosingTail) > 0 {
								checked = isVarUsedOrCheckedInTail(id.Name, enclosingTail)
							}
							errSites[callee] = append(errSites[callee], callCheckSite{loc: loc, checked: checked})
						}
					}
					if len(s.Lhs) == 1 {
						if id, ok := s.Lhs[0].(*ast.Ident); ok && id.Name != "_" && !isErrVarName(id.Name) {
							state := classifyNilUseInTail(id.Name, tail)
							if state == 0 && s.Tok == token.ASSIGN && len(enclosingTail) > 0 {
								state = classifyNilUseInTail(id.Name, enclosingTail)
							}
							if state == 1 {
								nilSites[callee] = append(nilSites[callee], callCheckSite{loc: loc, checked: true})
							} else if state == -1 {
								nilSites[callee] = append(nilSites[callee], callCheckSite{loc: loc, checked: false})
							}
						}
					}
				}
			}
		case *ast.ReturnStmt:
			for _, res := range s.Results {
				if ce, ok := res.(*ast.CallExpr); ok {
					if callee := canonicalCallee(ce); callee != "" {
						errSites[callee] = append(errSites[callee], callCheckSite{
							loc:     locFromPos(fset, pkgName, fnName, ce.Pos()),
							checked: true,
						})
					}
				}
			}
		case *ast.IfStmt:
			if as, ok := s.Init.(*ast.AssignStmt); ok && len(as.Rhs) == 1 {
				if ce, ok := as.Rhs[0].(*ast.CallExpr); ok {
					if callee := canonicalCallee(ce); callee != "" {
						loc := locFromPos(fset, pkgName, fnName, ce.Pos())
						lastLHS := as.Lhs[len(as.Lhs)-1]
						if id, ok := lastLHS.(*ast.Ident); ok && id.Name != "_" && exprMentionsIdent(s.Cond, id.Name) {
							if len(as.Lhs) >= 2 || isErrVarName(id.Name) {
								errSites[callee] = append(errSites[callee], callCheckSite{loc: loc, checked: true})
							} else if isNilComparison(s.Cond, id.Name) {
								nilSites[callee] = append(nilSites[callee], callCheckSite{loc: loc, checked: true})
							}
						}
					}
				}
			}
			collectReturnChecksInBlock(fset, pkgName, fnName, s.Body.List, nextEnclosing, errSites, nilSites)
			if eb, ok := s.Else.(*ast.BlockStmt); ok {
				collectReturnChecksInBlock(fset, pkgName, fnName, eb.List, nextEnclosing, errSites, nilSites)
			} else if ei, ok := s.Else.(*ast.IfStmt); ok {
				collectReturnChecksInBlock(fset, pkgName, fnName, []ast.Stmt{ei}, nextEnclosing, errSites, nilSites)
			}
		case *ast.ForStmt:
			collectReturnChecksInBlock(fset, pkgName, fnName, s.Body.List, nextEnclosing, errSites, nilSites)
		case *ast.RangeStmt:
			collectReturnChecksInBlock(fset, pkgName, fnName, s.Body.List, nextEnclosing, errSites, nilSites)
		case *ast.SwitchStmt:
			for _, c := range s.Body.List {
				if cc, ok := c.(*ast.CaseClause); ok {
					collectReturnChecksInBlock(fset, pkgName, fnName, cc.Body, nextEnclosing, errSites, nilSites)
				}
			}
		case *ast.TypeSwitchStmt:
			for _, c := range s.Body.List {
				if cc, ok := c.(*ast.CaseClause); ok {
					collectReturnChecksInBlock(fset, pkgName, fnName, cc.Body, nextEnclosing, errSites, nilSites)
				}
			}
		case *ast.SelectStmt:
			for _, c := range s.Body.List {
				if cc, ok := c.(*ast.CommClause); ok {
					collectReturnChecksInBlock(fset, pkgName, fnName, cc.Body, nextEnclosing, errSites, nilSites)
				}
			}
		case *ast.BlockStmt:
			collectReturnChecksInBlock(fset, pkgName, fnName, s.List, nextEnclosing, errSites, nilSites)
		}
	}
}

func isErrVarName(name string) bool {
	return name == "err" || strings.HasSuffix(name, "Err") || strings.HasSuffix(name, "Error")
}

func isVarUsedOrCheckedInTail(name string, tail []ast.Stmt) bool {
	for _, st := range tail {
		if stmtOverwritesVar(st, name) && !stmtReadsVarBeforeWrite(st, name) {
			return false
		}
		used := false
		ast.Inspect(st, func(n ast.Node) bool {
			if id, ok := n.(*ast.Ident); ok && id.Name == name {
				used = true
				return false
			}
			return true
		})
		if used {
			return true
		}
	}
	return false
}

func classifyNilUseInTail(name string, tail []ast.Stmt) int {
	for _, st := range tail {
		if stmtOverwritesVar(st, name) && !stmtReadsVarBeforeWrite(st, name) {
			return 0
		}
		if ifs, ok := st.(*ast.IfStmt); ok && isNilComparison(ifs.Cond, name) {
			return 1
		}
		if stmtChecksNil(st, name) {
			return 1
		}
		if stmtDerefsVar(st, name) {
			return -1
		}
	}
	return 0
}

func stmtOverwritesVar(st ast.Stmt, name string) bool {
	as, ok := st.(*ast.AssignStmt)
	if !ok {
		return false
	}
	for _, lhs := range as.Lhs {
		if id, ok := lhs.(*ast.Ident); ok && id.Name == name {
			return true
		}
	}
	return false
}

func stmtReadsVarBeforeWrite(st ast.Stmt, name string) bool {
	as, ok := st.(*ast.AssignStmt)
	if !ok {
		return false
	}
	for _, rhs := range as.Rhs {
		if exprMentionsIdent(rhs, name) {
			return true
		}
	}
	return false
}

func stmtChecksNil(st ast.Stmt, name string) bool {
	found := false
	ast.Inspect(st, func(n ast.Node) bool {
		if be, ok := n.(*ast.BinaryExpr); ok && isNilComparison(be, name) {
			found = true
			return false
		}
		return true
	})
	return found
}

func stmtDerefsVar(st ast.Stmt, name string) bool {
	found := false
	ast.Inspect(st, func(n ast.Node) bool {
		switch x := n.(type) {
		case *ast.SelectorExpr:
			if id, ok := x.X.(*ast.Ident); ok && id.Name == name {
				found = true
				return false
			}
		case *ast.StarExpr:
			if id, ok := x.X.(*ast.Ident); ok && id.Name == name {
				found = true
				return false
			}
		}
		return true
	})
	return found
}

func isNilComparison(expr ast.Expr, name string) bool {
	found := false
	ast.Inspect(expr, func(n ast.Node) bool {
		be, ok := n.(*ast.BinaryExpr)
		if !ok || (be.Op != token.EQL && be.Op != token.NEQ) {
			return true
		}
		lID, lok := be.X.(*ast.Ident)
		rID, rok := be.Y.(*ast.Ident)
		if lok && rok && ((lID.Name == name && rID.Name == "nil") || (rID.Name == name && lID.Name == "nil")) {
			found = true
			return false
		}
		return true
	})
	return found
}

func exprMentionsIdent(expr ast.Expr, name string) bool {
	found := false
	ast.Inspect(expr, func(n ast.Node) bool {
		if id, ok := n.(*ast.Ident); ok && id.Name == name {
			found = true
			return false
		}
		return true
	})
	return found
}

func canonicalCallee(ce *ast.CallExpr) string {
	switch fn := ce.Fun.(type) {
	case *ast.Ident:
		return fn.Name
	case *ast.SelectorExpr:
		if id, ok := fn.X.(*ast.Ident); ok {
			return id.Name + "." + fn.Sel.Name
		}
		return "*." + fn.Sel.Name
	default:
		return ""
	}
}

// ---------------------------------------------------------------------------
// Paired-Call & Precondition-Guard Consistency Miner
// ---------------------------------------------------------------------------

type firstCallSite struct {
	loc      siteLoc
	afterSet map[string]bool
}

type guardSite struct {
	loc     siteLoc
	argName string
	guarded bool
}

func minePairedCallsAndGuards(pkgs []PackageInput, opts Options) []report.Finding {
	firstSites := make(map[string][]firstCallSite)
	guardSites := make(map[string][]guardSite)

	for _, p := range pkgs {
		for _, f := range p.Files {
			for _, decl := range f.Decls {
				fn, ok := decl.(*ast.FuncDecl)
				if !ok || fn.Body == nil {
					continue
				}
				fnName := funcDisplayName(fn)
				collectPairedCallsInFunc(p.Fset, p.PkgName, fnName, fn.Body, firstSites)
				collectGuardsInBlock(p.Fset, p.PkgName, fnName, fn.Body.List, map[string]bool{}, guardSites)
			}
		}
	}

	minSamples := opts.minSamples()
	minConf := opts.minConfidence()
	var out []report.Finding

	for _, first := range sortedKeys(firstSites) {
		if opts.isIgnored(first) {
			continue
		}
		sites := firstSites[first]
		total := len(sites)
		if total < minSamples {
			continue
		}
		partnerCount := make(map[string]int)
		for _, s := range sites {
			for m2 := range s.afterSet {
				partnerCount[m2]++
			}
		}
		bestSecond := ""
		bestCount := 0
		for _, m2 := range sortedKeys(partnerCount) {
			if opts.isIgnored(m2) {
				continue
			}
			if partnerCount[m2] > bestCount {
				bestCount = partnerCount[m2]
				bestSecond = m2
			}
		}
		if bestSecond == "" || bestCount == total {
			continue
		}
		conf := float64(bestCount) / float64(total)
		if conf < minConf {
			continue
		}
		for _, s := range sites {
			if s.afterSet[bestSecond] {
				continue
			}
			out = append(out, report.Finding{
				RuleID:   RuleDeviance,
				Kind:     kindMissingPairCall,
				Status:   report.StatusWarning,
				Severity: report.SeverityWarning,
				Package:  s.loc.pkg,
				Function: s.loc.fn,
				File:     s.loc.file,
				Line:     s.loc.line,
				Col:      s.loc.col,
				Message: fmt.Sprintf(
					"deviant paired call: %s() is followed by %s() in %d/%d (%.0f%%) functions, but %s() is missing here",
					first, bestSecond, bestCount, total, conf*100, bestSecond,
				),
				Suggestion: fmt.Sprintf("Call or defer %s() after %s() to match the established pairing protocol.", bestSecond, first),
			})
		}
	}

	for _, callee := range sortedKeys(guardSites) {
		if opts.isIgnored(callee) || ignoredReturnCallees[callee] {
			continue
		}
		sites := guardSites[callee]
		if len(sites) < minSamples {
			continue
		}
		guarded := 0
		var unguarded []guardSite
		for _, s := range sites {
			if s.guarded {
				guarded++
			} else {
				unguarded = append(unguarded, s)
			}
		}
		if len(unguarded) == 0 {
			continue
		}
		conf := float64(guarded) / float64(len(sites))
		if conf < minConf {
			continue
		}
		for _, u := range unguarded {
			out = append(out, report.Finding{
				RuleID:   RuleDeviance,
				Kind:     kindMissingGuard,
				Status:   report.StatusWarning,
				Severity: report.SeverityWarning,
				Package:  u.loc.pkg,
				Function: u.loc.fn,
				File:     u.loc.file,
				Line:     u.loc.line,
				Col:      u.loc.col,
				Message: fmt.Sprintf(
					"deviant guard: argument to %s is guarded (nil/len check) in %d/%d (%.0f%%) call sites, but %s is passed unguarded here",
					callee, guarded, len(sites), conf*100, u.argName,
				),
				Suggestion: fmt.Sprintf("Guard %s (e.g. non-nil or len > 0) before calling %s.", u.argName, callee),
			})
		}
	}

	return out
}

var pureUtilityPackages = map[string]bool{
	"math": true, "strings": true, "bytes": true, "filepath": true, "path": true,
	"strconv": true, "fmt": true, "sort": true, "slices": true, "maps": true,
	"time": true, "unicode": true, "utf8": true, "regexp": true, "reflect": true,
	"errors": true, "cmp": true, "bits": true, "binary": true, "hex": true,
	"base64": true, "json": true, "url": true, "http": true, "ast": true,
	"token": true, "types": true, "flag": true, "image": true, "color": true,
}

func collectPairedCallsInFunc(
	fset *token.FileSet,
	pkgName, fnName string,
	body *ast.BlockStmt,
	firstSites map[string][]firstCallSite,
) {
	type callRec struct {
		method string
		loc    siteLoc
	}
	perRecv := make(map[string][]callRec)
	ast.Inspect(body, func(n ast.Node) bool {
		if _, ok := n.(*ast.FuncLit); ok {
			return false
		}
		ce, ok := n.(*ast.CallExpr)
		if !ok {
			return true
		}
		sel, ok := ce.Fun.(*ast.SelectorExpr)
		if !ok {
			return true
		}
		rk := exprKey(sel.X)
		if rk == "" || pureUtilityPackages[rk] {
			return true
		}
		perRecv[rk] = append(perRecv[rk], callRec{
			method: sel.Sel.Name,
			loc:    locFromPos(fset, pkgName, fnName, ce.Pos()),
		})
		return true
	})

	for _, seq := range perRecv {
		seenFirst := make(map[string]bool)
		for i, c := range seq {
			if seenFirst[c.method] {
				continue
			}
			seenFirst[c.method] = true
			afterSet := make(map[string]bool)
			for j := i + 1; j < len(seq); j++ {
				if seq[j].method != c.method {
					afterSet[seq[j].method] = true
				}
			}
			firstSites[c.method] = append(firstSites[c.method], firstCallSite{
				loc:      c.loc,
				afterSet: afterSet,
			})
		}
	}
}

func collectGuardsInBlock(
	fset *token.FileSet,
	pkgName, fnName string,
	stmts []ast.Stmt,
	guardedVars map[string]bool,
	guardSites map[string][]guardSite,
) {
	localGuarded := make(map[string]bool, len(guardedVars))
	for k, v := range guardedVars {
		localGuarded[k] = v
	}

	for _, stmt := range stmts {
		switch s := stmt.(type) {
		case *ast.IfStmt:
			thenGuarded := make(map[string]bool, len(localGuarded))
			for k, v := range localGuarded {
				thenGuarded[k] = v
			}
			for _, v := range extractPositiveGuardVars(s.Cond) {
				thenGuarded[v] = true
			}
			if blockAlwaysExits(s.Body) {
				for _, v := range extractNegativeGuardVars(s.Cond) {
					localGuarded[v] = true
				}
			}
			collectGuardsInBlock(fset, pkgName, fnName, s.Body.List, thenGuarded, guardSites)
			if eb, ok := s.Else.(*ast.BlockStmt); ok {
				collectGuardsInBlock(fset, pkgName, fnName, eb.List, localGuarded, guardSites)
			} else if ei, ok := s.Else.(*ast.IfStmt); ok {
				collectGuardsInBlock(fset, pkgName, fnName, []ast.Stmt{ei}, localGuarded, guardSites)
			}
		case *ast.ForStmt:
			collectGuardsInBlock(fset, pkgName, fnName, s.Body.List, localGuarded, guardSites)
		case *ast.RangeStmt:
			collectGuardsInBlock(fset, pkgName, fnName, s.Body.List, localGuarded, guardSites)
		case *ast.BlockStmt:
			collectGuardsInBlock(fset, pkgName, fnName, s.List, localGuarded, guardSites)
		default:
			ast.Inspect(stmt, func(n ast.Node) bool {
				if _, ok := n.(*ast.FuncLit); ok {
					return false
				}
				ce, ok := n.(*ast.CallExpr)
				if !ok || len(ce.Args) == 0 {
					return true
				}
				id, ok := ce.Args[0].(*ast.Ident)
				if !ok || id.Name == "nil" || id.Name == "true" || id.Name == "false" {
					return true
				}
				callee := canonicalCallee(ce)
				if callee == "" {
					return true
				}
				guardSites[callee] = append(guardSites[callee], guardSite{
					loc:     locFromPos(fset, pkgName, fnName, ce.Pos()),
					argName: id.Name,
					guarded: localGuarded[id.Name],
				})
				return true
			})
		}
	}
}

func extractPositiveGuardVars(cond ast.Expr) []string {
	var vars []string
	ast.Inspect(cond, func(n ast.Node) bool {
		be, ok := n.(*ast.BinaryExpr)
		if !ok {
			return true
		}
		if be.Op == token.NEQ {
			if l, ok := be.X.(*ast.Ident); ok {
				if r, ok := be.Y.(*ast.Ident); ok && r.Name == "nil" {
					vars = append(vars, l.Name)
				}
			}
		}
		if be.Op == token.GTR || be.Op == token.NEQ || be.Op == token.GEQ {
			if ce, ok := be.X.(*ast.CallExpr); ok {
				if fn, ok := ce.Fun.(*ast.Ident); ok && fn.Name == "len" && len(ce.Args) == 1 {
					if id, ok := ce.Args[0].(*ast.Ident); ok {
						vars = append(vars, id.Name)
					}
				}
			}
		}
		return true
	})
	return vars
}

func extractNegativeGuardVars(cond ast.Expr) []string {
	var vars []string
	ast.Inspect(cond, func(n ast.Node) bool {
		be, ok := n.(*ast.BinaryExpr)
		if !ok {
			return true
		}
		if be.Op == token.EQL {
			if l, ok := be.X.(*ast.Ident); ok {
				if r, ok := be.Y.(*ast.Ident); ok && r.Name == "nil" {
					vars = append(vars, l.Name)
				}
			}
		}
		if be.Op == token.EQL || be.Op == token.LEQ {
			if ce, ok := be.X.(*ast.CallExpr); ok {
				if fn, ok := ce.Fun.(*ast.Ident); ok && fn.Name == "len" && len(ce.Args) == 1 {
					if id, ok := ce.Args[0].(*ast.Ident); ok {
						vars = append(vars, id.Name)
					}
				}
			}
		}
		return true
	})
	return vars
}

func blockAlwaysExits(b *ast.BlockStmt) bool {
	if b == nil || len(b.List) == 0 {
		return false
	}
	switch last := b.List[len(b.List)-1].(type) {
	case *ast.ReturnStmt:
		return true
	case *ast.BranchStmt:
		return last.Tok == token.BREAK || last.Tok == token.CONTINUE
	case *ast.ExprStmt:
		if ce, ok := last.X.(*ast.CallExpr); ok {
			if id, ok := ce.Fun.(*ast.Ident); ok && id.Name == "panic" {
				return true
			}
		}
	}
	return false
}

func sortedKeys[V any](m map[string]V) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}
