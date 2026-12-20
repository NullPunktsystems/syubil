// SPDX-License-Identifier: Apache-2.0

package pitfall

import (
	"fmt"
	"go/ast"
	"go/token"
	"strconv"
	"strings"
	"unicode"

	"github.com/NullPunktsystems/syubil/pkg/report"
)

func checkFuncPitfalls(fset *token.FileSet, pkgName string, fn *ast.FuncDecl) []report.Finding {
	fnName := funcDisplayName(fn)
	var out []report.Finding

	// Track local variable facts for zero-len slices, nil channels, and non-pointer value vars.
	zeroLenSlices := make(map[string]bool)
	nilChans := make(map[string]bool)
	nonPtrVars := make(map[string]bool)
	mapVars := collectMapVars(fn)
	hasDefer := false

	// Check block-sequential pitfalls (http.Error missing return, os.Exit w/ defer,
	// zero-len copy, nil chan, eager defer arg, append aliasing).
	var walkStmts func(stmts []ast.Stmt, inDeferLit bool)
	walkStmts = func(stmts []ast.Stmt, inDeferLit bool) {
		for idx, stmt := range stmts {
			// 1. Track declarations: `var ch chan T`, `var v MyStruct`, `var dst []T`.
			if ds, ok := stmt.(*ast.DeclStmt); ok {
				if gd, ok := ds.Decl.(*ast.GenDecl); ok && gd.Tok == token.VAR {
					for _, sp := range gd.Specs {
						vs, ok := sp.(*ast.ValueSpec)
						if !ok || len(vs.Values) > 0 {
							continue
						}
						switch vs.Type.(type) {
						case *ast.ChanType:
							for _, nm := range vs.Names {
								nilChans[nm.Name] = true
							}
						case *ast.ArrayType:
							if at := vs.Type.(*ast.ArrayType); at.Len == nil {
								for _, nm := range vs.Names {
									zeroLenSlices[nm.Name] = true
								}
							}
						case *ast.Ident, *ast.SelectorExpr, *ast.StructType:
							for _, nm := range vs.Names {
								nonPtrVars[nm.Name] = true
							}
						}
					}
				}
			}

			// 2. Track assignments: make([]T, 0, n), make(chan T), append aliasing, etc.
			if as, ok := stmt.(*ast.AssignStmt); ok {
				for i, rhs := range as.Rhs {
					if i >= len(as.Lhs) {
						continue
					}
					lhsID, isID := as.Lhs[i].(*ast.Ident)
					if !isID || lhsID.Name == "_" {
						continue
					}
					if isZeroLenMakeSlice(rhs) {
						zeroLenSlices[lhsID.Name] = true
					} else {
						delete(zeroLenSlices, lhsID.Name)
					}
					if isMakeChan(rhs) || !isNilIdent(rhs) {
						delete(nilChans, lhsID.Name)
					}
					// Append assigned to a different slice variable that is still used later.
					if fnd, hit := checkAppendAlias(fset, pkgName, fnName, lhsID.Name, rhs, stmts[idx+1:]); hit {
						out = append(out, fnd)
					}
				}
			}

			// 3. Track defer statements + eager defer argument capture + defer recover().
			if def, ok := stmt.(*ast.DeferStmt); ok {
				hasDefer = true
				if def.Call != nil {
					if id, ok := def.Call.Fun.(*ast.Ident); ok && id.Name == "recover" {
						out = append(out, makeFinding(fset, pkgName, fnName, def.Call.Pos(), kindMisplacedRecover,
							report.StatusFailed, report.SeverityError,
							"defer recover() is a no-op; recover() must be called directly inside a deferred function body",
							"Wrap recover() in a deferred closure: `defer func() { if r := recover(); r != nil { ... } }()`."))
					}
					// Eager defer arg capture: `defer fn(err)` where `err` is assigned later.
					if _, isLit := def.Call.Fun.(*ast.FuncLit); !isLit {
						for _, arg := range def.Call.Args {
							if argID, ok := arg.(*ast.Ident); ok && isErrLikeName(argID.Name) {
								if isVarAssignedInTail(argID.Name, stmts[idx+1:]) {
									out = append(out, makeFinding(fset, pkgName, fnName, argID.Pos(), kindEagerDeferArg,
										report.StatusWarning, report.SeverityWarning,
										fmt.Sprintf("defer evaluates argument %q eagerly before it is assigned later in %s", argID.Name, fnName),
										fmt.Sprintf("Wrap the deferred call in a closure: `defer func() { ...(%s) }()`.", argID.Name)))
								}
							}
						}
					}
					// Walk deferred closure body with inDeferLit = true.
					if fl, ok := def.Call.Fun.(*ast.FuncLit); ok && fl.Body != nil {
						walkStmts(fl.Body.List, true)
					}
				}
				continue
			}

			// 4. http.Error / http.Redirect not followed by return.
			if isHTTPErrorOrRedirectStmt(stmt) && idx+1 < len(stmts) {
				if !isReturnStmt(stmts[idx+1]) {
					out = append(out, makeFinding(fset, pkgName, fnName, stmt.Pos(), kindHTTPMissingReturn,
						report.StatusFailed, report.SeverityError,
						"http.Error/http.Redirect is not followed by return; handler continues executing",
						"Add an explicit `return` immediately after http.Error/http.Redirect."))
				}
			}

			// 5. Guaranteed send on uninitialized nil channel.
			if ss, ok := stmt.(*ast.SendStmt); ok {
				if id, ok := ss.Chan.(*ast.Ident); ok && nilChans[id.Name] {
					out = append(out, makeFinding(fset, pkgName, fnName, ss.Pos(), kindNilChanDeadlock,
						report.StatusFailed, report.SeverityError,
						fmt.Sprintf("send on uninitialized nil channel %q blocks forever (deadlock)", id.Name),
						fmt.Sprintf("Initialize %q with make(chan ...) before sending.", id.Name)))
				}
			}

			// 6. Inspect expressions in this statement (excluding nested blocks/closures handled separately).
			inspectStmtDirectExprs(stmt, func(n ast.Node) {
				switch x := n.(type) {
				case *ast.UnaryExpr:
					if x.Op == token.ARROW {
						if id, ok := x.X.(*ast.Ident); ok && nilChans[id.Name] {
							out = append(out, makeFinding(fset, pkgName, fnName, x.Pos(), kindNilChanDeadlock,
								report.StatusFailed, report.SeverityError,
								fmt.Sprintf("receive from uninitialized nil channel %q blocks forever (deadlock)", id.Name),
								fmt.Sprintf("Initialize %q with make(chan ...) before receiving.", id.Name)))
						}
					}
				case *ast.CallExpr:
					// copy(dst, src) with zero-len dst
					if id, ok := x.Fun.(*ast.Ident); ok && id.Name == "copy" && len(x.Args) == 2 {
						if dstID, ok := x.Args[0].(*ast.Ident); ok && zeroLenSlices[dstID.Name] {
							out = append(out, makeFinding(fset, pkgName, fnName, x.Pos(), kindZeroLenCopy,
								report.StatusFailed, report.SeverityError,
								fmt.Sprintf("copy(%s, ...) copies 0 elements because %s has length 0", dstID.Name, dstID.Name),
								fmt.Sprintf("Allocate %s with non-zero length `make([]T, len(src))` instead of length 0.", dstID.Name)))
						}
					}
					// recover() outside deferred function literal
					if id, ok := x.Fun.(*ast.Ident); ok && id.Name == "recover" && len(x.Args) == 0 && !inDeferLit {
						out = append(out, makeFinding(fset, pkgName, fnName, x.Pos(), kindMisplacedRecover,
							report.StatusFailed, report.SeverityError,
							"recover() called outside a deferred function has no effect",
							"Call recover() directly inside a deferred function literal."))
					}
					// os.Exit / log.Fatal* with active defer
					if hasDefer && isFatalExitCall(x) {
						out = append(out, makeFinding(fset, pkgName, fnName, x.Pos(), kindExitWithDefer,
							report.StatusWarning, report.SeverityWarning,
							"os.Exit/log.Fatal terminates immediately and skips active defer statements in this function",
							"Return an error to main or flush/cleanup explicitly before exiting."))
					}
					// strings/bytes TrimLeft/TrimRight cutset trap
					if fnd, hit := checkTrimCutsetCall(fset, pkgName, fnName, x); hit {
						out = append(out, fnd)
					}
					// errors.As non-pointer target
					if fnd, hit := checkErrorsAsCall(fset, pkgName, fnName, x, nonPtrVars); hit {
						out = append(out, fnd)
					}
					// json.Unmarshal non-pointer destination
					if fnd, hit := checkJSONUnmarshalCall(fset, pkgName, fnName, x, nonPtrVars); hit {
						out = append(out, fnd)
					}
					// sort.Slice / slices.SortFunc <= or >= comparator
					if fnd, hit := checkSortComparatorCall(fset, pkgName, fnName, x); hit {
						out = append(out, fnd)
					}
					// regexp.Compile / MustCompile
					if fnd, hit := checkRegexCall(fset, pkgName, fnName, x); hit {
						out = append(out, fnd)
					}
					// fmt.Printf/Sprintf/Errorf/Fprintf verb mismatch
					if fnd, hit := checkFmtCall(fset, pkgName, fnName, x); hit {
						out = append(out, fnd)
					}
					// raw nanosecond integer literal passed to time.Sleep/NewTimer/WithTimeout
					if fnd, hit := checkRawNanosecondDuration(fset, pkgName, fnName, x); hit {
						out = append(out, fnd)
					}
				}
			})

			// 7. Control-flow recursion + busy-spin select detection.
			switch s := stmt.(type) {
			case *ast.IfStmt:
				walkStmts(s.Body.List, inDeferLit)
				if eb, ok := s.Else.(*ast.BlockStmt); ok {
					walkStmts(eb.List, inDeferLit)
				} else if ei, ok := s.Else.(*ast.IfStmt); ok {
					walkStmts([]ast.Stmt{ei}, inDeferLit)
				}
			case *ast.ForStmt:
				if s.Init == nil && s.Cond == nil && s.Post == nil {
					if fnd, hit := checkBusySpinLoop(fset, pkgName, fnName, s.Body); hit {
						out = append(out, fnd)
					}
				}
				walkStmts(s.Body.List, inDeferLit)
			case *ast.RangeStmt:
				if fnd, hit := checkNonDetMapReturn(fset, pkgName, fnName, s, mapVars); hit {
					out = append(out, fnd)
				}
				walkStmts(s.Body.List, inDeferLit)
			case *ast.SwitchStmt:
				for _, c := range s.Body.List {
					if cc, ok := c.(*ast.CaseClause); ok {
						walkStmts(cc.Body, inDeferLit)
					}
				}
			case *ast.TypeSwitchStmt:
				for _, c := range s.Body.List {
					if cc, ok := c.(*ast.CaseClause); ok {
						walkStmts(cc.Body, inDeferLit)
					}
				}
			case *ast.SelectStmt:
				for _, c := range s.Body.List {
					if cc, ok := c.(*ast.CommClause); ok {
						walkStmts(cc.Body, inDeferLit)
					}
				}
			case *ast.BlockStmt:
				walkStmts(s.List, inDeferLit)
			}
		}
	}

	walkStmts(fn.Body.List, false)
	return out
}

func checkTrimCutsetCall(fset *token.FileSet, pkgName, fnName string, ce *ast.CallExpr) (report.Finding, bool) {
	sel, ok := ce.Fun.(*ast.SelectorExpr)
	if !ok || len(ce.Args) != 2 {
		return report.Finding{}, false
	}
	pkgID, ok := sel.X.(*ast.Ident)
	if !ok || (pkgID.Name != "strings" && pkgID.Name != "bytes") {
		return report.Finding{}, false
	}
	if sel.Sel.Name != "TrimLeft" && sel.Sel.Name != "TrimRight" {
		return report.Finding{}, false
	}
	cutset, ok := stringLitValue(ce.Args[1])
	if !ok || len(cutset) < 2 {
		return report.Finding{}, false
	}
	if !looksLikePrefixOrSuffixNotCutset(cutset) {
		return report.Finding{}, false
	}
	wantFn := "TrimPrefix"
	if sel.Sel.Name == "TrimRight" {
		wantFn = "TrimSuffix"
	}
	return makeFinding(fset, pkgName, fnName, ce.Pos(), kindTrimCutset,
		report.StatusWarning, report.SeverityWarning,
		fmt.Sprintf("%s.%s treats %q as a character set (cutset), not a literal substring", pkgID.Name, sel.Sel.Name, cutset),
		fmt.Sprintf("Use %s.%s(..., %q) if you meant to strip an exact prefix/suffix.", pkgID.Name, wantFn, cutset)), true
}

func looksLikePrefixOrSuffixNotCutset(s string) bool {
	// Pure whitespace/punctuation sets like " \t\r\n", "/\\", ".,;:" are valid cutsets.
	// Alphabetical ranges like "0123456789" or "abcdef" are valid cutsets.
	if s == "0123456789" || s == "abcdef" || s == "ABCDEF" {
		return false
	}
	// Case-paired character sets like "VvAaHhZz \t" are intentional cutsets.
	seenLower := make(map[rune]bool)
	seenUpper := make(map[rune]bool)
	letterCount := 0
	for _, r := range s {
		if unicode.IsLetter(r) {
			letterCount++
			if unicode.IsLower(r) {
				seenLower[r] = true
			} else {
				seenUpper[unicode.ToLower(r)] = true
			}
		}
	}
	pairedCases := 0
	for r := range seenLower {
		if seenUpper[r] {
			pairedCases++
		}
	}
	if pairedCases >= 2 {
		return false
	}
	return letterCount >= 2
}

func checkErrorsAsCall(fset *token.FileSet, pkgName, fnName string, ce *ast.CallExpr, nonPtrVars map[string]bool) (report.Finding, bool) {
	sel, ok := ce.Fun.(*ast.SelectorExpr)
	if !ok || len(ce.Args) != 2 {
		return report.Finding{}, false
	}
	pkgID, ok := sel.X.(*ast.Ident)
	if !ok || pkgID.Name != "errors" || sel.Sel.Name != "As" {
		return report.Finding{}, false
	}
	target := ce.Args[1]
	if isNilIdent(target) {
		return makeFinding(fset, pkgName, fnName, target.Pos(), kindErrorsAsTarget,
			report.StatusFailed, report.SeverityError,
			"errors.As target is nil; errors.As panics at runtime on a nil target",
			"Pass a non-nil pointer to an error-implementing variable (e.g. `&targetErr`)."), true
	}
	if _, isLit := target.(*ast.CompositeLit); isLit {
		return makeFinding(fset, pkgName, fnName, target.Pos(), kindErrorsAsTarget,
			report.StatusFailed, report.SeverityError,
			"errors.As target is a non-pointer composite literal; errors.As requires a pointer",
			"Declare `var target *MyErr` and pass `&target`."), true
	}
	if id, ok := target.(*ast.Ident); ok && nonPtrVars[id.Name] {
		return makeFinding(fset, pkgName, fnName, target.Pos(), kindErrorsAsTarget,
			report.StatusFailed, report.SeverityError,
			fmt.Sprintf("errors.As target %q is a non-pointer value; errors.As panics at runtime", id.Name),
			fmt.Sprintf("Pass a pointer to %q (e.g. `&%s`).", id.Name, id.Name)), true
	}
	return report.Finding{}, false
}

func checkJSONUnmarshalCall(fset *token.FileSet, pkgName, fnName string, ce *ast.CallExpr, nonPtrVars map[string]bool) (report.Finding, bool) {
	sel, ok := ce.Fun.(*ast.SelectorExpr)
	if !ok || len(ce.Args) != 2 {
		return report.Finding{}, false
	}
	pkgID, ok := sel.X.(*ast.Ident)
	if !ok || pkgID.Name != "json" || sel.Sel.Name != "Unmarshal" {
		return report.Finding{}, false
	}
	dest := ce.Args[1]
	if id, ok := dest.(*ast.Ident); ok && nonPtrVars[id.Name] {
		return makeFinding(fset, pkgName, fnName, dest.Pos(), kindJSONTrap,
			report.StatusFailed, report.SeverityError,
			fmt.Sprintf("json.Unmarshal destination %q is a non-pointer value and will always fail with InvalidUnmarshalError", id.Name),
			fmt.Sprintf("Pass `&%s` to json.Unmarshal.", id.Name)), true
	}
	return report.Finding{}, false
}

func checkSortComparatorCall(fset *token.FileSet, pkgName, fnName string, ce *ast.CallExpr) (report.Finding, bool) {
	sel, ok := ce.Fun.(*ast.SelectorExpr)
	if !ok || len(ce.Args) < 2 {
		return report.Finding{}, false
	}
	pkgID, ok := sel.X.(*ast.Ident)
	if !ok || pkgID.Name != "sort" {
		return report.Finding{}, false
	}
	if sel.Sel.Name != "Slice" && sel.Sel.Name != "SliceStable" {
		return report.Finding{}, false
	}
	fl, ok := ce.Args[1].(*ast.FuncLit)
	if !ok || fl.Body == nil || len(fl.Body.List) != 1 {
		return report.Finding{}, false
	}
	ret, ok := fl.Body.List[0].(*ast.ReturnStmt)
	if !ok || len(ret.Results) != 1 {
		return report.Finding{}, false
	}
	be, ok := ret.Results[0].(*ast.BinaryExpr)
	if !ok || (be.Op != token.LEQ && be.Op != token.GEQ) {
		return report.Finding{}, false
	}
	wantOp := "<"
	if be.Op == token.GEQ {
		wantOp = ">"
	}
	return makeFinding(fset, pkgName, fnName, be.Pos(), kindSortComparator,
		report.StatusFailed, report.SeverityError,
		fmt.Sprintf("sort.%s comparator uses %q, violating strict weak ordering (can panic or corrupt sort)", sel.Sel.Name, be.Op.String()),
		fmt.Sprintf("Use strict inequality %q instead of %q.", wantOp, be.Op.String())), true
}

func checkBusySpinLoop(fset *token.FileSet, pkgName, fnName string, body *ast.BlockStmt) (report.Finding, bool) {
	if body == nil || len(body.List) != 1 {
		return report.Finding{}, false
	}
	sel, ok := body.List[0].(*ast.SelectStmt)
	if !ok || sel.Body == nil {
		return report.Finding{}, false
	}
	for _, st := range sel.Body.List {
		cc, ok := st.(*ast.CommClause)
		if !ok || cc.Comm != nil {
			continue
		}
		// Found default: clause inside unconditional `for { select { ... default: ... } }`.
		if !defaultClauseExitsOrSleeps(cc.Body) {
			return makeFinding(fset, pkgName, fnName, cc.Pos(), kindBusySpinSelect,
				report.StatusFailed, report.SeverityError,
				"select with non-blocking default inside unconditional for-loop causes 100% CPU busy-spin",
				"Remove the default case to block on channels, or return/break/sleep in default."), true
		}
	}
	return report.Finding{}, false
}

func defaultClauseExitsOrSleeps(stmts []ast.Stmt) bool {
	for _, st := range stmts {
		switch s := st.(type) {
		case *ast.ReturnStmt, *ast.BranchStmt:
			return true
		case *ast.ExprStmt:
			if ce, ok := s.X.(*ast.CallExpr); ok {
				if sel, ok := ce.Fun.(*ast.SelectorExpr); ok {
					if sel.Sel.Name == "Sleep" || sel.Sel.Name == "Gosched" {
						return true
					}
				}
			}
		}
	}
	return false
}

func checkAppendAlias(fset *token.FileSet, pkgName, fnName, lhsName string, rhs ast.Expr, tail []ast.Stmt) (report.Finding, bool) {
	ce, ok := rhs.(*ast.CallExpr)
	if !ok || len(ce.Args) < 2 {
		return report.Finding{}, false
	}
	fnID, ok := ce.Fun.(*ast.Ident)
	if !ok || fnID.Name != "append" {
		return report.Finding{}, false
	}
	srcID, ok := ce.Args[0].(*ast.Ident)
	if !ok || srcID.Name == lhsName || srcID.Name == "nil" {
		return report.Finding{}, false
	}
	// Only flag when src slice is also mutated or appended again in the remaining statements.
	for _, st := range tail {
		if as, ok := st.(*ast.AssignStmt); ok {
			for _, r := range as.Rhs {
				if c2, ok := r.(*ast.CallExpr); ok {
					if id2, ok := c2.Fun.(*ast.Ident); ok && id2.Name == "append" && len(c2.Args) >= 1 {
						if s2, ok := c2.Args[0].(*ast.Ident); ok && s2.Name == srcID.Name {
							return makeFinding(fset, pkgName, fnName, ce.Pos(), kindAppendAlias,
								report.StatusWarning, report.SeverityWarning,
								fmt.Sprintf("%s = append(%s, ...) aliases %s's backing array while %s is appended again later",
									lhsName, srcID.Name, srcID.Name, srcID.Name),
								fmt.Sprintf("Clone %s or use a 3-index full slice expression `%s[:len(%s):len(%s)]` before appending.",
									srcID.Name, srcID.Name, srcID.Name, srcID.Name)), true
						}
					}
				}
			}
		}
	}
	return report.Finding{}, false
}

func inspectStmtDirectExprs(stmt ast.Stmt, fn func(ast.Node)) {
	var visit func(n ast.Node)
	visit = func(n ast.Node) {
		if n == nil {
			return
		}
		ast.Inspect(n, func(cur ast.Node) bool {
			if cur == nil {
				return false
			}
			switch cur.(type) {
			case *ast.BlockStmt, *ast.FuncLit:
				return false
			}
			fn(cur)
			return true
		})
	}
	switch s := stmt.(type) {
	case *ast.IfStmt:
		if s.Init != nil {
			inspectStmtDirectExprs(s.Init, fn)
		}
		visit(s.Cond)
	case *ast.ForStmt:
		if s.Init != nil {
			inspectStmtDirectExprs(s.Init, fn)
		}
		visit(s.Cond)
		if s.Post != nil {
			inspectStmtDirectExprs(s.Post, fn)
		}
	case *ast.RangeStmt:
		visit(s.X)
	case *ast.SwitchStmt:
		if s.Init != nil {
			inspectStmtDirectExprs(s.Init, fn)
		}
		visit(s.Tag)
	case *ast.TypeSwitchStmt:
		if s.Init != nil {
			inspectStmtDirectExprs(s.Init, fn)
		}
	case *ast.SelectStmt, *ast.BlockStmt:
	default:
		visit(stmt)
	}
}

func isZeroLenMakeSlice(e ast.Expr) bool {
	ce, ok := e.(*ast.CallExpr)
	if !ok || len(ce.Args) < 2 {
		return false
	}
	id, ok := ce.Fun.(*ast.Ident)
	if !ok || id.Name != "make" {
		return false
	}
	at, ok := ce.Args[0].(*ast.ArrayType)
	if !ok || at.Len != nil {
		return false
	}
	bl, ok := ce.Args[1].(*ast.BasicLit)
	if !ok || bl.Kind != token.INT {
		return false
	}
	v, err := strconv.ParseInt(bl.Value, 0, 64)
	return err == nil && v == 0
}

func isMakeChan(e ast.Expr) bool {
	ce, ok := e.(*ast.CallExpr)
	if !ok || len(ce.Args) < 1 {
		return false
	}
	id, ok := ce.Fun.(*ast.Ident)
	if !ok || id.Name != "make" {
		return false
	}
	_, isChan := ce.Args[0].(*ast.ChanType)
	return isChan
}

func isNilIdent(e ast.Expr) bool {
	id, ok := e.(*ast.Ident)
	return ok && id.Name == "nil"
}

func isHTTPErrorOrRedirectStmt(stmt ast.Stmt) bool {
	es, ok := stmt.(*ast.ExprStmt)
	if !ok {
		return false
	}
	ce, ok := es.X.(*ast.CallExpr)
	if !ok {
		return false
	}
	sel, ok := ce.Fun.(*ast.SelectorExpr)
	if !ok {
		return false
	}
	pkgID, ok := sel.X.(*ast.Ident)
	if !ok || pkgID.Name != "http" {
		return false
	}
	return sel.Sel.Name == "Error" || sel.Sel.Name == "Redirect"
}

func isReturnStmt(stmt ast.Stmt) bool {
	_, ok := stmt.(*ast.ReturnStmt)
	return ok
}

func isFatalExitCall(ce *ast.CallExpr) bool {
	sel, ok := ce.Fun.(*ast.SelectorExpr)
	if !ok {
		return false
	}
	pkgID, ok := sel.X.(*ast.Ident)
	if !ok {
		return false
	}
	if pkgID.Name == "os" && sel.Sel.Name == "Exit" {
		return true
	}
	if pkgID.Name == "log" && (sel.Sel.Name == "Fatal" || sel.Sel.Name == "Fatalf" || sel.Sel.Name == "Fatalln") {
		return true
	}
	return false
}

func isErrLikeName(name string) bool {
	return name == "err" || strings.HasSuffix(name, "Err") || strings.HasSuffix(name, "Error")
}

func isVarAssignedInTail(name string, tail []ast.Stmt) bool {
	assigned := false
	for _, st := range tail {
		ast.Inspect(st, func(n ast.Node) bool {
			if assigned {
				return false
			}
			if as, ok := n.(*ast.AssignStmt); ok {
				for _, lhs := range as.Lhs {
					if id, ok := lhs.(*ast.Ident); ok && id.Name == name {
						assigned = true
						return false
					}
				}
			}
			return true
		})
	}
	return assigned
}
