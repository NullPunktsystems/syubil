// SPDX-License-Identifier: Apache-2.0

package typestate

import (
	"fmt"
	"go/ast"
	"go/token"
	"sort"
	"strings"

	"github.com/NullPunktsystems/syubil/pkg/report"
)

type resState int

const (
	stateOpen resState = iota
	stateClosed
	stateDeferred
	stateEscaped
)

type trackedRes struct {
	varName       string
	originCall    string
	acquirePos    token.Pos
	validReleases map[string]bool
	state         resState
	closedMethod  string
	isPairedRecv  bool // true when tracking recv.Begin()/recv.Acquire() instead of var := NewX()
}

func cloneState(m map[string]*trackedRes) map[string]*trackedRes {
	out := make(map[string]*trackedRes, len(m))
	for k, v := range m {
		cp := *v
		out[k] = &cp
	}
	return out
}

func analyzeFuncTypestate(fset *token.FileSet, pkgName string, fn *ast.FuncDecl, proto *protocolCatalog) []report.Finding {
	fnName := funcDisplayName(fn)
	var findings []report.Finding
	seenFinding := make(map[string]bool)

	emit := func(pos token.Pos, kind string, status report.Status, sev report.Severity, msg, sugg string) {
		f := makeFinding(fset, pkgName, fnName, pos, kind, status, sev, msg, sugg)
		key := fmt.Sprintf("%s:%d:%s:%s", f.File, f.Line, f.Kind, f.Message)
		if seenFinding[key] {
			return
		}
		seenFinding[key] = true
		findings = append(findings, f)
	}

	// Track which variables are error variables paired with a resource acquisition
	// so `if err != nil { return err }` immediately after `r, err := Open()` does not
	// report a leak on the failed acquisition path.
	errToRes := make(map[string]string)

	var walk func(stmts []ast.Stmt, env map[string]*trackedRes) (map[string]*trackedRes, bool)
	walk = func(stmts []ast.Stmt, env map[string]*trackedRes) (map[string]*trackedRes, bool) {
		for _, stmt := range stmts {
			switch s := stmt.(type) {
			case *ast.AssignStmt:
				handleAssign(s, env, errToRes, proto, emit)
			case *ast.DeferStmt:
				handleDefer(s, env, proto, emit)
			case *ast.ExprStmt:
				handleExprStmt(s, env, proto, emit)
				if isTerminatingCallExpr(s.X) {
					return env, true
				}
			case *ast.ReturnStmt:
				// Any tracked resource returned directly escapes ownership to caller.
				for _, res := range s.Results {
					markEscapedInExpr(res, env)
				}
				// Check for leaked open resources on this return path.
				checkLeaksAtExit(env, s.Pos(), true, emit)
				return env, true
			case *ast.IfStmt:
				if s.Init != nil {
					if as, ok := s.Init.(*ast.AssignStmt); ok {
						handleAssign(as, env, errToRes, proto, emit)
					}
				}
				checkExprUseAfterClose(s.Cond, env, proto, emit)

				thenEnv := cloneState(env)
				elseEnv := cloneState(env)

				// If condition is `err != nil`, the acquired resource tied to `err`
				// is nil/invalid inside the then-branch.
				if errVar := extractNonNilErrVar(s.Cond); errVar != "" {
					if resVar, ok := errToRes[errVar]; ok {
						delete(thenEnv, resVar)
					}
				}
				// If condition is `r == nil`, `r` is nil in then-branch.
				if nilVar := extractNilCheckedVar(s.Cond); nilVar != "" {
					delete(thenEnv, nilVar)
				}

				thenOut, thenTerm := walk(s.Body.List, thenEnv)
				var elseOut map[string]*trackedRes
				var elseTerm bool
				if eb, ok := s.Else.(*ast.BlockStmt); ok {
					elseOut, elseTerm = walk(eb.List, elseEnv)
				} else if ei, ok := s.Else.(*ast.IfStmt); ok {
					elseOut, elseTerm = walk([]ast.Stmt{ei}, elseEnv)
				} else {
					elseOut, elseTerm = elseEnv, false
				}

				if thenTerm && elseTerm {
					return env, true
				}
				if thenTerm {
					env = elseOut
				} else if elseTerm {
					env = thenOut
				} else {
					env = mergeEnvs(thenOut, elseOut)
				}
			case *ast.ForStmt:
				checkExprUseAfterClose(s.Cond, env, proto, emit)
				loopEnv := cloneState(env)
				walk(s.Body.List, loopEnv)
			case *ast.RangeStmt:
				checkExprUseAfterClose(s.X, env, proto, emit)
				loopEnv := cloneState(env)
				walk(s.Body.List, loopEnv)
			case *ast.SwitchStmt:
				checkExprUseAfterClose(s.Tag, env, proto, emit)
				for _, c := range s.Body.List {
					if cc, ok := c.(*ast.CaseClause); ok {
						branchEnv := cloneState(env)
						walk(cc.Body, branchEnv)
					}
				}
			case *ast.BlockStmt:
				var term bool
				env, term = walk(s.List, env)
				if term {
					return env, true
				}
			default:
				checkStmtUseAfterClose(stmt, env, proto, emit)
			}
		}
		return env, false
	}

	endEnv, terminated := walk(fn.Body.List, make(map[string]*trackedRes))
	if !terminated {
		checkLeaksAtExit(endEnv, fn.Body.Rbrace, false, emit)
	}
	return findings
}

type emitFunc func(pos token.Pos, kind string, status report.Status, sev report.Severity, msg, sugg string)

func handleAssign(s *ast.AssignStmt, env map[string]*trackedRes, errToRes map[string]string, proto *protocolCatalog, emit emitFunc) {
	// Check RHS for use-after-close and escape (storing a resource into a struct/slice/map).
	for _, rhs := range s.Rhs {
		checkExprUseAfterClose(rhs, env, proto, emit)
		// Any tracked handle placed inside a composite literal (e.g. &Server{store: store})
		// transfers ownership to that composite object.
		markCompositeLitEscapes(rhs, env)
	}
	// If LHS is a struct field or index expression (e.g., s.conn = conn), mark RHS as escaped.
	for i, lhs := range s.Lhs {
		if _, isIdent := lhs.(*ast.Ident); !isIdent && i < len(s.Rhs) {
			markEscapedInExpr(s.Rhs[i], env)
		}
	}

	if len(s.Rhs) != 1 {
		return
	}
	ce, ok := s.Rhs[0].(*ast.CallExpr)
	if !ok {
		return
	}
	// Check if this call is a resource constructor or custom acquirer.
	rels, origin := matchAcquireCall(ce, proto)
	if len(rels) == 0 {
		// Check if RHS is calling a method on an already-tracked closed variable (handled above).
		// Also check if RHS is a cleanup call like `err := r.Close()`.
		handleCallStateTransition(ce, env, proto, false, emit)
		return
	}

	if len(s.Lhs) == 0 {
		return
	}
	lhsID, ok := s.Lhs[0].(*ast.Ident)
	if !ok || lhsID.Name == "_" || lhsID.Name == "err" || strings.HasSuffix(lhsID.Name, "Err") || strings.HasSuffix(lhsID.Name, "Error") {
		return
	}

	env[lhsID.Name] = &trackedRes{
		varName:       lhsID.Name,
		originCall:    origin,
		acquirePos:    ce.Pos(),
		validReleases: rels,
		state:         stateOpen,
	}
	if len(s.Lhs) >= 2 {
		if errID, ok := s.Lhs[len(s.Lhs)-1].(*ast.Ident); ok && errID.Name != "_" {
			errToRes[errID.Name] = lhsID.Name
		}
	}
}

func handleDefer(ds *ast.DeferStmt, env map[string]*trackedRes, proto *protocolCatalog, emit emitFunc) {
	if ds.Call == nil {
		return
	}
	// Direct `defer r.Close()`
	if handleCallStateTransition(ds.Call, env, proto, true, emit) {
		return
	}
	// Deferred closure `defer func() { _ = r.Close() }()`
	if fl, ok := ds.Call.Fun.(*ast.FuncLit); ok && fl.Body != nil {
		ast.Inspect(fl.Body, func(n ast.Node) bool {
			if ce, ok := n.(*ast.CallExpr); ok {
				handleCallStateTransition(ce, env, proto, true, emit)
			}
			return true
		})
	}
}

func handleExprStmt(es *ast.ExprStmt, env map[string]*trackedRes, proto *protocolCatalog, emit emitFunc) {
	ce, ok := es.X.(*ast.CallExpr)
	if !ok {
		checkExprUseAfterClose(es.X, env, proto, emit)
		return
	}
	if handleCallStateTransition(ce, env, proto, false, emit) {
		return
	}
	// Check for receiver-paired protocol start: e.g. `tx.Begin()`, `pool.Acquire()`.
	if sel, ok := ce.Fun.(*ast.SelectorExpr); ok {
		if recvID, ok := sel.X.(*ast.Ident); ok {
			if rels, ok := proto.pairedMethods[sel.Sel.Name]; ok {
				// Avoid flagging if recv is already tracked as an acquired handle.
				if _, exists := env[recvID.Name]; !exists {
					env[recvID.Name] = &trackedRes{
						varName:       recvID.Name,
						originCall:    recvID.Name + "." + sel.Sel.Name + "()",
						acquirePos:    ce.Pos(),
						validReleases: rels,
						state:         stateOpen,
						isPairedRecv:  true,
					}
					return
				}
			}
		}
	}
	checkExprUseAfterClose(ce, env, proto, emit)
}

func handleCallStateTransition(ce *ast.CallExpr, env map[string]*trackedRes, proto *protocolCatalog, isDefer bool, emit emitFunc) bool {
	sel, ok := ce.Fun.(*ast.SelectorExpr)
	if !ok {
		return false
	}
	recvID, ok := sel.X.(*ast.Ident)
	if !ok {
		return false
	}
	res, tracked := env[recvID.Name]
	if !tracked {
		// Only track 0-arg instance cleanup calls (skip package-level calls like syscall.Close(fd)).
		if len(ce.Args) == 0 && proto.allCleanupNames[sel.Sel.Name] {
			st := stateClosed
			if isDefer {
				st = stateDeferred
			}
			env[recvID.Name] = &trackedRes{
				varName:       recvID.Name,
				originCall:    recvID.Name,
				acquirePos:    ce.Pos(),
				validReleases: map[string]bool{sel.Sel.Name: true},
				state:         st,
				closedMethod:  sel.Sel.Name,
			}
			return true
		}
		return false
	}

	mname := sel.Sel.Name
	// Re-acquiring a closed reusable protocol/lock (e.g. mu.Lock() after mu.Unlock(),
	// or tx.Begin() after tx.End()) transitions the handle back to open.
	if res.state == stateClosed {
		if rels, ok := proto.pairedMethods[mname]; ok {
			res.state = stateOpen
			res.validReleases = rels
			res.closedMethod = ""
			return true
		}
	}
	if res.validReleases[mname] || proto.allCleanupNames[mname] {
		switch res.state {
		case stateClosed:
			// Idiomatic Go: Commit after Rollback or Rollback after Commit is a safe no-op.
			if isTxCommitRollbackPair(res.closedMethod, mname) {
				return true
			}
			emit(ce.Pos(), kindDoubleRelease, report.StatusFailed, report.SeverityError,
				fmt.Sprintf("double release: %s.%s() called after %s.%s() already closed the resource",
					res.varName, mname, res.varName, res.closedMethod),
				fmt.Sprintf("Remove the duplicate %s.%s() call.", res.varName, mname))
		case stateDeferred:
			if !isDefer && !isTxCommitRollbackPair(res.closedMethod, mname) {
				emit(ce.Pos(), kindDoubleRelease, report.StatusWarning, report.SeverityWarning,
					fmt.Sprintf("double release: explicit %s.%s() called while defer %s.%s() is already scheduled",
						res.varName, mname, res.varName, res.closedMethod),
					"Either rely on the deferred cleanup or remove the defer when closing explicitly.")
			}
		case stateOpen:
			if isDefer {
				res.state = stateDeferred
			} else {
				res.state = stateClosed
			}
			res.closedMethod = mname
		}
		return true
	}

	// Non-cleanup method called on a closed resource -> use-after-release!
	// Allow clip.Path `p.Close(); p.End()` finalizing pattern.
	if res.state == stateClosed && !(res.closedMethod == "Close" && mname == "End") {
		emit(ce.Pos(), kindUseAfterRelease, report.StatusFailed, report.SeverityError,
			fmt.Sprintf("use after release: %s.%s() called after %s.%s()",
				res.varName, mname, res.varName, res.closedMethod),
			fmt.Sprintf("Do not use %s after calling %s.%s().", res.varName, res.varName, res.closedMethod))
		return true
	}
	return false
}

func isTxCommitRollbackPair(a, b string) bool {
	return (a == "Rollback" && b == "Commit") || (a == "Commit" && b == "Rollback")
}

func matchAcquireCall(ce *ast.CallExpr, proto *protocolCatalog) (map[string]bool, string) {
	var fnName, fullName string
	switch fn := ce.Fun.(type) {
	case *ast.Ident:
		fnName = fn.Name
		fullName = fn.Name
	case *ast.SelectorExpr:
		fnName = fn.Sel.Name
		if id, ok := fn.X.(*ast.Ident); ok {
			fullName = id.Name + "." + fn.Sel.Name
		} else {
			fullName = fn.Sel.Name
		}
	default:
		return nil, ""
	}

	if rels, ok := proto.customAcquirers[fullName]; ok {
		return rels, fullName + "()"
	}
	if rels, ok := proto.customAcquirers[fnName]; ok {
		return rels, fullName + "()"
	}
	if typ, ok := proto.constructors[fnName]; ok {
		if rels := proto.typeCleanups[typ]; len(rels) > 0 {
			return rels, fullName + "()"
		}
	}
	if rels, ok := proto.pairedMethods[fnName]; ok {
		// Skip cipher.AEAD.Open(dst, nonce, ciphertext, additionalData) which decrypts bytes
		// rather than opening a closeable resource handle.
		if fnName == "Open" && len(ce.Args) >= 4 {
			return nil, ""
		}
		return rels, fullName + "()"
	}
	return nil, ""
}

func checkLeaksAtExit(env map[string]*trackedRes, exitPos token.Pos, isEarlyReturn bool, emit emitFunc) {
	names := make([]string, 0, len(env))
	for k := range env {
		names = append(names, k)
	}
	sort.Strings(names)

	for _, name := range names {
		res := env[name]
		if res.state != stateOpen {
			continue
		}
		rels := sortedSetKeys(res.validReleases)
		relStr := strings.Join(rels, "/")
		if res.isPairedRecv {
			emit(res.acquirePos, kindUnbalancedProtocol, report.StatusWarning, report.SeverityWarning,
				fmt.Sprintf("unbalanced protocol: %s is not paired with %s.%s() before exit",
					res.originCall, res.varName, relStr),
				fmt.Sprintf("Call or defer %s.%s() on all paths after %s.", res.varName, rels[0], res.originCall))
		} else if isEarlyReturn {
			emit(exitPos, kindResourceLeak, report.StatusFailed, report.SeverityError,
				fmt.Sprintf("resource leak on early return: %s (from %s) is not released via %s() before returning",
					res.varName, res.originCall, relStr),
				fmt.Sprintf("Add `defer %s.%s()` immediately after acquiring %s.", res.varName, rels[0], res.varName))
		} else {
			emit(res.acquirePos, kindResourceLeak, report.StatusFailed, report.SeverityError,
				fmt.Sprintf("resource leak: %s (from %s) is never released via %s()",
					res.varName, res.originCall, relStr),
				fmt.Sprintf("Call or defer %s.%s() before leaving the function.", res.varName, rels[0]))
		}
	}
}

func checkExprUseAfterClose(expr ast.Expr, env map[string]*trackedRes, proto *protocolCatalog, emit emitFunc) {
	if expr == nil {
		return
	}
	ast.Inspect(expr, func(n ast.Node) bool {
		if _, ok := n.(*ast.FuncLit); ok {
			return false
		}
		switch x := n.(type) {
		case *ast.CallExpr:
			if sel, ok := x.Fun.(*ast.SelectorExpr); ok {
				if id, ok := sel.X.(*ast.Ident); ok {
					if res, tracked := env[id.Name]; tracked && res.state == stateClosed && !res.validReleases[sel.Sel.Name] && !(res.closedMethod == "Close" && sel.Sel.Name == "End") {
						emit(x.Pos(), kindUseAfterRelease, report.StatusFailed, report.SeverityError,
							fmt.Sprintf("use after release: %s.%s() called after %s.%s()",
								res.varName, sel.Sel.Name, res.varName, res.closedMethod),
							fmt.Sprintf("Do not use %s after calling %s.%s().", res.varName, res.varName, res.closedMethod))
						return false
					}
				}
			}
		case *ast.SelectorExpr:
			if id, ok := x.X.(*ast.Ident); ok {
				if res, tracked := env[id.Name]; tracked && res.state == stateClosed && !res.validReleases[x.Sel.Name] && !proto.allCleanupNames[x.Sel.Name] {
					emit(x.Pos(), kindUseAfterRelease, report.StatusFailed, report.SeverityError,
						fmt.Sprintf("use after release: %s.%s accessed after %s.%s()",
							res.varName, x.Sel.Name, res.varName, res.closedMethod),
						fmt.Sprintf("Do not access %s after calling %s.%s().", res.varName, res.varName, res.closedMethod))
					return false
				}
			}
		}
		return true
	})
}

func checkStmtUseAfterClose(stmt ast.Stmt, env map[string]*trackedRes, proto *protocolCatalog, emit emitFunc) {
	ast.Inspect(stmt, func(n ast.Node) bool {
		if _, ok := n.(*ast.FuncLit); ok {
			return false
		}
		if e, ok := n.(ast.Expr); ok {
			checkExprUseAfterClose(e, env, proto, emit)
			return false
		}
		return true
	})
}

func markEscapedInExpr(expr ast.Expr, env map[string]*trackedRes) {
	ast.Inspect(expr, func(n ast.Node) bool {
		if id, ok := n.(*ast.Ident); ok {
			if res, ok := env[id.Name]; ok && res.state == stateOpen {
				res.state = stateEscaped
			}
		}
		return true
	})
}

func mergeEnvs(a, b map[string]*trackedRes) map[string]*trackedRes {
	out := make(map[string]*trackedRes, len(a))
	for k, va := range a {
		cp := *va
		if vb, ok := b[k]; ok {
			// Conservative merge: if open on either branch, remains open.
			if va.state == stateOpen || vb.state == stateOpen {
				cp.state = stateOpen
			} else if va.state == stateDeferred || vb.state == stateDeferred {
				cp.state = stateDeferred
			} else if va.state == stateEscaped || vb.state == stateEscaped {
				cp.state = stateEscaped
			} else {
				cp.state = stateClosed
			}
		}
		out[k] = &cp
	}
	return out
}

func extractNonNilErrVar(cond ast.Expr) string {
	be, ok := cond.(*ast.BinaryExpr)
	if !ok || be.Op != token.NEQ {
		return ""
	}
	l, lok := be.X.(*ast.Ident)
	r, rok := be.Y.(*ast.Ident)
	if lok && rok {
		if r.Name == "nil" {
			return l.Name
		}
		if l.Name == "nil" {
			return r.Name
		}
	}
	return ""
}

func extractNilCheckedVar(cond ast.Expr) string {
	be, ok := cond.(*ast.BinaryExpr)
	if !ok || be.Op != token.EQL {
		return ""
	}
	l, lok := be.X.(*ast.Ident)
	r, rok := be.Y.(*ast.Ident)
	if lok && rok {
		if r.Name == "nil" {
			return l.Name
		}
		if l.Name == "nil" {
			return r.Name
		}
	}
	return ""
}

func sortedSetKeys(m map[string]bool) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

func markCompositeLitEscapes(expr ast.Expr, env map[string]*trackedRes) {
	if expr == nil || len(env) == 0 {
		return
	}
	ast.Inspect(expr, func(n ast.Node) bool {
		if cl, ok := n.(*ast.CompositeLit); ok {
			for _, elt := range cl.Elts {
				if kv, ok := elt.(*ast.KeyValueExpr); ok {
					markEscapedInExpr(kv.Value, env)
				} else {
					markEscapedInExpr(elt, env)
				}
			}
		}
		return true
	})
}

func isTerminatingCallExpr(expr ast.Expr) bool {
	ce, ok := expr.(*ast.CallExpr)
	if !ok {
		return false
	}
	switch fn := ce.Fun.(type) {
	case *ast.Ident:
		return fn.Name == "panic"
	case *ast.SelectorExpr:
		switch fn.Sel.Name {
		case "Exit", "Fatal", "Fatalf", "Fatalln", "FailNow", "Panic", "Panicf", "Panicln":
			return true
		}
	}
	return false
}
