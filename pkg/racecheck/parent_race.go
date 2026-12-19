// SPDX-License-Identifier: Apache-2.0

package racecheck

import (
	"fmt"
	"go/ast"
	"go/token"
	"strings"

	"github.com/NullPunktsystems/syubil/pkg/report"
)

func (a *funcRaceAnalyzer) evaluateConcurrentRaces() {
	if len(a.goroutines) == 0 {
		return
	}

	type targetSummary struct {
		goroutineWrites map[int]accessRecord
		goroutineReads  map[int]accessRecord
	}
	byTarget := make(map[string]*targetSummary)
	getSummary := func(t string) *targetSummary {
		ts := byTarget[t]
		if ts == nil {
			ts = &targetSummary{
				goroutineWrites: make(map[int]accessRecord),
				goroutineReads:  make(map[int]accessRecord),
			}
			byTarget[t] = ts
		}
		return ts
	}

	for gi, g := range a.goroutines {
		for _, acc := range g.accesses {
			ts := getSummary(acc.target)
			if acc.isWrite {
				if _, exists := ts.goroutineWrites[gi]; !exists {
					ts.goroutineWrites[gi] = acc
				}
			} else {
				if _, exists := ts.goroutineReads[gi]; !exists {
					ts.goroutineReads[gi] = acc
				}
			}
		}
	}

	reported := make(map[string]bool)

	// 1. Cross-goroutine races: target written in G_i and read/written in G_j (i != j).
	for target, ts := range byTarget {
		if len(ts.goroutineWrites) == 0 {
			continue
		}
		var firstWrite accessRecord
		firstIdx := -1
		for gi, acc := range ts.goroutineWrites {
			if firstIdx == -1 || gi < firstIdx {
				firstIdx = gi
				firstWrite = acc
			}
		}
		hasOther := len(ts.goroutineWrites) > 1
		if !hasOther {
			for gi := range ts.goroutineReads {
				if gi != firstIdx {
					hasOther = true
					break
				}
			}
		}
		if hasOther {
			reported[target] = true
			a.findings = append(a.findings, makeFinding(
				a.fset,
				"goroutine_capture_race",
				a.pkgName,
				a.fnName,
				firstWrite.pos,
				report.SeverityError,
				fmt.Sprintf("unsynchronized concurrent access to captured variable %q across multiple goroutines", target),
				fmt.Sprintf("Protect %q with a sync.Mutex, sync/atomic, or communicate via a channel.", target),
			))
		}
	}

	// 2. Parent/child concurrent races (parent accesses target after `go` without intervening sync barrier).
	for _, pAcc := range a.parentAccesses {
		if reported[pAcc.target] {
			continue
		}
		ts := byTarget[pAcc.target]
		if ts == nil {
			continue
		}
		if len(ts.goroutineWrites) > 0 {
			reported[pAcc.target] = true
			a.findings = append(a.findings, makeFinding(
				a.fset,
				"goroutine_capture_race",
				a.pkgName,
				a.fnName,
				pAcc.pos,
				report.SeverityError,
				fmt.Sprintf("unsynchronized parent access to %q races with goroutine write", pAcc.target),
				fmt.Sprintf("Synchronize via sync.WaitGroup.Wait(), channel receive, sync.Mutex, or sync/atomic before accessing %q.", pAcc.target),
			))
		} else if pAcc.isWrite && len(ts.goroutineReads) > 0 {
			reported[pAcc.target] = true
			a.findings = append(a.findings, makeFinding(
				a.fset,
				"goroutine_capture_race",
				a.pkgName,
				a.fnName,
				pAcc.pos,
				report.SeverityError,
				fmt.Sprintf("unsynchronized parent write to %q races with goroutine read", pAcc.target),
				fmt.Sprintf("Pass %q by value to the goroutine closure or guard access with sync.Mutex/atomic.", pAcc.target),
			))
		}
	}
}

func (a *funcRaceAnalyzer) recordParentAssign(s *ast.AssignStmt) {
	for _, rhs := range s.Rhs {
		a.recordParentExprReads(rhs)
	}
	for _, lhs := range s.Lhs {
		a.recordParentAccess(lhs, true, lhs.Pos())
	}
}

func (a *funcRaceAnalyzer) recordParentAccess(expr ast.Expr, isWrite bool, pos token.Pos) {
	if expr == nil {
		return
	}
	if idxExpr, ok := expr.(*ast.IndexExpr); ok {
		base := rootIdentName(idxExpr.X)
		meta, known := a.resolveExprMeta(idxExpr.X)
		if !known || isThreadSafeKind(meta.kind) {
			return
		}
		target := exprPathKey(idxExpr.X)
		if target == "" {
			target = base
		}
		a.parentAccesses = append(a.parentAccesses, accessRecord{
			target:  target,
			baseVar: base,
			isWrite: isWrite,
			isMap:   meta.kind == kindMap,
			isSlice: meta.kind == kindSlice,
			pos:     pos,
		})
		return
	}
	target := exprPathKey(expr)
	base := rootIdentName(expr)
	if target == "" || base == "" {
		return
	}
	meta, known := a.resolveExprMeta(expr)
	if !known || isThreadSafeKind(meta.kind) {
		return
	}
	a.parentAccesses = append(a.parentAccesses, accessRecord{
		target:  target,
		baseVar: base,
		isWrite: isWrite,
		isMap:   meta.kind == kindMap,
		isSlice: meta.kind == kindSlice,
		pos:     pos,
	})
}

func (a *funcRaceAnalyzer) recordParentExprReads(e ast.Expr) {
	if e == nil {
		return
	}
	switch v := e.(type) {
	case *ast.CallExpr:
		if a.imports.isAtomicCall(v) {
			return
		}
		for _, arg := range v.Args {
			a.recordParentExprReads(arg)
		}
	case *ast.IndexExpr:
		a.recordParentAccess(v, false, v.Pos())
		a.recordParentExprReads(v.Index)
	case *ast.SelectorExpr:
		a.recordParentAccess(v, false, v.Pos())
	case *ast.Ident:
		a.recordParentAccess(v, false, v.Pos())
	case *ast.BinaryExpr:
		a.recordParentExprReads(v.X)
		a.recordParentExprReads(v.Y)
	case *ast.UnaryExpr:
		if v.Op != token.ARROW {
			a.recordParentExprReads(v.X)
		}
	case *ast.ParenExpr:
		a.recordParentExprReads(v.X)
	}
}

func (a *funcRaceAnalyzer) resolveExprMeta(e ast.Expr) (varMeta, bool) {
	switch v := e.(type) {
	case *ast.Ident:
		return a.lookupVar(v.Name)
	case *ast.SelectorExpr:
		if v.Sel == nil {
			return varMeta{}, false
		}
		baseMeta, ok := a.resolveExprMeta(v.X)
		if !ok {
			return varMeta{}, false
		}
		if baseMeta.kind == kindStruct && baseMeta.structName != "" {
			if sm, ok := a.idx.structs[baseMeta.structName]; ok {
				if fm, ok := sm.fields[v.Sel.Name]; ok {
					fm.loopDepth = baseMeta.loopDepth
					return fm, true
				}
			}
		}
		return varMeta{kind: kindScalar, loopDepth: baseMeta.loopDepth}, true
	}
	return varMeta{}, false
}

func (a *funcRaceAnalyzer) isLockCall(ce *ast.CallExpr) bool {
	sel, ok := ce.Fun.(*ast.SelectorExpr)
	if !ok || sel.Sel == nil {
		return false
	}
	return sel.Sel.Name == "Lock" || sel.Sel.Name == "RLock"
}

func (a *funcRaceAnalyzer) isUnlockCall(ce *ast.CallExpr) bool {
	sel, ok := ce.Fun.(*ast.SelectorExpr)
	if !ok || sel.Sel == nil {
		return false
	}
	return sel.Sel.Name == "Unlock" || sel.Sel.Name == "RUnlock"
}

func (a *funcRaceAnalyzer) isWaitBarrierCall(ce *ast.CallExpr) bool {
	sel, ok := ce.Fun.(*ast.SelectorExpr)
	if !ok || sel.Sel == nil {
		return false
	}
	return sel.Sel.Name == "Wait"
}

func (a *funcRaceAnalyzer) isChanRecv(e ast.Expr) bool {
	u, ok := e.(*ast.UnaryExpr)
	return ok && u.Op == token.ARROW
}

func (a *funcRaceAnalyzer) isThreadSafeMethodCall(ce *ast.CallExpr, locals map[string]varMeta) bool {
	sel, ok := ce.Fun.(*ast.SelectorExpr)
	if !ok || sel.Sel == nil {
		return false
	}
	if id, ok := sel.X.(*ast.Ident); ok {
		if m, ok := locals[id.Name]; ok && isThreadSafeKind(m.kind) {
			return true
		}
		if m, ok := a.lookupVar(id.Name); ok && isThreadSafeKind(m.kind) {
			return true
		}
	}
	if meta, ok := a.resolveExprMeta(sel.X); ok && isThreadSafeKind(meta.kind) {
		return true
	}
	switch sel.Sel.Name {
	case "Load", "Store", "Swap", "CompareAndSwap", "Add", "Done", "Wait", "Lock", "Unlock", "RLock", "RUnlock", "LoadOrStore", "Delete", "Range":
		return true
	}
	return false
}

func isThreadSafeKind(k varKind) bool {
	switch k {
	case kindChan, kindMutex, kindWaitGroup, kindAtomic, kindSyncMap, kindFunc:
		return true
	default:
		return false
	}
}

func isDeleteCall(ce *ast.CallExpr) bool {
	id, ok := ce.Fun.(*ast.Ident)
	return ok && id.Name == "delete"
}

func isParamIndexed(idxExpr ast.Expr, params map[string]bool) bool {
	switch v := idxExpr.(type) {
	case *ast.Ident:
		return params[v.Name]
	case *ast.BinaryExpr:
		return isParamIndexed(v.X, params) || isParamIndexed(v.Y, params)
	case *ast.ParenExpr:
		return isParamIndexed(v.X, params)
	}
	return false
}

func rootIdentName(e ast.Expr) string {
	for e != nil {
		switch v := e.(type) {
		case *ast.Ident:
			return v.Name
		case *ast.SelectorExpr:
			e = v.X
		case *ast.IndexExpr:
			e = v.X
		case *ast.StarExpr:
			e = v.X
		case *ast.ParenExpr:
			e = v.X
		default:
			return ""
		}
	}
	return ""
}

func exprPathKey(e ast.Expr) string {
	switch v := e.(type) {
	case *ast.Ident:
		return v.Name
	case *ast.SelectorExpr:
		if v.Sel == nil {
			return ""
		}
		prefix := exprPathKey(v.X)
		if prefix == "" {
			return ""
		}
		return prefix + "." + v.Sel.Name
	case *ast.ParenExpr:
		return exprPathKey(v.X)
	case *ast.StarExpr:
		return exprPathKey(v.X)
	default:
		return ""
	}
}

func isLockedHelperMethodName(name string) bool {
	lower := strings.ToLower(name)
	return strings.HasSuffix(lower, "locked") || strings.HasSuffix(lower, "nolock") || strings.HasSuffix(lower, "unlocked")
}
