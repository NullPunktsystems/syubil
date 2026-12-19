// SPDX-License-Identifier: Apache-2.0

package racecheck

import (
	"fmt"
	"go/ast"
	"go/token"

	"github.com/NullPunktsystems/syubil/pkg/report"
)

type accessRecord struct {
	target    string // variable name or "recv.field"
	baseVar   string // root identifier name
	isWrite   bool
	isMap     bool
	isSlice   bool
	pos       token.Pos
	loopDepth int
}

type goroutineSummary struct {
	spawnPos  token.Pos
	loopDepth int
	accesses  []accessRecord
}

type funcRaceAnalyzer struct {
	fset            *token.FileSet
	pkgName         string
	fnName          string
	recvName        string
	recvStruct      string
	imports         importMap
	idx             *pkgIndex
	vars            map[string]varMeta
	waitGroupHints  map[string]bool // vars with .Done() or .Wait() calls in this func
	loopWrites      map[int]map[string]bool
	loopDepth       int
	spawnedCount    int
	parentLockDepth int
	syncedAfterGo   bool
	goroutines      []goroutineSummary
	parentAccesses  []accessRecord
	findings        []report.Finding
}

func analyzeFuncGoroutines(fset *token.FileSet, pkgName string, fd *ast.FuncDecl, imports importMap, idx *pkgIndex) []report.Finding {
	a := &funcRaceAnalyzer{
		fset:           fset,
		pkgName:        pkgName,
		fnName:         formatFuncName(fd),
		imports:        imports,
		idx:            idx,
		vars:           make(map[string]varMeta, 16),
		waitGroupHints: make(map[string]bool),
		loopWrites:     make(map[int]map[string]bool),
	}

	// Seed receiver.
	if fd.Recv != nil && len(fd.Recv.List) > 0 {
		recvType := receiverTypeName(fd.Recv.List[0].Type)
		if recvType != "" && len(fd.Recv.List[0].Names) > 0 {
			rName := fd.Recv.List[0].Names[0].Name
			if rName != "_" {
				a.recvName = rName
				a.recvStruct = recvType
				a.vars[rName] = varMeta{kind: kindStruct, structName: recvType, loopDepth: 0}
			}
		}
	}

	// Seed parameters and named results.
	if fd.Type != nil {
		a.collectFieldList(fd.Type.Params)
		a.collectFieldList(fd.Type.Results)
	}

	// Pre-scan for WaitGroup hints (.Done() / .Wait() calls on identifiers/selectors).
	a.scanWaitGroupHints(fd.Body)

	// Walk function body.
	a.walkBlock(fd.Body)

	// Evaluate cross-goroutine and parent/child concurrent access races.
	a.evaluateConcurrentRaces()

	return a.findings
}

func (a *funcRaceAnalyzer) collectFieldList(fl *ast.FieldList) {
	if fl == nil {
		return
	}
	for _, field := range fl.List {
		meta := classifyTypeExpr(field.Type, a.imports)
		meta.loopDepth = 0
		for _, name := range field.Names {
			if name.Name != "_" {
				a.vars[name.Name] = meta
			}
		}
	}
}

func (a *funcRaceAnalyzer) scanWaitGroupHints(root ast.Node) {
	ast.Inspect(root, func(n ast.Node) bool {
		ce, ok := n.(*ast.CallExpr)
		if !ok {
			return true
		}
		sel, ok := ce.Fun.(*ast.SelectorExpr)
		if !ok || sel.Sel == nil {
			return true
		}
		if sel.Sel.Name == "Done" || sel.Sel.Name == "Wait" {
			if key := exprPathKey(sel.X); key != "" {
				a.waitGroupHints[key] = true
			}
		}
		return true
	})
}

func (a *funcRaceAnalyzer) lookupVar(name string) (varMeta, bool) {
	if m, ok := a.vars[name]; ok {
		return m, true
	}
	if m, ok := a.idx.globals[name]; ok {
		return m, true
	}
	return varMeta{}, false
}

func (a *funcRaceAnalyzer) walkBlock(block *ast.BlockStmt) {
	if block == nil {
		return
	}
	savedLock := a.parentLockDepth
	for _, stmt := range block.List {
		a.walkStmt(stmt)
	}
	a.parentLockDepth = savedLock
}

func (a *funcRaceAnalyzer) walkStmt(stmt ast.Stmt) {
	if stmt == nil {
		return
	}
	switch s := stmt.(type) {
	case *ast.BlockStmt:
		a.walkBlock(s)

	case *ast.DeclStmt:
		a.handleDeclStmt(s)

	case *ast.AssignStmt:
		if s.Tok == token.DEFINE {
			a.handleDefineAssign(s)
		} else {
			if a.spawnedCount > 0 && !a.syncedAfterGo && a.parentLockDepth == 0 {
				a.recordParentAssign(s)
			}
			if a.loopDepth > 0 {
				a.recordLoopAssignWrites(s)
			}
		}
		// Inspect RHS for nested expressions if needed (e.g. channel receive barrier).
		for _, rhs := range s.Rhs {
			if a.isChanRecv(rhs) && a.spawnedCount > 0 {
				a.syncedAfterGo = true
			}
		}

	case *ast.IncDecStmt:
		if a.spawnedCount > 0 && !a.syncedAfterGo && a.parentLockDepth == 0 {
			a.recordParentAccess(s.X, true, s.Pos())
		}
		if a.loopDepth > 0 {
			if base := rootIdentName(s.X); base != "" {
				a.markLoopWrite(base)
			}
		}

	case *ast.ExprStmt:
		a.handleParentExprStmt(s.X)

	case *ast.DeferStmt:
		// If deferring Unlock/RUnlock, lock stays held until function exit.
		if a.isLockCall(s.Call) {
			a.parentLockDepth++
		}

	case *ast.GoStmt:
		a.handleGoStmt(s)

	case *ast.ForStmt:
		a.loopDepth++
		if a.loopWrites[a.loopDepth] == nil {
			a.loopWrites[a.loopDepth] = make(map[string]bool)
		}
		if s.Init != nil {
			a.walkStmt(s.Init)
		}
		if s.Post != nil {
			a.walkStmt(s.Post)
		}
		// Pre-collect writes inside loop body so loop-mutated outer vars are visible to `go func()`.
		a.prescanLoopWrites(s.Body)
		a.walkBlock(s.Body)
		delete(a.loopWrites, a.loopDepth)
		a.loopDepth--

	case *ast.RangeStmt:
		a.loopDepth++
		if a.loopWrites[a.loopDepth] == nil {
			a.loopWrites[a.loopDepth] = make(map[string]bool)
		}
		if s.Tok == token.DEFINE {
			if id, ok := s.Key.(*ast.Ident); ok && id.Name != "_" {
				a.vars[id.Name] = varMeta{kind: kindScalar, loopDepth: a.loopDepth}
			}
			if id, ok := s.Value.(*ast.Ident); ok && id.Name != "_" {
				a.vars[id.Name] = varMeta{kind: kindScalar, loopDepth: a.loopDepth}
			}
		} else {
			if id, ok := s.Key.(*ast.Ident); ok && id.Name != "_" {
				a.markLoopWrite(id.Name)
			}
			if id, ok := s.Value.(*ast.Ident); ok && id.Name != "_" {
				a.markLoopWrite(id.Name)
			}
		}
		a.prescanLoopWrites(s.Body)
		a.walkBlock(s.Body)
		delete(a.loopWrites, a.loopDepth)
		a.loopDepth--

	case *ast.IfStmt:
		if s.Init != nil {
			a.walkStmt(s.Init)
		}
		if a.spawnedCount > 0 && !a.syncedAfterGo && a.parentLockDepth == 0 {
			a.recordParentExprReads(s.Cond)
		}
		a.walkBlock(s.Body)
		if s.Else != nil {
			a.walkStmt(s.Else)
		}

	case *ast.SwitchStmt:
		if s.Init != nil {
			a.walkStmt(s.Init)
		}
		if s.Body != nil {
			for _, cc := range s.Body.List {
				if clause, ok := cc.(*ast.CaseClause); ok {
					for _, st := range clause.Body {
						a.walkStmt(st)
					}
				}
			}
		}

	case *ast.TypeSwitchStmt:
		if s.Init != nil {
			a.walkStmt(s.Init)
		}
		if s.Body != nil {
			for _, cc := range s.Body.List {
				if clause, ok := cc.(*ast.CaseClause); ok {
					for _, st := range clause.Body {
						a.walkStmt(st)
					}
				}
			}
		}

	case *ast.SelectStmt:
		if s.Body != nil {
			for _, cc := range s.Body.List {
				if clause, ok := cc.(*ast.CommClause); ok {
					for _, st := range clause.Body {
						a.walkStmt(st)
					}
				}
			}
		}

	case *ast.ReturnStmt:
		if a.spawnedCount > 0 && !a.syncedAfterGo && a.parentLockDepth == 0 {
			for _, r := range s.Results {
				a.recordParentExprReads(r)
			}
		}
	}
}

func (a *funcRaceAnalyzer) handleDeclStmt(s *ast.DeclStmt) {
	gd, ok := s.Decl.(*ast.GenDecl)
	if !ok || gd.Tok != token.VAR {
		return
	}
	for _, spec := range gd.Specs {
		vs, ok := spec.(*ast.ValueSpec)
		if !ok {
			continue
		}
		var typeMeta varMeta
		if vs.Type != nil {
			typeMeta = classifyTypeExpr(vs.Type, a.imports)
		}
		for i, name := range vs.Names {
			if name.Name == "_" {
				continue
			}
			meta := typeMeta
			if meta.kind == kindUnknown && i < len(vs.Values) {
				meta = inferExprMeta(vs.Values[i], a.imports, a.vars)
			}
			meta.loopDepth = a.loopDepth
			a.vars[name.Name] = meta
		}
	}
}

func (a *funcRaceAnalyzer) handleDefineAssign(s *ast.AssignStmt) {
	for i, lhs := range s.Lhs {
		id, ok := lhs.(*ast.Ident)
		if !ok || id.Name == "_" {
			continue
		}
		var meta varMeta
		if i < len(s.Rhs) {
			meta = inferExprMeta(s.Rhs[i], a.imports, a.vars)
		}
		meta.loopDepth = a.loopDepth
		a.vars[id.Name] = meta
	}
	if a.spawnedCount > 0 && !a.syncedAfterGo && a.parentLockDepth == 0 {
		for _, rhs := range s.Rhs {
			a.recordParentExprReads(rhs)
		}
	}
}

func (a *funcRaceAnalyzer) handleParentExprStmt(expr ast.Expr) {
	if a.isChanRecv(expr) && a.spawnedCount > 0 {
		a.syncedAfterGo = true
		return
	}
	ce, ok := expr.(*ast.CallExpr)
	if !ok {
		return
	}
	if a.isLockCall(ce) {
		a.parentLockDepth++
		return
	}
	if a.isUnlockCall(ce) {
		if a.parentLockDepth > 0 {
			a.parentLockDepth--
		}
		return
	}
	if a.isWaitBarrierCall(ce) && a.spawnedCount > 0 {
		a.syncedAfterGo = true
		return
	}
	if a.spawnedCount > 0 && !a.syncedAfterGo && a.parentLockDepth == 0 {
		if isDeleteCall(ce) && len(ce.Args) >= 1 {
			a.recordParentAccess(ce.Args[0], true, ce.Pos())
			return
		}
		if !a.imports.isAtomicCall(ce) {
			for _, arg := range ce.Args {
				a.recordParentExprReads(arg)
			}
		}
	}
}

func (a *funcRaceAnalyzer) prescanLoopWrites(block *ast.BlockStmt) {
	if block == nil {
		return
	}
	ast.Inspect(block, func(n ast.Node) bool {
		if _, isGo := n.(*ast.GoStmt); isGo {
			return false
		}
		if _, isFL := n.(*ast.FuncLit); isFL {
			return false
		}
		switch s := n.(type) {
		case *ast.AssignStmt:
			if s.Tok != token.DEFINE {
				a.recordLoopAssignWrites(s)
			}
		case *ast.IncDecStmt:
			if base := rootIdentName(s.X); base != "" {
				a.markLoopWrite(base)
			}
		}
		return true
	})
}

func (a *funcRaceAnalyzer) recordLoopAssignWrites(s *ast.AssignStmt) {
	for _, lhs := range s.Lhs {
		if base := rootIdentName(lhs); base != "" {
			a.markLoopWrite(base)
		}
	}
}

func (a *funcRaceAnalyzer) markLoopWrite(name string) {
	if a.loopDepth <= 0 {
		return
	}
	if m := a.loopWrites[a.loopDepth]; m != nil {
		m[name] = true
	}
}

func (a *funcRaceAnalyzer) isWrittenInEnclosingLoop(name string) bool {
	for d := 1; d <= a.loopDepth; d++ {
		if a.loopWrites[d][name] {
			return true
		}
	}
	return false
}

func (a *funcRaceAnalyzer) handleGoStmt(gs *ast.GoStmt) {
	if gs.Call == nil {
		return
	}
	a.spawnedCount++
	a.syncedAfterGo = false

	// Case 1: `go s.Method(...)` — mark struct method as concurrently invoked.
	if sel, ok := gs.Call.Fun.(*ast.SelectorExpr); ok && sel.Sel != nil {
		if id, ok := sel.X.(*ast.Ident); ok {
			if meta, exists := a.lookupVar(id.Name); exists && meta.kind == kindStruct && meta.structName != "" {
				if sm, ok := a.idx.structs[meta.structName]; ok {
					sm.concurrentFuncs[sel.Sel.Name] = true
				}
			}
		}
		return
	}

	// Case 2: `go func(...) { ... }(...)` closure.
	fl, ok := gs.Call.Fun.(*ast.FuncLit)
	if !ok || fl.Body == nil {
		return
	}

	a.analyzeGoroutineClosure(gs.Pos(), fl)
}

func (a *funcRaceAnalyzer) analyzeGoroutineClosure(spawnPos token.Pos, fl *ast.FuncLit) {
	params := make(map[string]bool)
	if fl.Type != nil && fl.Type.Params != nil {
		for _, field := range fl.Type.Params.List {
			for _, name := range field.Names {
				if name.Name != "_" {
					params[name.Name] = true
				}
			}
		}
	}

	locals := make(map[string]varMeta)
	var accesses []accessRecord
	lockDepth := 0

	var walkClosureBlock func(b *ast.BlockStmt)
	var walkClosureStmt func(st ast.Stmt)

	isCapturedWaitGroup := func(expr ast.Expr) (string, bool) {
		key := exprPathKey(expr)
		if key == "" {
			return "", false
		}
		base := rootIdentName(expr)
		if params[base] {
			return "", false
		}
		if _, isLocal := locals[base]; isLocal {
			return "", false
		}
		// Check explicit type in outer scope or struct field.
		if meta, ok := a.lookupVar(base); ok {
			if key == base && meta.kind == kindWaitGroup {
				return key, true
			}
			if sel, ok := expr.(*ast.SelectorExpr); ok && meta.kind == kindStruct && meta.structName != "" {
				if sm, ok := a.idx.structs[meta.structName]; ok {
					if fm, ok := sm.fields[sel.Sel.Name]; ok && fm.kind == kindWaitGroup {
						return key, true
					}
				}
			}
		}
		// Fallback heuristic: if `sync` is imported and `.Done()` or `.Wait()` is called on this exact receiver.
		if a.waitGroupHints[key] {
			return key, true
		}
		return "", false
	}

	recordAccess := func(expr ast.Expr, isWrite bool, pos token.Pos) {
		if lockDepth > 0 || expr == nil {
			return
		}
		// Unwrap index expression: `m[k]` or `s[i]`.
		if idxExpr, ok := expr.(*ast.IndexExpr); ok {
			base := rootIdentName(idxExpr.X)
			if base == "" || params[base] {
				return
			}
			if _, isLocal := locals[base]; isLocal {
				return
			}
			meta, known := a.resolveExprMeta(idxExpr.X)
			if !known {
				return
			}
			if isThreadSafeKind(meta.kind) {
				return
			}
			// Safe Go pattern: writing `slice[paramIdx] = val` when index is a closure parameter.
			if isWrite && meta.kind == kindSlice && isParamIndexed(idxExpr.Index, params) {
				return
			}
			target := exprPathKey(idxExpr.X)
			if target == "" {
				target = base
			}
			accesses = append(accesses, accessRecord{
				target:    target,
				baseVar:   base,
				isWrite:   isWrite,
				isMap:     meta.kind == kindMap,
				isSlice:   meta.kind == kindSlice,
				pos:       pos,
				loopDepth: meta.loopDepth,
			})
			return
		}

		// Selector expression: `s.field` or `pkg.Var`.
		if sel, ok := expr.(*ast.SelectorExpr); ok && sel.Sel != nil {
			base := rootIdentName(sel.X)
			if base == "" || params[base] {
				return
			}
			if _, isLocal := locals[base]; isLocal {
				return
			}
			if _, isPkg := a.imports.aliasToPath[base]; isPkg {
				return
			}
			baseMeta, known := a.lookupVar(base)
			if !known {
				return
			}
			if isThreadSafeKind(baseMeta.kind) {
				return
			}
			// Check if the field itself is thread-safe (e.g. s.mu, s.counter atomic.Int64).
			if baseMeta.kind == kindStruct && baseMeta.structName != "" {
				if sm, ok := a.idx.structs[baseMeta.structName]; ok {
					if fm, ok := sm.fields[sel.Sel.Name]; ok && isThreadSafeKind(fm.kind) {
						return
					}
					if isWrite {
						sm.concurrentFuncs[a.fnName] = true
					}
				}
			}
			target := exprPathKey(sel)
			if target == "" {
				return
			}
			fieldMeta, _ := a.resolveExprMeta(sel)
			accesses = append(accesses, accessRecord{
				target:    target,
				baseVar:   base,
				isWrite:   isWrite,
				isMap:     fieldMeta.kind == kindMap,
				isSlice:   fieldMeta.kind == kindSlice,
				pos:       pos,
				loopDepth: baseMeta.loopDepth,
			})
			return
		}

		// Direct identifier: `x`.
		if id, ok := expr.(*ast.Ident); ok {
			if id.Name == "_" || params[id.Name] {
				return
			}
			if _, isLocal := locals[id.Name]; isLocal {
				return
			}
			if _, isPkg := a.imports.aliasToPath[id.Name]; isPkg {
				return
			}
			meta, known := a.lookupVar(id.Name)
			if !known || isThreadSafeKind(meta.kind) {
				return
			}
			accesses = append(accesses, accessRecord{
				target:    id.Name,
				baseVar:   id.Name,
				isWrite:   isWrite,
				isMap:     meta.kind == kindMap,
				isSlice:   meta.kind == kindSlice,
				pos:       pos,
				loopDepth: meta.loopDepth,
			})
		}
	}

	var scanReads func(e ast.Expr)
	scanReads = func(e ast.Expr) {
		if e == nil || lockDepth > 0 {
			return
		}
		switch v := e.(type) {
		case *ast.CallExpr:
			if a.imports.isAtomicCall(v) {
				return
			}
			if a.isThreadSafeMethodCall(v, locals) {
				for _, arg := range v.Args {
					scanReads(arg)
				}
				return
			}
			// Do not treat method receiver of safe call or function name as a read of a variable unless it's a field/var.
			for _, arg := range v.Args {
				scanReads(arg)
			}
		case *ast.IndexExpr:
			recordAccess(v, false, v.Pos())
			scanReads(v.Index)
		case *ast.SelectorExpr:
			recordAccess(v, false, v.Pos())
		case *ast.Ident:
			recordAccess(v, false, v.Pos())
		case *ast.BinaryExpr:
			scanReads(v.X)
			scanReads(v.Y)
		case *ast.UnaryExpr:
			if v.Op == token.ARROW {
				return // channel receive is thread-safe
			}
			scanReads(v.X)
		case *ast.ParenExpr:
			scanReads(v.X)
		case *ast.CompositeLit:
			for _, elt := range v.Elts {
				if kv, ok := elt.(*ast.KeyValueExpr); ok {
					scanReads(kv.Value)
				} else {
					scanReads(elt)
				}
			}
		}
	}

	walkClosureBlock = func(b *ast.BlockStmt) {
		if b == nil {
			return
		}
		savedLock := lockDepth
		for _, st := range b.List {
			walkClosureStmt(st)
		}
		lockDepth = savedLock
	}

	walkClosureStmt = func(st ast.Stmt) {
		if st == nil {
			return
		}
		switch s := st.(type) {
		case *ast.BlockStmt:
			walkClosureBlock(s)

		case *ast.DeclStmt:
			gd, ok := s.Decl.(*ast.GenDecl)
			if !ok || gd.Tok != token.VAR {
				return
			}
			for _, spec := range gd.Specs {
				vs, ok := spec.(*ast.ValueSpec)
				if !ok {
					continue
				}
				tMeta := classifyTypeExpr(vs.Type, a.imports)
				for i, name := range vs.Names {
					if name.Name == "_" {
						continue
					}
					m := tMeta
					if m.kind == kindUnknown && i < len(vs.Values) {
						m = inferExprMeta(vs.Values[i], a.imports, locals)
					}
					locals[name.Name] = m
				}
				for _, val := range vs.Values {
					scanReads(val)
				}
			}

		case *ast.AssignStmt:
			for _, rhs := range s.Rhs {
				scanReads(rhs)
			}
			if s.Tok == token.DEFINE {
				for i, lhs := range s.Lhs {
					if id, ok := lhs.(*ast.Ident); ok && id.Name != "_" {
						var m varMeta
						if i < len(s.Rhs) {
							m = inferExprMeta(s.Rhs[i], a.imports, locals)
						}
						locals[id.Name] = m
					}
				}
			} else {
				for _, lhs := range s.Lhs {
					recordAccess(lhs, true, lhs.Pos())
				}
			}

		case *ast.IncDecStmt:
			recordAccess(s.X, true, s.Pos())

		case *ast.SendStmt:
			scanReads(s.Value)

		case *ast.DeferStmt:
			// `defer mu.Unlock()` keeps lock held until closure exit; do not decrement lockDepth.
			if a.isLockCall(s.Call) {
				lockDepth++
			}

		case *ast.ExprStmt:
			ce, ok := s.X.(*ast.CallExpr)
			if !ok {
				scanReads(s.X)
				return
			}
			if a.isLockCall(ce) {
				lockDepth++
				return
			}
			if a.isUnlockCall(ce) {
				if lockDepth > 0 {
					lockDepth--
				}
				return
			}
			// Check for `wg.Add(...)` called inside the spawned goroutine!
			if sel, ok := ce.Fun.(*ast.SelectorExpr); ok && sel.Sel != nil && sel.Sel.Name == "Add" {
				if wgName, isWG := isCapturedWaitGroup(sel.X); isWG {
					a.findings = append(a.findings, makeFinding(
						a.fset,
						"waitgroup_add_in_goroutine",
						a.pkgName,
						a.fnName,
						ce.Pos(),
						report.SeverityError,
						fmt.Sprintf("sync.WaitGroup %q has Add() called inside spawned goroutine; Wait() may race with Add()", wgName),
						fmt.Sprintf("Call %s.Add(1) in the parent goroutine before the `go func()` statement.", wgName),
					))
					return
				}
			}
			if isDeleteCall(ce) && len(ce.Args) >= 1 {
				recordAccess(ce.Args[0], true, ce.Pos())
				return
			}
			scanReads(ce)

		case *ast.IfStmt:
			if s.Init != nil {
				walkClosureStmt(s.Init)
			}
			scanReads(s.Cond)
			walkClosureBlock(s.Body)
			if s.Else != nil {
				walkClosureStmt(s.Else)
			}

		case *ast.ForStmt:
			if s.Init != nil {
				walkClosureStmt(s.Init)
			}
			scanReads(s.Cond)
			if s.Post != nil {
				walkClosureStmt(s.Post)
			}
			walkClosureBlock(s.Body)

		case *ast.RangeStmt:
			scanReads(s.X)
			if s.Tok == token.DEFINE {
				if id, ok := s.Key.(*ast.Ident); ok && id.Name != "_" {
					locals[id.Name] = varMeta{kind: kindScalar}
				}
				if id, ok := s.Value.(*ast.Ident); ok && id.Name != "_" {
					locals[id.Name] = varMeta{kind: kindScalar}
				}
			}
			walkClosureBlock(s.Body)

		case *ast.SwitchStmt:
			if s.Init != nil {
				walkClosureStmt(s.Init)
			}
			scanReads(s.Tag)
			if s.Body != nil {
				for _, cc := range s.Body.List {
					if clause, ok := cc.(*ast.CaseClause); ok {
						for _, st := range clause.Body {
							walkClosureStmt(st)
						}
					}
				}
			}

		case *ast.ReturnStmt:
			for _, r := range s.Results {
				scanReads(r)
			}
		}
	}

	walkClosureBlock(fl.Body)

	// Immediate check for goroutines spawned inside a loop:
	// Multiple iterations spawn concurrent goroutines sharing outer variables/maps/slices.
	if a.loopDepth > 0 {
		reported := make(map[string]bool)
		for _, acc := range accesses {
			if reported[acc.target] {
				continue
			}
			// Shared across loop iterations if declared outside current loop.
			if acc.isWrite && acc.loopDepth < a.loopDepth {
				reported[acc.target] = true
				kindDesc := "shared variable"
				if acc.isMap {
					kindDesc = "shared map"
				} else if acc.isSlice {
					kindDesc = "shared slice"
				}
				a.findings = append(a.findings, makeFinding(
					a.fset,
					"goroutine_capture_race",
					a.pkgName,
					a.fnName,
					acc.pos,
					report.SeverityError,
					fmt.Sprintf("unsynchronized write to %s %q inside loop-spawned goroutine causes data race across iterations", kindDesc, acc.target),
					fmt.Sprintf("Guard writes to %q with a sync.Mutex, use sync/atomic (or sync.Map), or collect results via a channel.", acc.target),
				))
			} else if !acc.isWrite && acc.loopDepth < a.loopDepth && a.isWrittenInEnclosingLoop(acc.baseVar) {
				reported[acc.target] = true
				a.findings = append(a.findings, makeFinding(
					a.fset,
					"goroutine_capture_race",
					a.pkgName,
					a.fnName,
					acc.pos,
					report.SeverityError,
					fmt.Sprintf("unsynchronized read of loop-mutated variable %q captured by goroutine closure", acc.target),
					fmt.Sprintf("Pass %q as a parameter to `go func(v ...) { ... }(%s)` or synchronize access.", acc.target, acc.target),
				))
			}
		}
	}

	a.goroutines = append(a.goroutines, goroutineSummary{
		spawnPos:  spawnPos,
		loopDepth: a.loopDepth,
		accesses:  accesses,
	})
}
