// SPDX-License-Identifier: Apache-2.0

package racecheck

import (
	"fmt"
	"go/ast"
	"go/token"
	"sort"

	"github.com/NullPunktsystems/syubil/pkg/report"
)

type fieldAccess struct {
	fieldName  string
	methodName string
	fnLabel    string
	isWrite    bool
	guarded    bool
	pos        token.Pos
}

func analyzeStructFieldRaces(fset *token.FileSet, pkgName string, idx *pkgIndex) []report.Finding {
	structNames := make([]string, 0, len(idx.structs))
	for name := range idx.structs {
		structNames = append(structNames, name)
	}
	sort.Strings(structNames)

	var out []report.Finding
	for _, sName := range structNames {
		sm := idx.structs[sName]
		methods := idx.methods[sName]
		if len(methods) == 0 {
			continue
		}

		// Collect all receiver field accesses across methods of this struct.
		byField := make(map[string][]fieldAccess)
		for _, mi := range methods {
			if mi.recvName == "" {
				continue
			}
			// Skip helper methods explicitly named *Locked / *NoLock (caller holds mutex).
			if isLockedHelperMethodName(mi.decl.Name.Name) {
				continue
			}
			accesses := collectMethodFieldAccesses(mi, sm)
			for _, acc := range accesses {
				byField[acc.fieldName] = append(byField[acc.fieldName], acc)
			}
		}

		fieldNames := make([]string, 0, len(byField))
		for fn := range byField {
			fieldNames = append(fieldNames, fn)
		}
		sort.Strings(fieldNames)

		for _, fieldName := range fieldNames {
			if meta, ok := sm.fields[fieldName]; ok && isThreadSafeKind(meta.kind) {
				continue
			}
			accesses := byField[fieldName]

			hasAnyWrite := false
			hasGuarded := false
			hasConcurrentWrite := false
			var unguarded []fieldAccess

			for _, acc := range accesses {
				if acc.isWrite {
					hasAnyWrite = true
				}
				if acc.guarded {
					hasGuarded = true
				} else {
					unguarded = append(unguarded, acc)
					if acc.isWrite && sm.concurrentFuncs[acc.methodName] {
						hasConcurrentWrite = true
					}
				}
			}

			if !hasAnyWrite || len(unguarded) == 0 {
				continue
			}

			// Case 1: Struct has a mutex and guards this field in some methods,
			// but accesses it without holding the mutex in another method.
			if sm.hasMutex && hasGuarded {
				reportedMethods := make(map[string]bool)
				for _, acc := range unguarded {
					if reportedMethods[acc.methodName] {
						continue
					}
					reportedMethods[acc.methodName] = true
					op := "read"
					if acc.isWrite {
						op = "write"
					}
					out = append(out, makeFinding(
						fset,
						"struct_field_race",
						pkgName,
						acc.fnLabel,
						acc.pos,
						report.SeverityError,
						fmt.Sprintf("unsynchronized %s of struct field %s.%s without holding mutex (protected under lock in other methods)", op, sName, fieldName),
						fmt.Sprintf("Acquire the mutex on %s before accessing field %q, or convert %q to a sync/atomic type.", sName, fieldName, fieldName),
					))
				}
				continue
			}

			// Case 2: Struct has NO mutex protecting this field, yet a concurrently
			// spawned method (`go s.Method()`) mutates the field unsynchronized.
			if hasConcurrentWrite {
				// Report the first unguarded concurrent write (and any other unguarded method if distinct).
				reportedMethods := make(map[string]bool)
				for _, acc := range unguarded {
					if !acc.isWrite && !sm.concurrentFuncs[acc.methodName] {
						continue
					}
					if reportedMethods[acc.methodName] {
						continue
					}
					reportedMethods[acc.methodName] = true
					out = append(out, makeFinding(
						fset,
						"struct_field_race",
						pkgName,
						acc.fnLabel,
						acc.pos,
						report.SeverityError,
						fmt.Sprintf("struct field %s.%s is mutated in concurrently spawned method %s without sync.Mutex or sync/atomic protection", sName, fieldName, acc.fnLabel),
						fmt.Sprintf("Add a sync.Mutex to %s to guard %q, or use sync/atomic.", sName, fieldName),
					))
				}
			}
		}
	}
	return out
}

func collectMethodFieldAccesses(mi *methodInfo, sm *structMeta) []fieldAccess {
	var out []fieldAccess
	lockDepth := 0
	fnLabel := formatFuncName(mi.decl)
	recv := mi.recvName
	mName := mi.decl.Name.Name

	isRecvLock := func(ce *ast.CallExpr) bool {
		sel, ok := ce.Fun.(*ast.SelectorExpr)
		if !ok || sel.Sel == nil {
			return false
		}
		if sel.Sel.Name != "Lock" && sel.Sel.Name != "RLock" {
			return false
		}
		return rootIdentName(sel.X) == recv
	}

	isRecvUnlock := func(ce *ast.CallExpr) bool {
		sel, ok := ce.Fun.(*ast.SelectorExpr)
		if !ok || sel.Sel == nil {
			return false
		}
		if sel.Sel.Name != "Unlock" && sel.Sel.Name != "RUnlock" {
			return false
		}
		return rootIdentName(sel.X) == recv
	}

	extractRecvField := func(e ast.Expr) (string, bool) {
		// Unwrap index expressions like `s.items[k]`.
		if idxExpr, ok := e.(*ast.IndexExpr); ok {
			e = idxExpr.X
		}
		sel, ok := e.(*ast.SelectorExpr)
		if !ok || sel.Sel == nil {
			return "", false
		}
		id, ok := sel.X.(*ast.Ident)
		if !ok || id.Name != recv {
			return "", false
		}
		// Must be an actual struct field (not a method name).
		if _, isField := sm.fields[sel.Sel.Name]; !isField {
			return "", false
		}
		return sel.Sel.Name, true
	}

	recordField := func(e ast.Expr, isWrite bool, pos token.Pos) {
		fName, ok := extractRecvField(e)
		if !ok {
			return
		}
		out = append(out, fieldAccess{
			fieldName:  fName,
			methodName: mName,
			fnLabel:    fnLabel,
			isWrite:    isWrite,
			guarded:    lockDepth > 0,
			pos:        pos,
		})
	}

	var scanReads func(e ast.Expr)
	scanReads = func(e ast.Expr) {
		if e == nil {
			return
		}
		switch v := e.(type) {
		case *ast.CallExpr:
			if mi.imports.isAtomicCall(v) {
				return
			}
			// Method call on a field: check if field is thread-safe.
			if sel, ok := v.Fun.(*ast.SelectorExpr); ok {
				if fName, ok := extractRecvField(sel.X); ok {
					if fm, exists := sm.fields[fName]; exists && isThreadSafeKind(fm.kind) {
						for _, arg := range v.Args {
							scanReads(arg)
						}
						return
					}
				}
			}
			for _, arg := range v.Args {
				scanReads(arg)
			}
		case *ast.IndexExpr:
			recordField(v, false, v.Pos())
			scanReads(v.Index)
		case *ast.SelectorExpr:
			recordField(v, false, v.Pos())
		case *ast.BinaryExpr:
			scanReads(v.X)
			scanReads(v.Y)
		case *ast.UnaryExpr:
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

	var walkBlock func(b *ast.BlockStmt)
	var walkStmt func(st ast.Stmt)

	walkBlock = func(b *ast.BlockStmt) {
		if b == nil {
			return
		}
		savedLock := lockDepth
		for _, st := range b.List {
			walkStmt(st)
		}
		lockDepth = savedLock
	}

	walkStmt = func(st ast.Stmt) {
		if st == nil {
			return
		}
		switch s := st.(type) {
		case *ast.BlockStmt:
			walkBlock(s)

		case *ast.GoStmt:
			// Handled by closure_race.go; do not double-count inside nested `go func()`.
			return

		case *ast.AssignStmt:
			for _, rhs := range s.Rhs {
				scanReads(rhs)
			}
			if s.Tok != token.DEFINE {
				for _, lhs := range s.Lhs {
					recordField(lhs, true, lhs.Pos())
				}
			}

		case *ast.IncDecStmt:
			recordField(s.X, true, s.Pos())

		case *ast.DeferStmt:
			// `defer s.mu.Unlock()` keeps lock held until method return.
			if isRecvLock(s.Call) {
				lockDepth++
			}

		case *ast.ExprStmt:
			if ce, ok := s.X.(*ast.CallExpr); ok {
				if isRecvLock(ce) {
					lockDepth++
					return
				}
				if isRecvUnlock(ce) {
					if lockDepth > 0 {
						lockDepth--
					}
					return
				}
				if isDeleteCall(ce) && len(ce.Args) >= 1 {
					recordField(ce.Args[0], true, ce.Pos())
					return
				}
			}
			scanReads(s.X)

		case *ast.IfStmt:
			if s.Init != nil {
				walkStmt(s.Init)
			}
			scanReads(s.Cond)
			walkBlock(s.Body)
			if s.Else != nil {
				walkStmt(s.Else)
			}

		case *ast.ForStmt:
			if s.Init != nil {
				walkStmt(s.Init)
			}
			scanReads(s.Cond)
			if s.Post != nil {
				walkStmt(s.Post)
			}
			walkBlock(s.Body)

		case *ast.RangeStmt:
			scanReads(s.X)
			walkBlock(s.Body)

		case *ast.SwitchStmt:
			if s.Init != nil {
				walkStmt(s.Init)
			}
			scanReads(s.Tag)
			if s.Body != nil {
				for _, cc := range s.Body.List {
					if clause, ok := cc.(*ast.CaseClause); ok {
						for _, st := range clause.Body {
							walkStmt(st)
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

	walkBlock(mi.decl.Body)
	return out
}
