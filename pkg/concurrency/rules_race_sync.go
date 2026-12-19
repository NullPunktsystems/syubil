package concurrency

import (
	"fmt"
	"go/ast"
	"go/token"
	"strings"

	"github.com/NullPunktsystems/syubil/pkg/report"
)

// SYUBIL017 (Part 1): Cross-method struct field race prover.
// For every struct with a sync.Mutex/sync.RWMutex field, tracks which fields
// are read/written under lock vs without lock across methods. Flags:
//   - Writing a struct field while holding only RLock
//   - Accessing a lock-guarded field without holding the struct's mutex
type structLockInfo struct {
	name         string
	mutexFields  map[string]bool // field name (or "" for embedded sync.Mutex/RWMutex)
	atomicFields map[string]bool
}

type fieldAccess struct {
	fnName string
	pos    token.Pos
	write  bool
	lock   lockState
}

type lockState int

const (
	lockNone lockState = iota
	lockRead
	lockWrite
)

func checkPackageStructRaces(fset *token.FileSet, pkgName string, files []*ast.File, fileImports map[*ast.File]importMap) []report.Finding {
	structs := make(map[string]*structLockInfo)

	// Pass 1: discover structs with sync.Mutex or sync.RWMutex fields.
	for _, f := range files {
		im := fileImports[f]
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
				info := &structLockInfo{
					name:         ts.Name.Name,
					mutexFields:  make(map[string]bool),
					atomicFields: make(map[string]bool),
				}
				for _, field := range st.Fields.List {
					ft := field.Type
					if star, ok := ft.(*ast.StarExpr); ok {
						ft = star.X
					}
					isMu := isSyncMutexType(ft, im)
					isAtom := isSyncAtomicType(ft, im)
					if len(field.Names) == 0 {
						if isMu {
							info.mutexFields[""] = true
						}
					} else {
						for _, n := range field.Names {
							if isMu {
								info.mutexFields[n.Name] = true
							}
							if isAtom {
								info.atomicFields[n.Name] = true
							}
						}
					}
				}
				if len(info.mutexFields) > 0 {
					structs[info.name] = info
				}
			}
		}
	}

	if len(structs) == 0 {
		return nil
	}

	// Pass 2: collect field accesses per struct type across all methods.
	accesses := make(map[string]map[string][]fieldAccess) // structName -> fieldName -> accesses
	for _, f := range files {
		im := fileImports[f]
		for _, decl := range f.Decls {
			fd, ok := decl.(*ast.FuncDecl)
			if !ok || fd.Body == nil || fd.Recv == nil || len(fd.Recv.List) == 0 {
				continue
			}
			recvField := fd.Recv.List[0]
			if len(recvField.Names) == 0 {
				continue
			}
			recvVar := recvField.Names[0].Name
			recvType := receiverStructName(recvField.Type)
			info, ok := structs[recvType]
			if !ok {
				continue
			}
			// Skip helper methods that explicitly document caller-holds-lock convention.
			if isCallerLockedHelperName(fd.Name.Name) {
				continue
			}

			fnName := formatFuncName(fd)
			methodAccesses := scanMethodFieldAccesses(fd.Body, recvVar, fnName, info, im)
			if accesses[recvType] == nil {
				accesses[recvType] = make(map[string][]fieldAccess)
			}
			for fieldName, list := range methodAccesses {
				accesses[recvType][fieldName] = append(accesses[recvType][fieldName], list...)
			}
		}
	}

	// Pass 3: report write-under-RLock and inconsistent lock protection.
	var findings []report.Finding
	for structName, fieldMap := range accesses {
		for fieldName, list := range fieldMap {
			hasLockedWrite := false
			hasLockedRead := false
			for _, acc := range list {
				if acc.lock == lockWrite {
					if acc.write {
						hasLockedWrite = true
					} else {
						hasLockedRead = true
					}
				} else if acc.lock == lockRead {
					if acc.write {
						findings = append(findings, makeFinding(
							fset, RuleDataRace, "write_under_rlock", pkgName, acc.fnName, acc.pos,
							report.SeverityError,
							fmt.Sprintf("data race: field %s.%s is mutated while holding only RLock (shared read lock)", structName, fieldName),
							"acquire exclusive `Lock()` instead of `RLock()` before mutating shared fields",
						))
					} else {
						hasLockedRead = true
					}
				}
			}

			// Only flag unlocked accesses on fields proven to be lock-guarded elsewhere.
			if !hasLockedWrite && !hasLockedRead {
				continue
			}
			for _, acc := range list {
				if acc.lock != lockNone {
					continue
				}
				if acc.write || hasLockedWrite {
					kind := "read"
					if acc.write {
						kind = "written"
					}
					findings = append(findings, makeFinding(
						fset, RuleDataRace, "inconsistent_lock_field", pkgName, acc.fnName, acc.pos,
						report.SeverityError,
						fmt.Sprintf("data race: lock-guarded field %s.%s is %s without holding mutex", structName, fieldName, kind),
						"acquire the struct mutex (`Lock()` / `RLock()`) consistently across all methods accessing this field",
					))
				}
			}
		}
	}

	return findings
}

func scanMethodFieldAccesses(body *ast.BlockStmt, recvVar, fnName string, info *structLockInfo, im importMap) map[string][]fieldAccess {
	out := make(map[string][]fieldAccess)
	state := lockNone
	deferredUnlock := false

	var walkStmts func(stmts []ast.Stmt)
	walkStmts = func(stmts []ast.Stmt) {
		for _, st := range stmts {
			switch s := st.(type) {
			case *ast.ExprStmt:
				if ce, ok := s.X.(*ast.CallExpr); ok {
					if newState, ok := matchRecvLockOp(ce, recvVar, info); ok {
						state = newState
						continue
					}
				}
				recordExprAccesses(s.X, recvVar, fnName, state, false, info, im, out)

			case *ast.DeferStmt:
				if newState, ok := matchRecvLockOp(s.Call, recvVar, info); ok && newState == lockNone {
					deferredUnlock = true
					continue
				}
				recordExprAccesses(s.Call, recvVar, fnName, state, false, info, im, out)

			case *ast.AssignStmt:
				for _, rhs := range s.Rhs {
					recordExprAccesses(rhs, recvVar, fnName, state, false, info, im, out)
				}
				for _, lhs := range s.Lhs {
					recordLHSWrite(lhs, recvVar, fnName, state, info, out)
				}

			case *ast.IncDecStmt:
				recordLHSWrite(s.X, recvVar, fnName, state, info, out)

			case *ast.ReturnStmt:
				for _, r := range s.Results {
					recordExprAccesses(r, recvVar, fnName, state, false, info, im, out)
				}

			case *ast.IfStmt:
				if s.Init != nil {
					walkStmts([]ast.Stmt{s.Init})
				}
				recordExprAccesses(s.Cond, recvVar, fnName, state, false, info, im, out)
				saved := state
				walkStmts(s.Body.List)
				if !deferredUnlock {
					state = saved
				}
				if s.Else != nil {
					if blk, ok := s.Else.(*ast.BlockStmt); ok {
						walkStmts(blk.List)
					} else {
						walkStmts([]ast.Stmt{s.Else})
					}
					if !deferredUnlock {
						state = saved
					}
				}

			case *ast.ForStmt:
				if s.Init != nil {
					walkStmts([]ast.Stmt{s.Init})
				}
				if s.Cond != nil {
					recordExprAccesses(s.Cond, recvVar, fnName, state, false, info, im, out)
				}
				if s.Body != nil {
					walkStmts(s.Body.List)
				}

			case *ast.RangeStmt:
				recordExprAccesses(s.X, recvVar, fnName, state, false, info, im, out)
				if s.Body != nil {
					walkStmts(s.Body.List)
				}

			case *ast.BlockStmt:
				walkStmts(s.List)
			}
		}
	}

	walkStmts(body.List)
	return out
}

func matchRecvLockOp(ce *ast.CallExpr, recvVar string, info *structLockInfo) (lockState, bool) {
	sel, ok := ce.Fun.(*ast.SelectorExpr)
	if !ok {
		return lockNone, false
	}
	var op lockState
	switch sel.Sel.Name {
	case "Lock":
		op = lockWrite
	case "RLock":
		op = lockRead
	case "Unlock", "RUnlock":
		op = lockNone
	default:
		return lockNone, false
	}
	// Embedded mutex: r.Lock()
	if id, ok := sel.X.(*ast.Ident); ok && id.Name == recvVar && info.mutexFields[""] {
		return op, true
	}
	// Named mutex field: r.mu.Lock()
	if inner, ok := sel.X.(*ast.SelectorExpr); ok {
		if id, ok := inner.X.(*ast.Ident); ok && id.Name == recvVar && info.mutexFields[inner.Sel.Name] {
			return op, true
		}
	}
	return lockNone, false
}

func recordLHSWrite(lhs ast.Expr, recvVar, fnName string, state lockState, info *structLockInfo, out map[string][]fieldAccess) {
	switch x := lhs.(type) {
	case *ast.SelectorExpr:
		if id, ok := x.X.(*ast.Ident); ok && id.Name == recvVar {
			f := x.Sel.Name
			if !info.mutexFields[f] && !info.atomicFields[f] {
				out[f] = append(out[f], fieldAccess{fnName: fnName, pos: x.Pos(), write: true, lock: state})
			}
		}
	case *ast.IndexExpr:
		// r.cache[k] = v -> write to r.cache
		if sel, ok := x.X.(*ast.SelectorExpr); ok {
			if id, ok := sel.X.(*ast.Ident); ok && id.Name == recvVar {
				f := sel.Sel.Name
				if !info.mutexFields[f] && !info.atomicFields[f] {
					out[f] = append(out[f], fieldAccess{fnName: fnName, pos: x.Pos(), write: true, lock: state})
				}
			}
		}
	}
}

func recordExprAccesses(e ast.Expr, recvVar, fnName string, state lockState, isWrite bool, info *structLockInfo, im importMap, out map[string][]fieldAccess) {
	if e == nil {
		return
	}
	ast.Inspect(e, func(n ast.Node) bool {
		// Skip atomic operations on &r.field.
		if ce, ok := n.(*ast.CallExpr); ok {
			if sel, ok := ce.Fun.(*ast.SelectorExpr); ok && im.pkgPathOf(sel.X) == "sync/atomic" {
				return false
			}
			// delete(r.cache, k) is a write to r.cache.
			if id, ok := ce.Fun.(*ast.Ident); ok && id.Name == "delete" && len(ce.Args) >= 1 {
				if sel, ok := ce.Args[0].(*ast.SelectorExpr); ok {
					if rid, ok := sel.X.(*ast.Ident); ok && rid.Name == recvVar {
						f := sel.Sel.Name
						if !info.mutexFields[f] && !info.atomicFields[f] {
							out[f] = append(out[f], fieldAccess{fnName: fnName, pos: ce.Pos(), write: true, lock: state})
						}
					}
				}
				return false
			}
		}
		if sel, ok := n.(*ast.SelectorExpr); ok {
			if id, ok := sel.X.(*ast.Ident); ok && id.Name == recvVar {
				f := sel.Sel.Name
				if !info.mutexFields[f] && !info.atomicFields[f] {
					out[f] = append(out[f], fieldAccess{fnName: fnName, pos: sel.Pos(), write: isWrite, lock: state})
				}
				return false
			}
		}
		return true
	})
}

// SYUBIL017 (Part 2): Goroutine closure shared-variable data-race prover.
type goClosureInfo struct {
	stmt       *ast.GoStmt
	inLoop     bool
	hasLock    bool
	writes     map[string]token.Pos
	reads      map[string]token.Pos
	mapVars    map[string]bool
	stmtIndex  int // top-level statement index in enclosing function
}

func checkGoroutineRaces(fset *token.FileSet, pkgName, fnName string, fd *ast.FuncDecl, im importMap) []report.Finding {
	// Identify local variables that are maps, channels, or sync primitives.
	mapVars := make(map[string]bool)
	syncSafeVars := make(map[string]bool)
	ast.Inspect(fd.Body, func(n ast.Node) bool {
		switch node := n.(type) {
		case *ast.AssignStmt:
			if len(node.Lhs) == 1 && len(node.Rhs) == 1 {
				name := exprIdentName(node.Lhs[0])
				if name == "" {
					return true
				}
				if ce, ok := node.Rhs[0].(*ast.CallExpr); ok {
					if id, ok := ce.Fun.(*ast.Ident); ok && id.Name == "make" && len(ce.Args) >= 1 {
						switch ce.Args[0].(type) {
						case *ast.MapType:
							mapVars[name] = true
						case *ast.ChanType:
							syncSafeVars[name] = true
						}
					}
				}
				if cl, ok := node.Rhs[0].(*ast.CompositeLit); ok {
					if _, isMap := cl.Type.(*ast.MapType); isMap {
						mapVars[name] = true
					}
				}
			}
		case *ast.ValueSpec:
			if _, isMap := node.Type.(*ast.MapType); isMap {
				for _, name := range node.Names {
					mapVars[name.Name] = true
				}
			}
			if _, isChan := node.Type.(*ast.ChanType); isChan {
				for _, name := range node.Names {
					syncSafeVars[name.Name] = true
				}
			}
			if isSyncSafeType(node.Type, im) {
				for _, name := range node.Names {
					syncSafeVars[name.Name] = true
				}
			}
		}
		return true
	})

	var closures []goClosureInfo

	var collectGo func(stmts []ast.Stmt, inLoop bool, topIdx int)
	collectGo = func(stmts []ast.Stmt, inLoop bool, topIdx int) {
		for idx, st := range stmts {
			curTop := topIdx
			if curTop < 0 {
				curTop = idx
			}
			switch s := st.(type) {
			case *ast.GoStmt:
				fl, ok := s.Call.Fun.(*ast.FuncLit)
				if !ok || fl.Body == nil {
					continue
				}
				ci := analyzeGoClosure(s, fl, inLoop, curTop, mapVars, syncSafeVars, im)
				closures = append(closures, ci)
			case *ast.ForStmt:
				if s.Body != nil {
					collectGo(s.Body.List, true, curTop)
				}
			case *ast.RangeStmt:
				if s.Body != nil {
					collectGo(s.Body.List, true, curTop)
				}
			case *ast.IfStmt:
				if s.Body != nil {
					collectGo(s.Body.List, inLoop, curTop)
				}
				if blk, ok := s.Else.(*ast.BlockStmt); ok {
					collectGo(blk.List, inLoop, curTop)
				}
			case *ast.BlockStmt:
				collectGo(s.List, inLoop, curTop)
			}
		}
	}
	collectGo(fd.Body.List, false, -1)

	if len(closures) == 0 {
		return nil
	}

	var findings []report.Finding
	reported := make(map[string]bool)

	// 1. Loop-spawned goroutine writing captured outer variable/map without lock or atomic.
	for _, ci := range closures {
		if !ci.inLoop || ci.hasLock {
			continue
		}
		for v, pos := range ci.writes {
			key := fmt.Sprintf("loop:%s:%d", v, pos)
			if reported[key] {
				continue
			}
			reported[key] = true
			findings = append(findings, makeFinding(
				fset, RuleDataRace, "goroutine_loop_race", pkgName, fnName, pos,
				report.SeverityError,
				fmt.Sprintf("data race: loop-spawned goroutines concurrently write shared variable %q without mutex or atomic", v),
				"protect writes with `sync.Mutex`, use `sync/atomic`, or send results over a channel",
			))
		}
	}

	// 2. Multiple goroutines accessing same outer variable with at least one unsynchronized write.
	for i := 0; i < len(closures); i++ {
		if closures[i].hasLock {
			continue
		}
		for v, pos := range closures[i].writes {
			for j := 0; j < len(closures); j++ {
				if i == j || closures[j].hasLock {
					continue
				}
				_, wOther := closures[j].writes[v]
				_, rOther := closures[j].reads[v]
				if wOther || rOther {
					key := fmt.Sprintf("multi:%s", v)
					if reported[key] {
						continue
					}
					reported[key] = true
					findings = append(findings, makeFinding(
						fset, RuleDataRace, "goroutine_shared_race", pkgName, fnName, pos,
						report.SeverityError,
						fmt.Sprintf("data race: multiple goroutines concurrently access shared variable %q without synchronization", v),
						"synchronize access with `sync.Mutex`, `sync/atomic`, or channel ownership transfer",
					))
				}
			}
		}
	}

	// 3. Goroutine writes outer variable while parent function accesses it before any sync barrier.
	for _, ci := range closures {
		if ci.hasLock || ci.inLoop {
			continue
		}
		for v, pos := range ci.writes {
			if parentAccessesBeforeBarrier(fd.Body.List, ci.stmtIndex, v) {
				key := fmt.Sprintf("parent:%s:%d", v, pos)
				if reported[key] {
					continue
				}
				reported[key] = true
				findings = append(findings, makeFinding(
					fset, RuleDataRace, "goroutine_parent_race", pkgName, fnName, pos,
					report.SeverityError,
					fmt.Sprintf("data race: goroutine writes %q while enclosing function accesses it concurrently without synchronization", v),
					"synchronize with `sync.WaitGroup.Wait()`, a channel receive, `sync.Mutex`, or `sync/atomic` before accessing the variable",
				))
			}
		}
	}

	return findings
}

func analyzeGoClosure(stmt *ast.GoStmt, fl *ast.FuncLit, inLoop bool, topIdx int, mapVars, syncSafeVars map[string]bool, im importMap) goClosureInfo {
	ci := goClosureInfo{
		stmt:      stmt,
		inLoop:    inLoop,
		writes:    make(map[string]token.Pos),
		reads:     make(map[string]token.Pos),
		mapVars:   mapVars,
		stmtIndex: topIdx,
	}

	// Collect parameters and locally declared vars inside the closure so we don't treat them as captured.
	locals := make(map[string]bool)
	if fl.Type.Params != nil {
		for _, p := range fl.Type.Params.List {
			for _, n := range p.Names {
				locals[n.Name] = true
			}
		}
	}
	ast.Inspect(fl.Body, func(n ast.Node) bool {
		switch node := n.(type) {
		case *ast.AssignStmt:
			if node.Tok == token.DEFINE {
				for _, lhs := range node.Lhs {
					if name := exprIdentName(lhs); name != "" && name != "_" {
						locals[name] = true
					}
				}
			}
		case *ast.ValueSpec:
			for _, name := range node.Names {
				locals[name.Name] = true
			}
		case *ast.RangeStmt:
			if node.Tok == token.DEFINE {
				if k := exprIdentName(node.Key); k != "" {
					locals[k] = true
				}
				if v := exprIdentName(node.Value); v != "" {
					locals[v] = true
				}
			}
		case *ast.CallExpr:
			if sel, ok := node.Fun.(*ast.SelectorExpr); ok {
				if sel.Sel.Name == "Lock" || sel.Sel.Name == "RLock" {
					ci.hasLock = true
				}
			}
		}
		return true
	})

	// Collect writes and reads to captured (non-local, non-syncSafe) variables.
	ast.Inspect(fl.Body, func(n ast.Node) bool {
		switch node := n.(type) {
		case *ast.CallExpr:
			if sel, ok := node.Fun.(*ast.SelectorExpr); ok && im.pkgPathOf(sel.X) == "sync/atomic" {
				return false
			}
			// delete(m, k) writes m.
			if id, ok := node.Fun.(*ast.Ident); ok && id.Name == "delete" && len(node.Args) >= 1 {
				if mName := exprIdentName(node.Args[0]); mName != "" && !locals[mName] && !syncSafeVars[mName] {
					ci.writes[mName] = node.Pos()
				}
			}
		case *ast.AssignStmt:
			for _, lhs := range node.Lhs {
				switch l := lhs.(type) {
				case *ast.Ident:
					if l.Name != "_" && !locals[l.Name] && !syncSafeVars[l.Name] {
						ci.writes[l.Name] = l.Pos()
					}
				case *ast.IndexExpr:
					// Map write m[k] = v is ALWAYS a race; slice write s[idx] = v is safe when idx is a closure param.
					if base := exprIdentName(l.X); base != "" && !locals[base] && !syncSafeVars[base] {
						if mapVars[base] {
							ci.writes[base] = l.Pos()
						}
					}
				case *ast.SelectorExpr:
					// s.field = v where s is captured.
					if base := exprIdentName(l.X); base != "" && !locals[base] && !syncSafeVars[base] {
						ci.writes[base+"."+l.Sel.Name] = l.Pos()
					}
				}
			}
		case *ast.IncDecStmt:
			if name := exprIdentName(node.X); name != "" && !locals[name] && !syncSafeVars[name] {
				ci.writes[name] = node.Pos()
			}
			if sel, ok := node.X.(*ast.SelectorExpr); ok {
				if base := exprIdentName(sel.X); base != "" && !locals[base] && !syncSafeVars[base] {
					ci.writes[base+"."+sel.Sel.Name] = sel.Pos()
				}
			}
		case *ast.Ident:
			if !locals[node.Name] && !syncSafeVars[node.Name] && node.Name != "_" {
				if _, already := ci.reads[node.Name]; !already {
					ci.reads[node.Name] = node.Pos()
				}
			}
		}
		return true
	})

	return ci
}

func parentAccessesBeforeBarrier(stmts []ast.Stmt, goIdx int, varName string) bool {
	if goIdx < 0 || goIdx+1 >= len(stmts) {
		return false
	}
	baseVar := varName
	if dot := strings.IndexByte(varName, '.'); dot >= 0 {
		baseVar = varName[:dot]
	}

	for i := goIdx + 1; i < len(stmts); i++ {
		st := stmts[i]
		// If this statement is a synchronization barrier (wg.Wait(), <-ch, mu.Lock()), stop checking.
		if isSyncBarrierStmt(st) {
			return false
		}
		// Skip other go statements (handled by multi-goroutine check).
		if _, isGo := st.(*ast.GoStmt); isGo {
			continue
		}
		accessed := false
		ast.Inspect(st, func(n ast.Node) bool {
			if _, isFL := n.(*ast.FuncLit); isFL {
				return false
			}
			if id, ok := n.(*ast.Ident); ok && id.Name == baseVar {
				accessed = true
				return false
			}
			return true
		})
		if accessed {
			return true
		}
	}
	return false
}

func isSyncBarrierStmt(st ast.Stmt) bool {
	found := false
	ast.Inspect(st, func(n ast.Node) bool {
		switch x := n.(type) {
		case *ast.CallExpr:
			if sel, ok := x.Fun.(*ast.SelectorExpr); ok {
				if sel.Sel.Name == "Wait" || sel.Sel.Name == "Lock" || sel.Sel.Name == "RLock" {
					found = true
					return false
				}
			}
		case *ast.UnaryExpr:
			if x.Op == token.ARROW {
				found = true
				return false
			}
		}
		return true
	})
	return found
}

func isSyncMutexType(t ast.Expr, im importMap) bool {
	sel, ok := t.(*ast.SelectorExpr)
	if !ok {
		return false
	}
	return im.matchSelector(sel, "sync", "Mutex") || im.matchSelector(sel, "sync", "RWMutex")
}

func isSyncAtomicType(t ast.Expr, im importMap) bool {
	sel, ok := t.(*ast.SelectorExpr)
	if !ok {
		return false
	}
	return im.pkgPathOf(sel.X) == "sync/atomic"
}

func isSyncSafeType(t ast.Expr, im importMap) bool {
	if t == nil {
		return false
	}
	if star, ok := t.(*ast.StarExpr); ok {
		t = star.X
	}
	sel, ok := t.(*ast.SelectorExpr)
	if !ok {
		return false
	}
	p := im.pkgPathOf(sel.X)
	return p == "sync" || p == "sync/atomic"
}

func receiverStructName(t ast.Expr) string {
	if star, ok := t.(*ast.StarExpr); ok {
		t = star.X
	}
	if id, ok := t.(*ast.Ident); ok {
		return id.Name
	}
	return ""
}

func isCallerLockedHelperName(name string) bool {
	lower := strings.ToLower(name)
	return strings.HasSuffix(lower, "locked") || strings.HasPrefix(lower, "locked")
}
