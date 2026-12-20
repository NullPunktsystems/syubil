package lockcheck

import (
	"fmt"
	"go/ast"
	"go/importer"
	"go/parser"
	"go/token"
	"go/types"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

type heldLock struct {
	lock LockID
	mode LockMode
	file string
	line int
}

type deferredUnlock struct {
	lock LockID
	mode LockMode
	file string
	line int
}

type lockState struct {
	held       map[string]heldLock
	deferred   map[string]deferredUnlock
	terminated bool
}

func newLockState() lockState {
	return lockState{
		held:     make(map[string]heldLock),
		deferred: make(map[string]deferredUnlock),
	}
}

func (s lockState) clone() lockState {
	c := lockState{
		held:       make(map[string]heldLock, len(s.held)),
		deferred:   make(map[string]deferredUnlock, len(s.deferred)),
		terminated: s.terminated,
	}
	for k, v := range s.held {
		c.held[k] = v
	}
	for k, v := range s.deferred {
		c.deferred[k] = v
	}
	return c
}

func mergeStates(a, b lockState) lockState {
	if a.terminated && !b.terminated {
		return b.clone()
	}
	if b.terminated && !a.terminated {
		return a.clone()
	}
	out := newLockState()
	out.terminated = a.terminated && b.terminated
	for k, v := range a.held {
		out.held[k] = v
	}
	for k, v := range b.held {
		if _, exists := out.held[k]; !exists {
			out.held[k] = v
		}
	}
	// A defer is guaranteed to run at function exit only if registered on BOTH branches.
	for k, va := range a.deferred {
		if _, ok := b.deferred[k]; ok {
			out.deferred[k] = va
		}
	}
	return out
}

type acquireEvent struct {
	lock LockID
	mode LockMode
	file string
	line int
}

type callSite struct {
	calleeKey  string
	calleeName string
	file       string
	line       int
	col        int
	held       []heldLock
}

type orderEdge struct {
	from   LockID
	to     LockID
	caller string
	file   string
	line   int
	trace  []TraceStep
}

type funcSummary struct {
	key            string
	name           string
	file           string
	line           int
	directAcquires map[string]acquireEvent
	calls          []callSite
	edges          []orderEdge
}

// pkgAnalyzer holds AST + optional go/types metadata for one Go package.
type pkgAnalyzer struct {
	fset    *token.FileSet
	pkgName string
	info    *types.Info

	// Fallback AST symbol tables when external imports prevent full go/types.
	structMutexFields map[string]map[string]bool // structName -> fieldName -> isRW
	structEmbedMutex  map[string]bool            // structName -> isRW (embedded sync.Mutex/RWMutex)
	pkgMutexVars      map[string]bool            // globalVarName -> isRW

	funcs    map[string]*funcSummary
	findings []Finding
	allLocks map[string]LockID
}

// CheckSources analyzes an in-memory set of Go source files belonging to pkgName.
func CheckSources(pkgName string, files map[string]string) (*Report, error) {
	start := time.Now()
	fset := token.NewFileSet()
	names := make([]string, 0, len(files))
	for name := range files {
		names = append(names, name)
	}
	sort.Strings(names)

	parsed := make([]*ast.File, 0, len(names))
	for _, name := range names {
		f, err := parser.ParseFile(fset, name, files[name], parser.ParseComments)
		if err != nil {
			return nil, fmt.Errorf("lockcheck: parse %s: %w", name, err)
		}
		parsed = append(parsed, f)
	}

	info := runTypeCheck(fset, pkgName, parsed)
	rep := CheckFiles(fset, pkgName, parsed, info)
	rep.Duration = time.Since(start)
	return rep, nil
}

// CheckDir recursively analyzes all non-test Go packages under dir.
// Emitted finding and trace file paths are normalized to clean forward-slash
// paths relative to dir so baselines stay portable across worktrees and CI.
func CheckDir(dir string) (*Report, error) {
	start := time.Now()
	absDir, err := filepath.Abs(dir)
	if err != nil {
		return nil, fmt.Errorf("lockcheck: abs %s: %w", dir, err)
	}
	pkgDirs := make(map[string][]string)

	err = filepath.WalkDir(absDir, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			base := d.Name()
			if base == ".git" || base == "vendor" || base == "node_modules" || base == "testdata" || strings.HasPrefix(base, ".") && path != absDir {
				return filepath.SkipDir
			}
			return nil
		}
		if strings.HasSuffix(d.Name(), ".go") && !strings.HasSuffix(d.Name(), "_test.go") {
			parent := filepath.Dir(path)
			pkgDirs[parent] = append(pkgDirs[parent], path)
		}
		return nil
	})
	if err != nil {
		return nil, fmt.Errorf("lockcheck: walk %s: %w", dir, err)
	}

	dirs := make([]string, 0, len(pkgDirs))
	for d := range pkgDirs {
		dirs = append(dirs, d)
	}
	sort.Strings(dirs)

	combined := &Report{}
	for _, d := range dirs {
		files := pkgDirs[d]
		sort.Strings(files)
		fset := token.NewFileSet()
		var parsed []*ast.File
		pkgName := ""
		for _, fp := range files {
			src, err := os.ReadFile(fp)
			if err != nil {
				return nil, fmt.Errorf("lockcheck: read %s: %w", fp, err)
			}
			relName := fp
			if rel, relErr := filepath.Rel(absDir, fp); relErr == nil && !strings.HasPrefix(rel, "..") {
				relName = filepath.ToSlash(rel)
			}
			f, err := parser.ParseFile(fset, relName, src, 0)
			if err != nil {
				continue // skip unparseable/build-constrained scratch files
			}
			if pkgName == "" {
				pkgName = f.Name.Name
			} else if f.Name.Name != pkgName {
				continue // e.g. main vs package in same dir
			}
			parsed = append(parsed, f)
		}
		if len(parsed) == 0 {
			continue
		}
		info := runTypeCheck(fset, pkgName, parsed)
		rep := CheckFiles(fset, pkgName, parsed, info)
		combined.Packages += rep.Packages
		combined.Functions += rep.Functions
		combined.Findings = append(combined.Findings, rep.Findings...)
		combined.LocksAnalyzed += rep.LocksAnalyzed
	}
	combined.Duration = time.Since(start)
	return combined, nil
}

func runTypeCheck(fset *token.FileSet, pkgName string, files []*ast.File) *types.Info {
	info := &types.Info{
		Types:      make(map[ast.Expr]types.TypeAndValue),
		Defs:       make(map[*ast.Ident]types.Object),
		Uses:       make(map[*ast.Ident]types.Object),
		Selections: make(map[*ast.SelectorExpr]*types.Selection),
	}
	conf := types.Config{
		Importer: importer.Default(),
		Error:    func(error) {}, // best-effort: keep partial type info even if external deps aren't installed
	}
	_, _ = conf.Check(pkgName, fset, files, info)
	return info
}

// CheckFiles analyzes an already-parsed Go package (with optional types.Info).
func CheckFiles(fset *token.FileSet, pkgName string, files []*ast.File, info *types.Info) *Report {
	start := time.Now()
	pa := &pkgAnalyzer{
		fset:              fset,
		pkgName:           pkgName,
		info:              info,
		structMutexFields: make(map[string]map[string]bool),
		structEmbedMutex:  make(map[string]bool),
		pkgMutexVars:      make(map[string]bool),
		funcs:             make(map[string]*funcSummary),
		allLocks:          make(map[string]LockID),
	}

	pa.collectDeclTypes(files)

	// Analyze every top-level function and method declaration.
	for _, f := range files {
		for _, decl := range f.Decls {
			fd, ok := decl.(*ast.FuncDecl)
			if !ok || fd.Body == nil {
				continue
			}
			pa.analyzeFuncDecl(fd)
		}
	}

	// Inter-procedural re-entrant lock & lock-order cycle proving.
	pa.proveInterprocedural()

	sortFindings(pa.findings)
	return &Report{
		Packages:      1,
		Functions:     len(pa.funcs),
		LocksAnalyzed: len(pa.allLocks),
		Findings:      pa.findings,
		Duration:      time.Since(start),
	}
}

type funcCtx struct {
	pa         *pkgAnalyzer
	summary    *funcSummary
	recvName   string
	recvType   string
	localTypes map[string]string // varName -> structTypeName
	localMutex map[string]bool   // localVarName -> isRW
}

func (pa *pkgAnalyzer) analyzeFuncDecl(fd *ast.FuncDecl) {
	recvName, recvType := extractReceiver(fd)
	key, display := pa.funcKeyAndName(recvType, fd.Name.Name)
	pos := pa.fset.Position(fd.Pos())

	sum := &funcSummary{
		key:            key,
		name:           display,
		file:           pos.Filename,
		line:           pos.Line,
		directAcquires: make(map[string]acquireEvent),
	}
	pa.funcs[key] = sum

	ctx := &funcCtx{
		pa:         pa,
		summary:    sum,
		recvName:   recvName,
		recvType:   recvType,
		localTypes: make(map[string]string),
		localMutex: make(map[string]bool),
	}
	if recvName != "" && recvType != "" {
		ctx.localTypes[recvName] = recvType
	}
	if fd.Type.Params != nil {
		for _, field := range fd.Type.Params.List {
			if isM, isRW := isSyncMutexTypeExpr(field.Type); isM {
				for _, n := range field.Names {
					ctx.localMutex[n.Name] = isRW
				}
			} else if tn := baseTypeName(field.Type); tn != "" {
				for _, n := range field.Names {
					ctx.localTypes[n.Name] = tn
				}
			}
		}
	}

	st := ctx.walkBlock(fd.Body, newLockState())
	if !st.terminated {
		ctx.checkExitLeaks(st, fd.Body.Rbrace)
	}
}

func (ctx *funcCtx) walkBlock(block *ast.BlockStmt, st lockState) lockState {
	if block == nil {
		return st
	}
	for _, stmt := range block.List {
		if st.terminated {
			break
		}
		st = ctx.walkStmt(stmt, st)
	}
	return st
}

func (ctx *funcCtx) walkStmt(stmt ast.Stmt, st lockState) lockState {
	switch s := stmt.(type) {
	case *ast.BlockStmt:
		return ctx.walkBlock(s, st)

	case *ast.ExprStmt:
		return ctx.walkCallOrExpr(s.X, st, false)

	case *ast.DeferStmt:
		return ctx.walkDefer(s, st)

	case *ast.GoStmt:
		// Spawned goroutine runs asynchronously with an empty held-lock set.
		if fl, ok := s.Call.Fun.(*ast.FuncLit); ok {
			ctx.walkClosure(fl, newLockState(), true)
		} else {
			ctx.recordCall(s.Call, newLockState())
		}
		return st

	case *ast.ReturnStmt:
		for _, res := range s.Results {
			st = ctx.walkCallOrExpr(res, st, false)
		}
		ctx.checkExitLeaks(st, s.Pos())
		st.terminated = true
		return st

	case *ast.DeclStmt:
		if gd, ok := s.Decl.(*ast.GenDecl); ok {
			for _, spec := range gd.Specs {
				if vs, ok := spec.(*ast.ValueSpec); ok {
					if isM, isRW := isSyncMutexTypeExpr(vs.Type); isM {
						for _, n := range vs.Names {
							ctx.localMutex[n.Name] = isRW
						}
					} else if tn := baseTypeName(vs.Type); tn != "" {
						for _, n := range vs.Names {
							ctx.localTypes[n.Name] = tn
						}
					}
					for _, val := range vs.Values {
						st = ctx.walkCallOrExpr(val, st, false)
					}
				}
			}
		}
		return st

	case *ast.AssignStmt:
		for i, rhs := range s.Rhs {
			st = ctx.walkCallOrExpr(rhs, st, false)
			if i < len(s.Lhs) {
				if id, ok := s.Lhs[i].(*ast.Ident); ok && id.Name != "_" {
					ctx.recordLocalAssignType(id.Name, rhs)
				}
			}
		}
		return st

	case *ast.IfStmt:
		if s.Init != nil {
			st = ctx.walkStmt(s.Init, st)
		}
		// Special handling for `if mu.TryLock()` / `if !mu.TryLock()`.
		thenSt, elseSt, handled := ctx.handleTryLockCond(s.Cond, st)
		if !handled {
			st = ctx.walkCallOrExpr(s.Cond, st, false)
			thenSt = st.clone()
			elseSt = st.clone()
		}
		thenOut := ctx.walkBlock(s.Body, thenSt)
		var elseOut lockState
		if s.Else != nil {
			elseOut = ctx.walkStmt(s.Else, elseSt)
		} else {
			elseOut = elseSt
		}
		return mergeStates(thenOut, elseOut)

	case *ast.SwitchStmt:
		if s.Init != nil {
			st = ctx.walkStmt(s.Init, st)
		}
		if s.Tag != nil {
			st = ctx.walkCallOrExpr(s.Tag, st, false)
		}
		return ctx.walkCaseClauses(s.Body, st)

	case *ast.TypeSwitchStmt:
		if s.Init != nil {
			st = ctx.walkStmt(s.Init, st)
		}
		return ctx.walkCaseClauses(s.Body, st)

	case *ast.SelectStmt:
		return ctx.walkCommClauses(s.Body, st)

	case *ast.ForStmt:
		if s.Init != nil {
			st = ctx.walkStmt(s.Init, st)
		}
		if s.Cond != nil {
			st = ctx.walkCallOrExpr(s.Cond, st, false)
		}
		bodyOut := ctx.walkBlock(s.Body, st.clone())
		if s.Post != nil && !bodyOut.terminated {
			bodyOut = ctx.walkStmt(s.Post, bodyOut)
		}
		return mergeStates(st, bodyOut)

	case *ast.RangeStmt:
		st = ctx.walkCallOrExpr(s.X, st, false)
		bodyOut := ctx.walkBlock(s.Body, st.clone())
		return mergeStates(st, bodyOut)

	case *ast.BranchStmt:
		// break/continue/goto: do not mark function terminated.
		return st

	case *ast.LabeledStmt:
		return ctx.walkStmt(s.Stmt, st)

	case *ast.SendStmt:
		st = ctx.walkCallOrExpr(s.Chan, st, false)
		st = ctx.walkCallOrExpr(s.Value, st, false)
		return st
	}
	return st
}

func (ctx *funcCtx) walkCaseClauses(body *ast.BlockStmt, in lockState) lockState {
	if body == nil || len(body.List) == 0 {
		return in
	}
	hasDefault := false
	var merged lockState
	first := true
	for _, stmt := range body.List {
		cc, ok := stmt.(*ast.CaseClause)
		if !ok {
			continue
		}
		if cc.List == nil {
			hasDefault = true
		}
		branch := in.clone()
		for _, bs := range cc.Body {
			if branch.terminated {
				break
			}
			branch = ctx.walkStmt(bs, branch)
		}
		if first {
			merged = branch
			first = false
		} else {
			merged = mergeStates(merged, branch)
		}
	}
	if first {
		return in
	}
	if !hasDefault {
		return mergeStates(in, merged)
	}
	return merged
}

func (ctx *funcCtx) walkCommClauses(body *ast.BlockStmt, in lockState) lockState {
	if body == nil || len(body.List) == 0 {
		return in
	}
	var merged lockState
	first := true
	for _, stmt := range body.List {
		cc, ok := stmt.(*ast.CommClause)
		if !ok {
			continue
		}
		branch := in.clone()
		for _, bs := range cc.Body {
			if branch.terminated {
				break
			}
			branch = ctx.walkStmt(bs, branch)
		}
		if first {
			merged = branch
			first = false
		} else {
			merged = mergeStates(merged, branch)
		}
	}
	if first {
		return in
	}
	return merged
}

func (ctx *funcCtx) handleTryLockCond(cond ast.Expr, st lockState) (thenSt, elseSt lockState, handled bool) {
	negated := false
	expr := cond
	if u, ok := expr.(*ast.UnaryExpr); ok && u.Op == token.NOT {
		negated = true
		expr = u.X
	}
	call, ok := expr.(*ast.CallExpr)
	if !ok {
		return st, st, false
	}
	lockID, op, ok := ctx.resolveMutexOp(call)
	if !ok || (op != "TryLock" && op != "TryRLock") {
		return st, st, false
	}
	mode := ModeWrite
	if op == "TryRLock" {
		mode = ModeRead
	}
	acquired := st.clone()
	ctx.applyAcquire(&acquired, lockID, mode, call.Pos())
	notAcquired := st.clone()
	if negated {
		return notAcquired, acquired, true
	}
	return acquired, notAcquired, true
}

func (ctx *funcCtx) recordLocalAssignType(name string, rhs ast.Expr) {
	e := rhs
	if u, ok := e.(*ast.UnaryExpr); ok && u.Op == token.AND {
		e = u.X
	}
	if cl, ok := e.(*ast.CompositeLit); ok {
		if isM, isRW := isSyncMutexTypeExpr(cl.Type); isM {
			ctx.localMutex[name] = isRW
		} else if tn := baseTypeName(cl.Type); tn != "" {
			ctx.localTypes[name] = tn
		}
	}
}

func (ctx *funcCtx) walkDefer(ds *ast.DeferStmt, st lockState) lockState {
	if lockID, op, ok := ctx.resolveMutexOp(ds.Call); ok {
		pos := ctx.pa.fset.Position(ds.Pos())
		switch op {
		case "Unlock":
			st.deferred[lockID.Key] = deferredUnlock{lock: lockID, mode: ModeWrite, file: pos.Filename, line: pos.Line}
			return st
		case "RUnlock":
			st.deferred[lockID.Key] = deferredUnlock{lock: lockID, mode: ModeRead, file: pos.Filename, line: pos.Line}
			return st
		}
	}
	if fl, ok := ds.Call.Fun.(*ast.FuncLit); ok && fl.Body != nil {
		// Inspect deferred closure for `defer func() { mu.Unlock() }()` without
		// descending into nested closures (e.g. `go func() { other.Unlock() }()`).
		ast.Inspect(fl.Body, func(n ast.Node) bool {
			if n == nil {
				return false
			}
			if _, isNested := n.(*ast.FuncLit); isNested {
				return false
			}
			if ce, ok := n.(*ast.CallExpr); ok {
				if lockID, op, ok := ctx.resolveMutexOp(ce); ok {
					pos := ctx.pa.fset.Position(ce.Pos())
					if op == "Unlock" {
						st.deferred[lockID.Key] = deferredUnlock{lock: lockID, mode: ModeWrite, file: pos.Filename, line: pos.Line}
					} else if op == "RUnlock" {
						st.deferred[lockID.Key] = deferredUnlock{lock: lockID, mode: ModeRead, file: pos.Filename, line: pos.Line}
					}
				}
			}
			return true
		})
	}
	return st
}

func (ctx *funcCtx) walkClosure(fl *ast.FuncLit, initSt lockState, isAsync bool) {
	sub := &funcCtx{
		pa:         ctx.pa,
		summary:    ctx.summary,
		recvName:   ctx.recvName,
		recvType:   ctx.recvType,
		localTypes: make(map[string]string, len(ctx.localTypes)),
		localMutex: make(map[string]bool, len(ctx.localMutex)),
	}
	for k, v := range ctx.localTypes {
		sub.localTypes[k] = v
	}
	for k, v := range ctx.localMutex {
		sub.localMutex[k] = v
	}
	closureInit := initSt.clone()
	closureInit.deferred = make(map[string]deferredUnlock)
	out := sub.walkBlock(fl.Body, closureInit)
	if !out.terminated {
		if isAsync {
			sub.checkExitLeaks(out, fl.Body.Rbrace)
		} else {
			// Check only locks acquired inside the synchronous closure.
			for k, h := range out.held {
				if _, existedBefore := initSt.held[k]; existedBefore {
					continue
				}
				if _, hasDef := out.deferred[k]; !hasDef {
					pos := ctx.pa.fset.Position(fl.Body.Rbrace)
					ctx.pa.findings = append(ctx.pa.findings, Finding{
						Kind:     KindLeakedLock,
						File:     pos.Filename,
						Line:     pos.Line,
						Col:      pos.Column,
						FuncName: ctx.summary.name,
						Lock:     h.lock,
						Message:  fmt.Sprintf("lock %s (%s at line %d) is not unlocked before closure exit", h.lock.Display, h.mode, h.line),
					})
				}
			}
		}
	}
}

func (ctx *funcCtx) walkCallOrExpr(expr ast.Expr, st lockState, _ bool) lockState {
	if expr == nil {
		return st
	}
	switch e := expr.(type) {
	case *ast.CallExpr:
		// Evaluate arguments first.
		for _, arg := range e.Args {
			if fl, ok := arg.(*ast.FuncLit); ok && fl.Body != nil {
				// Synchronous callback such as `once.Do(func() { ... })`.
				ctx.walkClosure(fl, st.clone(), false)
				continue
			}
			st = ctx.walkCallOrExpr(arg, st, false)
		}
		// Immediately-invoked closure: func() { ... }().
		if fl, ok := e.Fun.(*ast.FuncLit); ok {
			ctx.walkClosure(fl, st.clone(), false)
			return st
		}
		// Check if this call is a mutex Lock/RLock/Unlock/RUnlock.
		if lockID, op, ok := ctx.resolveMutexOp(e); ok {
			switch op {
			case "Lock":
				ctx.applyAcquire(&st, lockID, ModeWrite, e.Pos())
			case "RLock":
				ctx.applyAcquire(&st, lockID, ModeRead, e.Pos())
			case "Unlock":
				ctx.applyRelease(&st, lockID, ModeWrite, e.Pos())
			case "RUnlock":
				ctx.applyRelease(&st, lockID, ModeRead, e.Pos())
			}
			return st
		}
		// Otherwise record as an inter-procedural call site.
		ctx.recordCall(e, st)
		return st

	case *ast.BinaryExpr:
		st = ctx.walkCallOrExpr(e.X, st, false)
		st = ctx.walkCallOrExpr(e.Y, st, false)
	case *ast.UnaryExpr:
		st = ctx.walkCallOrExpr(e.X, st, false)
	case *ast.ParenExpr:
		st = ctx.walkCallOrExpr(e.X, st, false)
	case *ast.IndexExpr:
		st = ctx.walkCallOrExpr(e.X, st, false)
		st = ctx.walkCallOrExpr(e.Index, st, false)
	case *ast.CompositeLit:
		for _, elt := range e.Elts {
			st = ctx.walkCallOrExpr(elt, st, false)
		}
	case *ast.KeyValueExpr:
		st = ctx.walkCallOrExpr(e.Key, st, false)
		st = ctx.walkCallOrExpr(e.Value, st, false)
	}
	return st
}

func (ctx *funcCtx) applyAcquire(st *lockState, lock LockID, mode LockMode, pos token.Pos) {
	p := ctx.pa.fset.Position(pos)
	ctx.pa.allLocks[lock.Key] = lock
	if _, exists := ctx.summary.directAcquires[lock.Key]; !exists {
		ctx.summary.directAcquires[lock.Key] = acquireEvent{
			lock: lock,
			mode: mode,
			file: p.Filename,
			line: p.Line,
		}
	}

	// Intra-procedural re-entrant lock check.
	if prev, alreadyHeld := st.held[lock.Key]; alreadyHeld {
		ctx.pa.findings = append(ctx.pa.findings, Finding{
			Kind:     KindReentrantLock,
			File:     p.Filename,
			Line:     p.Line,
			Col:      p.Column,
			FuncName: ctx.summary.name,
			Lock:     lock,
			Message:  fmt.Sprintf("re-entrant %s on %s while already holding %s (acquired at line %d)", mode, lock.Display, prev.mode, prev.line),
			Trace: []TraceStep{
				{FuncName: ctx.summary.name, File: prev.file, Line: prev.line, Action: fmt.Sprintf("acquires %s.%s", lock.Display, prev.mode)},
				{FuncName: ctx.summary.name, File: p.Filename, Line: p.Line, Action: fmt.Sprintf("re-acquires %s.%s", lock.Display, mode)},
			},
		})
	} else {
		// Record direct lock-order edges from every currently held lock to lock.
		for _, h := range st.held {
			if h.lock.Key == lock.Key {
				continue
			}
			ctx.summary.edges = append(ctx.summary.edges, orderEdge{
				from:   h.lock,
				to:     lock,
				caller: ctx.summary.name,
				file:   p.Filename,
				line:   p.Line,
				trace: []TraceStep{
					{FuncName: ctx.summary.name, File: h.file, Line: h.line, Action: fmt.Sprintf("holds %s.%s", h.lock.Display, h.mode)},
					{FuncName: ctx.summary.name, File: p.Filename, Line: p.Line, Action: fmt.Sprintf("acquires %s.%s", lock.Display, mode)},
				},
			})
		}
	}

	st.held[lock.Key] = heldLock{
		lock: lock,
		mode: mode,
		file: p.Filename,
		line: p.Line,
	}
}

func (ctx *funcCtx) applyRelease(st *lockState, lock LockID, mode LockMode, pos token.Pos) {
	p := ctx.pa.fset.Position(pos)
	if prev, ok := st.held[lock.Key]; ok {
		if prev.mode != mode {
			ctx.pa.findings = append(ctx.pa.findings, Finding{
				Kind:     KindMismatchedUnlock,
				File:     p.Filename,
				Line:     p.Line,
				Col:      p.Column,
				FuncName: ctx.summary.name,
				Lock:     lock,
				Message:  fmt.Sprintf("mismatched unlock on %s: acquired with %s (line %d) but released with %s", lock.Display, prev.mode, prev.line, unlockName(mode)),
			})
		}
		delete(st.held, lock.Key)
	}
}

func (ctx *funcCtx) checkExitLeaks(st lockState, exitPos token.Pos) {
	p := ctx.pa.fset.Position(exitPos)
	keys := make([]string, 0, len(st.held))
	for k := range st.held {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		h := st.held[k]
		if def, ok := st.deferred[k]; ok {
			if def.mode != h.mode {
				ctx.pa.findings = append(ctx.pa.findings, Finding{
					Kind:     KindMismatchedUnlock,
					File:     def.file,
					Line:     def.line,
					FuncName: ctx.summary.name,
					Lock:     h.lock,
					Message:  fmt.Sprintf("mismatched defer unlock on %s: acquired with %s (line %d) but deferred %s (line %d)", h.lock.Display, h.mode, h.line, unlockName(def.mode), def.line),
				})
			}
			continue
		}
		ctx.pa.findings = append(ctx.pa.findings, Finding{
			Kind:     KindLeakedLock,
			File:     p.Filename,
			Line:     p.Line,
			Col:      p.Column,
			FuncName: ctx.summary.name,
			Lock:     h.lock,
			Message:  fmt.Sprintf("lock %s (%s at line %d) may be leaked on return without Unlock or defer", h.lock.Display, h.mode, h.line),
			Trace: []TraceStep{
				{FuncName: ctx.summary.name, File: h.file, Line: h.line, Action: fmt.Sprintf("acquires %s.%s", h.lock.Display, h.mode)},
				{FuncName: ctx.summary.name, File: p.Filename, Line: p.Line, Action: "returns while still holding lock"},
			},
		})
	}
}

func unlockName(m LockMode) string {
	if m == ModeRead {
		return "RUnlock"
	}
	return "Unlock"
}

func (ctx *funcCtx) recordCall(ce *ast.CallExpr, st lockState) {
	calleeKey, calleeName, ok := ctx.resolveCallee(ce)
	if !ok {
		return
	}
	p := ctx.pa.fset.Position(ce.Pos())
	held := make([]heldLock, 0, len(st.held))
	for _, h := range st.held {
		held = append(held, h)
	}
	sort.Slice(held, func(i, j int) bool { return held[i].lock.Key < held[j].lock.Key })
	ctx.summary.calls = append(ctx.summary.calls, callSite{
		calleeKey:  calleeKey,
		calleeName: calleeName,
		file:       p.Filename,
		line:       p.Line,
		col:        p.Column,
		held:       held,
	})
}
