// SPDX-License-Identifier: Apache-2.0

package infer

import (
	"go/ast"
	"go/token"
	"math"
	"sort"
	"strings"

)

// SummaryTable holds bottom-up interprocedural function summaries for a package.
type SummaryTable struct {
	Package      string
	Summaries    map[string]*FuncSummary
	ByLocalName  map[string]*FuncSummary
	ByMethodName map[string][]*FuncSummary
	External     map[string]*SummaryTable
}

// AttachExternal registers an imported package's SummaryTable under alias
// (package name or import alias) for cross-package call resolution.
func (t *SummaryTable) AttachExternal(alias string, ext *SummaryTable) {
	if t == nil || ext == nil || alias == "" {
		return
	}
	if t.External == nil {
		t.External = make(map[string]*SummaryTable)
	}
	t.External[alias] = ext
}

// Lookup returns the summary for a function or method in the table.
func (t *SummaryTable) Lookup(pkgName, recvType, funcName string) *FuncSummary {
	if t == nil {
		return nil
	}
	if pkgName == "" {
		pkgName = t.Package
	}
	key := formatSummaryKey(pkgName, recvType, funcName)
	if s, ok := t.Summaries[key]; ok {
		return s
	}
	if recvType == "" {
		if s, ok := t.ByLocalName[funcName]; ok {
			return s
		}
	}
	return nil
}

// LookupCall resolves an AST call expression against the package summary table.
func (t *SummaryTable) LookupCall(call *ast.CallExpr, localTypes map[string]string) *FuncSummary {
	if t == nil || call == nil {
		return nil
	}
	switch fun := call.Fun.(type) {
	case *ast.Ident:
		return t.ByLocalName[fun.Name]
	case *ast.SelectorExpr:
		if fun.Sel == nil {
			return nil
		}
		methName := fun.Sel.Name
		if id, ok := fun.X.(*ast.Ident); ok {
			if t.External != nil {
				if ext := t.External[id.Name]; ext != nil {
					if s := ext.ByLocalName[methName]; s != nil {
						return s
					}
				}
			}
			if localTypes != nil {
				if recvType := localTypes[id.Name]; recvType != "" {
					if s := t.Lookup(t.Package, recvType, methName); s != nil {
						return s
					}
				}
			}
		}
		// Unique method name fallback within the same package.
		if cands := t.ByMethodName[methName]; len(cands) == 1 {
			return cands[0]
		}
	}
	return nil
}

// FormatParamChain formats a callee provenance chain like "pkg.B -> pkg.C".
func FormatParamChain(calleeKey string, chain []string) string {
	parts := make([]string, 0, 1+len(chain))
	parts = append(parts, calleeKey)
	parts = append(parts, chain...)
	return strings.Join(parts, " -> ")
}

func formatSummaryKey(pkgName, recvType, funcName string) string {
	full := funcName
	if recvType != "" {
		full = "(" + recvType + ")." + funcName
	}
	if pkgName != "" {
		return pkgName + "." + full
	}
	return full
}

type cgFuncNode struct {
	key        string
	recvType   string
	funcName   string
	file       string
	line       int
	decl       *ast.FuncDecl
	paramNames []string
	paramKinds []paramKind
	paramIndex map[string]int
	retKinds   []paramKind
	retNames   []string
	hasErrRet  bool
	localTypes map[string]string
	fileConsts map[string]float64
}

// InferPackageSummaries runs a zero-annotation bottom-up interprocedural summary
// pass over parsed package files using Tarjan's SCC algorithm and a bounded
// 2-pass fixpoint per SCC.
func InferPackageSummaries(fset *token.FileSet, pkgName string, files []*ast.File) *SummaryTable {
	table := &SummaryTable{
		Package:      pkgName,
		Summaries:    make(map[string]*FuncSummary),
		ByLocalName:  make(map[string]*FuncSummary),
		ByMethodName: make(map[string][]*FuncSummary),
	}
	if len(files) == 0 {
		return table
	}

	nodes := make(map[string]*cgFuncNode)
	var keys []string

	for _, f := range files {
		if f == nil {
			continue
		}
		if pkgName == "" && f.Name != nil {
			pkgName = f.Name.Name
			table.Package = pkgName
		}
		fileConsts := collectFileConsts(f)
		for _, decl := range f.Decls {
			fd, ok := decl.(*ast.FuncDecl)
			if !ok || fd.Name == nil || fd.Body == nil {
				continue
			}
			pos := fset.Position(fd.Pos())
			recv := funcRecvType(fd)
			key := formatSummaryKey(pkgName, recv, fd.Name.Name)
			if _, exists := nodes[key]; exists {
				continue
			}
			node := buildCGFuncNode(key, recv, pos.Filename, pos.Line, fd, fileConsts)
			nodes[key] = node
			keys = append(keys, key)

			fullName := fd.Name.Name
			if recv != "" {
				fullName = "(" + recv + ")." + fd.Name.Name
			}
			sum := &FuncSummary{
				Key:      key,
				Package:  pkgName,
				Function: fullName,
				RecvType: recv,
				File:     pos.Filename,
				Line:     pos.Line,
			}
			table.Summaries[key] = sum
			if recv == "" {
				table.ByLocalName[fd.Name.Name] = sum
			} else {
				table.ByMethodName[fd.Name.Name] = append(table.ByMethodName[fd.Name.Name], sum)
			}
		}
	}

	sort.Strings(keys)

	// Build intra-package call graph edges: caller -> callees.
	adj := make(map[string][]string, len(keys))
	for _, key := range keys {
		node := nodes[key]
		seen := make(map[string]bool)
		ast.Inspect(node.decl.Body, func(n ast.Node) bool {
			ce, ok := n.(*ast.CallExpr)
			if !ok {
				return true
			}
			if callee := table.LookupCall(ce, node.localTypes); callee != nil {
				if !seen[callee.Key] {
					seen[callee.Key] = true
					adj[key] = append(adj[key], callee.Key)
				}
			}
			return true
		})
		sort.Strings(adj[key])
	}

	// Tarjan SCC returns components in reverse topological order (callees first).
	sccs := tarjanSCC(keys, adj)

	const maxFixpointPasses = 2
	for _, scc := range sccs {
		passes := 1
		if len(scc) > 1 {
			passes = maxFixpointPasses
		} else if len(scc) == 1 {
			// Check for self-recursion.
			k := scc[0]
			for _, dst := range adj[k] {
				if dst == k {
					passes = maxFixpointPasses
					break
				}
			}
		}
		for pass := 0; pass < passes; pass++ {
			changed := false
			for _, key := range scc {
				if computeFuncSummary(nodes[key], table) {
					changed = true
				}
			}
			if !changed {
				break
			}
		}
	}

	return table
}

func buildCGFuncNode(key, recv, file string, line int, fd *ast.FuncDecl, fileConsts map[string]float64) *cgFuncNode {
	node := &cgFuncNode{
		key:        key,
		recvType:   recv,
		funcName:   fd.Name.Name,
		file:       file,
		line:       line,
		decl:       fd,
		paramIndex: make(map[string]int),
		localTypes: make(map[string]string),
		fileConsts: fileConsts,
	}
	if fd.Recv != nil {
		for _, field := range fd.Recv.List {
			rt := typeBaseName(field.Type)
			for _, name := range field.Names {
				if name.Name != "_" && rt != "" {
					node.localTypes[name.Name] = rt
				}
			}
		}
	}
	if fd.Type != nil && fd.Type.Params != nil {
		idx := 0
		for _, field := range fd.Type.Params.List {
			k := classifyType(field.Type)
			tn := typeBaseName(field.Type)
			if len(field.Names) == 0 {
				node.paramNames = append(node.paramNames, "")
				node.paramKinds = append(node.paramKinds, k)
				idx++
				continue
			}
			for _, name := range field.Names {
				node.paramNames = append(node.paramNames, name.Name)
				node.paramKinds = append(node.paramKinds, k)
				if name.Name != "_" {
					node.paramIndex[name.Name] = idx
					if tn != "" {
						node.localTypes[name.Name] = tn
					}
				}
				idx++
			}
		}
	}
	if fd.Type != nil && fd.Type.Results != nil {
		for _, field := range fd.Type.Results.List {
			k := classifyType(field.Type)
			if isErrorType(field.Type) {
				node.hasErrRet = true
			}
			if len(field.Names) == 0 {
				node.retKinds = append(node.retKinds, k)
				node.retNames = append(node.retNames, "")
			} else {
				for _, name := range field.Names {
					node.retKinds = append(node.retKinds, k)
					node.retNames = append(node.retNames, name.Name)
				}
			}
		}
	}
	return node
}

func typeBaseName(expr ast.Expr) string {
	switch t := expr.(type) {
	case *ast.StarExpr:
		return typeBaseName(t.X)
	case *ast.Ident:
		return t.Name
	case *ast.IndexExpr:
		return typeBaseName(t.X)
	case *ast.IndexListExpr:
		return typeBaseName(t.X)
	}
	return ""
}

// tarjanSCC returns strongly connected components in reverse topological order
// (callees before callers) with deterministic ordering.
func tarjanSCC(nodes []string, adj map[string][]string) [][]string {
	index := 0
	indices := make(map[string]int, len(nodes))
	lowlink := make(map[string]int, len(nodes))
	onStack := make(map[string]bool, len(nodes))
	var stack []string
	var sccs [][]string

	var strongConnect func(v string)
	strongConnect = func(v string) {
		indices[v] = index
		lowlink[v] = index
		index++
		stack = append(stack, v)
		onStack[v] = true

		for _, w := range adj[v] {
			if _, visited := indices[w]; !visited {
				strongConnect(w)
				if lowlink[w] < lowlink[v] {
					lowlink[v] = lowlink[w]
				}
			} else if onStack[w] {
				if indices[w] < lowlink[v] {
					lowlink[v] = indices[w]
				}
			}
		}

		if lowlink[v] == indices[v] {
			var comp []string
			for {
				w := stack[len(stack)-1]
				stack = stack[:len(stack)-1]
				onStack[w] = false
				comp = append(comp, w)
				if w == v {
					break
				}
			}
			sort.Strings(comp)
			sccs = append(sccs, comp)
		}
	}

	for _, v := range nodes {
		if _, visited := indices[v]; !visited {
			strongConnect(v)
		}
	}
	return sccs
}

func computeFuncSummary(node *cgFuncNode, table *SummaryTable) bool {
	sum := table.Summaries[node.key]
	if sum == nil || node.decl.Body == nil {
		return false
	}

	env := buildFuncEnv(node.decl)
	env.collectTopLevelGuards(node.decl.Body)

	reqNonNil := make(map[int][]string)
	reqNonZero := make(map[int][]string)
	mayPanic := false

	// Track local facts for return analysis.
	nonNilLocals := make(map[string]bool)
	finiteLocals := make(map[string]bool)
	localBounds := make(map[string]Interval)
	localSliceLenParam := make(map[string]int) // local var -> param index with equal len
	localSliceMinLen := make(map[string]int)   // local var -> min const len
	localTypes := make(map[string]string, len(node.localTypes))
	for k, v := range node.localTypes {
		localTypes[k] = v
	}

	// Copy top-level guards into active guard sets for entry-path analysis.
	nilGuarded := make(map[string]bool)
	nonZeroGuarded := make(map[string]bool)
	for k, v := range env.nilGuarded {
		nilGuarded[k] = v
		if v {
			nonNilLocals[k] = true
		}
	}
	for k, v := range env.nonZeroGuarded {
		nonZeroGuarded[k] = v
	}
	for k, v := range env.posGuarded {
		if v {
			nonZeroGuarded[k] = true
		}
	}
	for k, v := range env.nanGuarded {
		if v {
			finiteLocals[k] = true
		}
	}

	// Collect all return statements and inspect statements along the entry path.
	var returns []*ast.ReturnStmt
	var inspectStmts func(stmts []ast.Stmt, inBranch bool, curNilGuard, curNZGuard map[string]bool)

	var inspectExpr func(expr ast.Expr, inBranch bool, curNilGuard, curNZGuard map[string]bool)
	inspectExpr = func(expr ast.Expr, inBranch bool, curNilGuard, curNZGuard map[string]bool) {
		if expr == nil {
			return
		}
		ast.Inspect(expr, func(n ast.Node) bool {
			if _, isLit := n.(*ast.FuncLit); isLit {
				return false
			}
			switch e := n.(type) {
			case *ast.BinaryExpr:
				if e.Op == token.LAND {
					inspectExpr(e.X, inBranch, curNilGuard, curNZGuard)
					rhsNil := cloneBoolMap(curNilGuard)
					rhsNZ := cloneBoolMap(curNZGuard)
					applyCondGuards(e.X, true, rhsNil, rhsNZ)
					inspectExpr(e.Y, inBranch, rhsNil, rhsNZ)
					return false
				}
				if e.Op == token.LOR {
					inspectExpr(e.X, inBranch, curNilGuard, curNZGuard)
					rhsNil := cloneBoolMap(curNilGuard)
					rhsNZ := cloneBoolMap(curNZGuard)
					applyCondGuards(e.X, false, rhsNil, rhsNZ)
					inspectExpr(e.Y, inBranch, rhsNil, rhsNZ)
					return false
				}
				if !inBranch && (e.Op == token.QUO || e.Op == token.REM) {
					if id, ok := e.Y.(*ast.Ident); ok {
						if pIdx, isP := node.paramIndex[id.Name]; isP && (node.paramKinds[pIdx] == paramFloat || node.paramKinds[pIdx] == paramInt) && !curNZGuard[id.Name] {
							if _, exists := reqNonZero[pIdx]; !exists {
								reqNonZero[pIdx] = nil
							}
						}
					}
				}
			case *ast.StarExpr:
				if !inBranch {
					if id, ok := e.X.(*ast.Ident); ok {
						if pIdx, isP := node.paramIndex[id.Name]; isP && node.paramKinds[pIdx] == paramPointer && !curNilGuard[id.Name] {
							if _, exists := reqNonNil[pIdx]; !exists {
								reqNonNil[pIdx] = nil
							}
						}
					}
				}
			case *ast.SelectorExpr:
				if !inBranch {
					if id, ok := e.X.(*ast.Ident); ok {
						if pIdx, isP := node.paramIndex[id.Name]; isP && node.paramKinds[pIdx] == paramPointer && !curNilGuard[id.Name] {
							if _, exists := reqNonNil[pIdx]; !exists {
								reqNonNil[pIdx] = nil
							}
						}
					}
				}
			case *ast.CallExpr:
				if id, ok := e.Fun.(*ast.Ident); ok && id.Name == "panic" {
					mayPanic = true
				}
				if callee := table.LookupCall(e, localTypes); callee != nil {
					if callee.MayPanic {
						mayPanic = true
					}
					if !inBranch {
						for _, reqIdx := range callee.RequiresNonNilParams {
							if reqIdx < len(e.Args) {
								if argID, ok := e.Args[reqIdx].(*ast.Ident); ok {
									if pIdx, isP := node.paramIndex[argID.Name]; isP && node.paramKinds[pIdx] == paramPointer && !curNilGuard[argID.Name] {
										chain := append([]string{callee.Key}, callee.NonNilParamChains[reqIdx]...)
										if prev, exists := reqNonNil[pIdx]; !exists || (len(prev) == 0 && len(chain) > 0) {
											reqNonNil[pIdx] = chain
										}
									}
								}
							}
						}
						for _, reqIdx := range callee.RequiresNonZeroParams {
							if reqIdx < len(e.Args) {
								if argID, ok := e.Args[reqIdx].(*ast.Ident); ok {
									if pIdx, isP := node.paramIndex[argID.Name]; isP && (node.paramKinds[pIdx] == paramFloat || node.paramKinds[pIdx] == paramInt) && !curNZGuard[argID.Name] {
										chain := append([]string{callee.Key}, callee.NonZeroParamChains[reqIdx]...)
										if prev, exists := reqNonZero[pIdx]; !exists || (len(prev) == 0 && len(chain) > 0) {
											reqNonZero[pIdx] = chain
										}
									}
								}
							}
						}
					}
				}
			}
			return true
		})
	}

	// Track which error variables were returned from a NilOnError callee.
	nilOnErrPair := make(map[string]string) // errVar -> primaryVar

	inspectStmts = func(stmts []ast.Stmt, inBranch bool, curNilGuard, curNZGuard map[string]bool) {
		for _, s := range stmts {
			switch st := s.(type) {
			case *ast.ReturnStmt:
				for _, r := range st.Results {
					inspectExpr(r, inBranch, curNilGuard, curNZGuard)
				}
				returns = append(returns, st)
			case *ast.AssignStmt:
				for _, r := range st.Rhs {
					inspectExpr(r, inBranch, curNilGuard, curNZGuard)
				}
				// Track local assignments for return inference.
				if len(st.Lhs) == 1 && len(st.Rhs) == 1 {
					if lhsID, ok := st.Lhs[0].(*ast.Ident); ok && lhsID.Name != "_" {
						rhs := st.Rhs[0]
						if isExprGuaranteedNonNil(rhs, nonNilLocals, table, localTypes) {
							nonNilLocals[lhsID.Name] = true
						}
						if isExprGuaranteedFinite(rhs, finiteLocals, node.fileConsts, table, localTypes) {
							finiteLocals[lhsID.Name] = true
						}
						if iv, ok := evalExprBound(rhs, localBounds, node.fileConsts, table, localTypes); ok {
							localBounds[lhsID.Name] = iv
						}
						if pIdx, minLen := inferSliceLenExpr(rhs, node.paramIndex, localSliceLenParam, localSliceMinLen, table, localTypes); pIdx >= 0 {
							localSliceLenParam[lhsID.Name] = pIdx
						} else if minLen > 0 {
							localSliceMinLen[lhsID.Name] = minLen
						}
						if tn := inferExprTypeName(rhs); tn != "" {
							localTypes[lhsID.Name] = tn
						}
					}
				} else if len(st.Lhs) == 2 && len(st.Rhs) == 1 {
					if ce, ok := st.Rhs[0].(*ast.CallExpr); ok {
						if callee := table.LookupCall(ce, localTypes); callee != nil && callee.NilOnError {
							v0, ok0 := st.Lhs[0].(*ast.Ident)
							v1, ok1 := st.Lhs[1].(*ast.Ident)
							if ok0 && ok1 && v0.Name != "_" && v1.Name != "_" {
								nilOnErrPair[v1.Name] = v0.Name
							}
						}
					}
				}
			case *ast.DeclStmt:
				if gd, ok := st.Decl.(*ast.GenDecl); ok {
					for _, sp := range gd.Specs {
						vs, ok := sp.(*ast.ValueSpec)
						if !ok {
							continue
						}
						tn := typeBaseName(vs.Type)
						for i, name := range vs.Names {
							if tn != "" && name.Name != "_" {
								localTypes[name.Name] = tn
							}
							if i < len(vs.Values) {
								inspectExpr(vs.Values[i], inBranch, curNilGuard, curNZGuard)
								if isExprGuaranteedNonNil(vs.Values[i], nonNilLocals, table, localTypes) {
									nonNilLocals[name.Name] = true
								}
							}
						}
					}
				}
			case *ast.ExprStmt:
				inspectExpr(st.X, inBranch, curNilGuard, curNZGuard)
			case *ast.IfStmt:
				if st.Init != nil {
					inspectStmts([]ast.Stmt{st.Init}, inBranch, curNilGuard, curNZGuard)
				}
				inspectExpr(st.Cond, inBranch, curNilGuard, curNZGuard)

				thenNil := cloneBoolMap(curNilGuard)
				thenNZ := cloneBoolMap(curNZGuard)
				applyCondGuards(st.Cond, true, thenNil, thenNZ)

				elseNil := cloneBoolMap(curNilGuard)
				elseNZ := cloneBoolMap(curNZGuard)
				applyCondGuards(st.Cond, false, elseNil, elseNZ)

				inspectStmts(st.Body.List, true, thenNil, thenNZ)
				if st.Else != nil {
					switch el := st.Else.(type) {
					case *ast.BlockStmt:
						inspectStmts(el.List, true, elseNil, elseNZ)
					case *ast.IfStmt:
						inspectStmts([]ast.Stmt{el}, true, elseNil, elseNZ)
					}
				}

				// If the `if` body terminates (returns/panics), propagate the negated guard forward.
				if blockAlwaysExits(st.Body) {
					for k, v := range elseNil {
						if v {
							curNilGuard[k] = true
							nonNilLocals[k] = true
						}
					}
					for k, v := range elseNZ {
						if v {
							curNZGuard[k] = true
						}
					}
					// If `if err != nil { return ... }` and err was paired with a NilOnError callee,
					// mark primaryVar as guaranteed non-nil!
					if errVar := extractNotNilIdent(st.Cond); errVar != "" {
						if prim, ok := nilOnErrPair[errVar]; ok {
							curNilGuard[prim] = true
							nonNilLocals[prim] = true
						}
					}
				}
			case *ast.ForStmt:
				if st.Init != nil {
					inspectStmts([]ast.Stmt{st.Init}, inBranch, curNilGuard, curNZGuard)
				}
				inspectExpr(st.Cond, inBranch, curNilGuard, curNZGuard)
				inspectStmts(st.Body.List, true, curNilGuard, curNZGuard)
			case *ast.RangeStmt:
				inspectExpr(st.X, inBranch, curNilGuard, curNZGuard)
				inspectStmts(st.Body.List, true, curNilGuard, curNZGuard)
			case *ast.SwitchStmt:
				if st.Init != nil {
					inspectStmts([]ast.Stmt{st.Init}, inBranch, curNilGuard, curNZGuard)
				}
				inspectExpr(st.Tag, inBranch, curNilGuard, curNZGuard)
				if st.Body != nil {
					for _, c := range st.Body.List {
						if cc, ok := c.(*ast.CaseClause); ok {
							inspectStmts(cc.Body, true, curNilGuard, curNZGuard)
						}
					}
				}
			case *ast.BlockStmt:
				inspectStmts(st.List, inBranch, curNilGuard, curNZGuard)
			}
		}
	}

	inspectStmts(node.decl.Body.List, false, nilGuarded, nonZeroGuarded)

	// Build sorted RequiresNonNilParams and RequiresNonZeroParams.
	newReqNonNil := sortedMapKeys(reqNonNil)
	newReqNonZero := sortedMapKeys(reqNonZero)

	// Infer return properties across all collected return statements.
	var newNonNilRets []int
	var newFiniteRets []int
	newRetBounds := make(map[int]Interval)
	var newSliceRels []LenRel
	newNilOnError := false
	newMayReturnNilOnNilErr := false

	if len(returns) > 0 && len(node.retKinds) > 0 {
		for rIdx, rk := range node.retKinds {
			// Skip bare returns if named returns aren't trivially trackable.
			allNonNil := rk == paramPointer || rk == paramSlice
			allFinite := rk == paramFloat
			hasBound := rk == paramFloat || rk == paramInt
			var aggBound Interval
			boundInit := false

			commonSliceParam := -2 // -2 = unset, -1 = mismatch
			minSliceConst := math.MaxInt

			for _, ret := range returns {
				if rIdx >= len(ret.Results) {
					allNonNil = false
					allFinite = false
					hasBound = false
					commonSliceParam = -1
					minSliceConst = 0
					continue
				}
				expr := ret.Results[rIdx]
				if allNonNil && !isExprGuaranteedNonNil(expr, nonNilLocals, table, localTypes) {
					allNonNil = false
				}
				if allFinite && !isExprGuaranteedFinite(expr, finiteLocals, node.fileConsts, table, localTypes) {
					allFinite = false
				}
				if hasBound {
					if iv, ok := evalExprBound(expr, localBounds, node.fileConsts, table, localTypes); ok {
						if !boundInit {
							aggBound = iv
							boundInit = true
						} else {
							aggBound = joinIntervals(aggBound, iv)
						}
					} else {
						hasBound = false
					}
				}
				if rk == paramSlice {
					pIdx, minLen := inferSliceLenExpr(expr, node.paramIndex, localSliceLenParam, localSliceMinLen, table, localTypes)
					if commonSliceParam == -2 {
						commonSliceParam = pIdx
					} else if commonSliceParam != pIdx {
						commonSliceParam = -1
					}
					if minLen < minSliceConst {
						minSliceConst = minLen
					}
				}
			}

			if allNonNil {
				newNonNilRets = append(newNonNilRets, rIdx)
			}
			if allFinite {
				newFiniteRets = append(newFiniteRets, rIdx)
			}
			if hasBound && boundInit && (aggBound.HasMin || aggBound.HasMax) {
				newRetBounds[rIdx] = aggBound
			}
			if rk == paramSlice {
				if commonSliceParam >= 0 {
					newSliceRels = append(newSliceRels, LenRel{
						RetIndex:   rIdx,
						ParamIndex: commonSliceParam,
						Op:         "==",
					})
				} else if minSliceConst > 0 && minSliceConst < math.MaxInt {
					newSliceRels = append(newSliceRels, LenRel{
						RetIndex:   rIdx,
						ParamIndex: -1,
						Op:         ">=",
						Const:      minSliceConst,
					})
				}
			}
		}

		// Clamp pattern bound enhancement for single float return.
		if len(node.retKinds) == 1 && node.retKinds[0] == paramFloat {
			if clampX, lo, hi, ok := detectNumericClampBounds(node.decl, node.fileConsts); ok {
				newRetBounds[0] = Interval{Min: lo, Max: hi, HasMin: true, HasMax: true}
				if env.nanGuarded[clampX] && !containsInt(newFiniteRets, 0) {
					newFiniteRets = append(newFiniteRets, 0)
					sort.Ints(newFiniteRets)
				}
			}
		}

		// Infer NilOnError and MayReturnNilOnNilErr for (T, error) functions.
		if node.hasErrRet && len(node.retKinds) >= 2 {
			errIdx := len(node.retKinds) - 1
			if node.retKinds[0] == paramPointer || node.retKinds[0] == paramSlice || node.retKinds[0] == paramOther {
				sawNilErr := false
				allNilErrNonNil := true
				for _, ret := range returns {
					if len(ret.Results) <= errIdx {
						allNilErrNonNil = false
						continue
					}
					errExpr := ret.Results[errIdx]
					primExpr := ret.Results[0]
					if isNilIdent(errExpr) {
						sawNilErr = true
						if isNilIdent(primExpr) {
							allNilErrNonNil = false
							newMayReturnNilOnNilErr = true
						} else if !isExprGuaranteedNonNil(primExpr, nonNilLocals, table, localTypes) {
							allNilErrNonNil = false
						}
					}
				}
				if sawNilErr && allNilErrNonNil {
					newNilOnError = true
				}
			}
		}
	}

	if len(newRetBounds) == 0 {
		newRetBounds = nil
	}

	changed := false
	if !intSlicesEqual(sum.RequiresNonNilParams, newReqNonNil) {
		sum.RequiresNonNilParams = newReqNonNil
		changed = true
	}
	if !intSlicesEqual(sum.RequiresNonZeroParams, newReqNonZero) {
		sum.RequiresNonZeroParams = newReqNonZero
		changed = true
	}
	sum.NonNilParamChains = reqNonNil
	sum.NonZeroParamChains = reqNonZero
	if !intSlicesEqual(sum.NonNilReturns, newNonNilRets) {
		sum.NonNilReturns = newNonNilRets
		changed = true
	}
	if sum.NilOnError != newNilOnError {
		sum.NilOnError = newNilOnError
		changed = true
	}
	if sum.MayReturnNilOnNilErr != newMayReturnNilOnNilErr {
		sum.MayReturnNilOnNilErr = newMayReturnNilOnNilErr
		changed = true
	}
	if !intSlicesEqual(sum.FiniteReturns, newFiniteRets) {
		sum.FiniteReturns = newFiniteRets
		changed = true
	}
	if !boundsEqual(sum.ReturnBounds, newRetBounds) {
		sum.ReturnBounds = newRetBounds
		changed = true
	}
	if !lenRelsEqual(sum.SliceLenRelations, newSliceRels) {
		sum.SliceLenRelations = newSliceRels
		changed = true
	}
	if sum.MayPanic != mayPanic {
		sum.MayPanic = mayPanic
		changed = true
	}
	return changed
}

