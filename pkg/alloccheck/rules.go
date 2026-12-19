// SPDX-License-Identifier: Apache-2.0

package alloccheck

import (
	"fmt"
	"go/ast"
	"go/token"

	"github.com/NullPunktsystems/syubil/pkg/report"
)

type varKind uint8

const (
	varUnknown varKind = iota
	varString
	varByteSlice
	varSlice
	varMap
	varNumeric
	varAny
	varOther
)

type sliceState struct {
	unpreallocated bool
	declLoopDepth  int
	reported       bool
}

type loopFrame struct {
	knownBound    string // e.g. "len(items)" or "n" if bound is known
	isNumericLoop bool
	inErrorPath   bool
}

type allocAnalyzer struct {
	fset      *token.FileSet
	pkgName   string
	fnName    string
	imports   importMap
	zeroAlloc bool
	vars      map[string]varKind
	elemKinds map[string]varKind
	slices    map[string]*sliceState
	loops     []*loopFrame
	findings  []report.Finding
}

func checkFuncAlloc(fset *token.FileSet, pkgName, fnName string, fd *ast.FuncDecl, imports importMap, zeroAlloc bool) []report.Finding {
	a := &allocAnalyzer{
		fset:      fset,
		pkgName:   pkgName,
		fnName:    fnName,
		imports:   imports,
		zeroAlloc: zeroAlloc,
		vars:      make(map[string]varKind, 16),
		elemKinds: make(map[string]varKind, 8),
		slices:    make(map[string]*sliceState, 8),
	}
	a.collectParams(fd.Type)
	a.walkBlock(fd.Body, false)
	return a.findings
}

func (a *allocAnalyzer) collectParams(ft *ast.FuncType) {
	if ft == nil {
		return
	}
	collect := func(fl *ast.FieldList) {
		if fl == nil {
			return
		}
		for _, f := range fl.List {
			k := classifyType(f.Type)
			ek := classifyElemType(f.Type)
			for _, name := range f.Names {
				if name.Name != "_" {
					a.vars[name.Name] = k
					if ek != varUnknown {
						a.elemKinds[name.Name] = ek
					}
				}
			}
		}
	}
	collect(ft.Params)
	collect(ft.Results)
}

func (a *allocAnalyzer) inLoop() bool {
	return len(a.loops) > 0
}

func (a *allocAnalyzer) currentLoop() *loopFrame {
	if len(a.loops) == 0 {
		return nil
	}
	return a.loops[len(a.loops)-1]
}

func (a *allocAnalyzer) emit(kind string, pos token.Pos, sev report.Severity, msg, suggestion string) {
	contract := ""
	if a.zeroAlloc {
		kind = "zero_alloc_violation"
		sev = report.SeverityError
		contract = "syubil:zero_alloc"
		msg = "[//syubil:zero_alloc] " + msg
	}
	a.findings = append(a.findings, makeFinding(a.fset, kind, a.pkgName, a.fnName, pos, sev, contract, msg, suggestion))
}

func (a *allocAnalyzer) walkBlock(b *ast.BlockStmt, inErrBranch bool) {
	if b == nil {
		return
	}
	for _, stmt := range b.List {
		a.walkStmt(stmt, inErrBranch)
	}
}

func (a *allocAnalyzer) walkStmt(stmt ast.Stmt, inErrBranch bool) {
	if stmt == nil {
		return
	}
	switch s := stmt.(type) {
	case *ast.BlockStmt:
		a.walkBlock(s, inErrBranch)

	case *ast.DeclStmt:
		a.handleDeclStmt(s)

	case *ast.AssignStmt:
		a.handleAssignStmt(s, inErrBranch)

	case *ast.ExprStmt:
		a.inspectExpr(s.X, nil, false, inErrBranch)

	case *ast.DeferStmt:
		if a.inLoop() {
			a.emit(
				"hotloop_defer",
				s.Pos(),
				report.SeverityError,
				"defer inside for/range loop accumulates deferred records and delays cleanup until function exit",
				"Move the loop body into a helper function or immediately-invoked closure, or close resources explicitly at the end of each iteration.",
			)
		}
		if s.Call != nil {
			a.inspectExpr(s.Call, nil, false, inErrBranch)
		}

	case *ast.GoStmt:
		if a.zeroAlloc {
			a.emit(
				"zero_alloc_violation",
				s.Pos(),
				report.SeverityError,
				"spawning a goroutine allocates goroutine stack/closure on the heap",
				"Remove `go` from //syubil:zero_alloc functions or dispatch work outside the zero-alloc hot path.",
			)
		}
		if s.Call != nil {
			a.inspectExpr(s.Call, nil, false, inErrBranch)
		}

	case *ast.ForStmt:
		frame := &loopFrame{
			knownBound:    extractForBound(s),
			isNumericLoop: isNumericForLoop(s),
		}
		if s.Init != nil {
			a.walkStmt(s.Init, inErrBranch)
		}
		a.loops = append(a.loops, frame)
		if s.Cond != nil {
			a.inspectExpr(s.Cond, nil, false, inErrBranch)
		}
		if s.Post != nil {
			a.walkStmt(s.Post, inErrBranch)
		}
		a.walkBlock(s.Body, inErrBranch)
		a.loops = a.loops[:len(a.loops)-1]

	case *ast.RangeStmt:
		frame := &loopFrame{
			knownBound:    extractRangeBound(s),
			isNumericLoop: isNumericRange(s, a.vars),
		}
		a.inspectExpr(s.X, nil, false, inErrBranch)
		if s.Tok == token.DEFINE {
			if id, ok := s.Key.(*ast.Ident); ok && id.Name != "_" {
				a.vars[id.Name] = varNumeric
			}
			if id, ok := s.Value.(*ast.Ident); ok && id.Name != "_" {
				valKind := varUnknown
				if xid, ok := s.X.(*ast.Ident); ok {
					if ek, exists := a.elemKinds[xid.Name]; exists {
						valKind = ek
					}
				}
				a.vars[id.Name] = valKind
			}
		}
		a.loops = append(a.loops, frame)
		a.walkBlock(s.Body, inErrBranch)
		a.loops = a.loops[:len(a.loops)-1]

	case *ast.IfStmt:
		if s.Init != nil {
			a.walkStmt(s.Init, inErrBranch)
		}
		a.inspectExpr(s.Cond, nil, false, inErrBranch)
		errBranch := inErrBranch || isErrNotNilCond(s.Cond)
		a.walkBlock(s.Body, errBranch)
		if s.Else != nil {
			a.walkStmt(s.Else, inErrBranch)
		}

	case *ast.SwitchStmt:
		if s.Init != nil {
			a.walkStmt(s.Init, inErrBranch)
		}
		if s.Tag != nil {
			a.inspectExpr(s.Tag, nil, false, inErrBranch)
		}
		if s.Body != nil {
			for _, cc := range s.Body.List {
				if clause, ok := cc.(*ast.CaseClause); ok {
					for _, st := range clause.Body {
						a.walkStmt(st, inErrBranch)
					}
				}
			}
		}

	case *ast.TypeSwitchStmt:
		if s.Init != nil {
			a.walkStmt(s.Init, inErrBranch)
		}
		if s.Assign != nil {
			a.walkStmt(s.Assign, inErrBranch)
		}
		if s.Body != nil {
			for _, cc := range s.Body.List {
				if clause, ok := cc.(*ast.CaseClause); ok {
					for _, st := range clause.Body {
						a.walkStmt(st, inErrBranch)
					}
				}
			}
		}

	case *ast.SelectStmt:
		if s.Body != nil {
			for _, cc := range s.Body.List {
				if clause, ok := cc.(*ast.CommClause); ok {
					for _, st := range clause.Body {
						a.walkStmt(st, inErrBranch)
					}
				}
			}
		}

	case *ast.ReturnStmt:
		for _, r := range s.Results {
			if a.zeroAlloc {
				a.checkZeroAllocReturnEscape(r)
			}
			a.inspectExpr(r, nil, true, inErrBranch)
		}

	case *ast.SendStmt:
		a.inspectExpr(s.Value, nil, false, inErrBranch)
	}
}

func (a *allocAnalyzer) handleDeclStmt(s *ast.DeclStmt) {
	gd, ok := s.Decl.(*ast.GenDecl)
	if !ok || gd.Tok != token.VAR {
		return
	}
	for _, spec := range gd.Specs {
		vs, ok := spec.(*ast.ValueSpec)
		if !ok {
			continue
		}
		tKind := classifyType(vs.Type)
		eKind := classifyElemType(vs.Type)
		for i, name := range vs.Names {
			if name.Name == "_" {
				continue
			}
			k := tKind
			if k == varUnknown && i < len(vs.Values) {
				k = a.inferExprKind(vs.Values[i])
			}
			a.vars[name.Name] = k
			if eKind != varUnknown {
				a.elemKinds[name.Name] = eKind
			}
			// `var out []T` declared outside a loop with no initial capacity.
			if (k == varSlice || k == varByteSlice) && len(vs.Values) == 0 {
				a.slices[name.Name] = &sliceState{
					unpreallocated: true,
					declLoopDepth:  len(a.loops),
				}
			}
		}
		for _, val := range vs.Values {
			a.inspectExpr(val, nil, false, false)
		}
	}
}

func (a *allocAnalyzer) handleAssignStmt(s *ast.AssignStmt, inErrBranch bool) {
	// Check string `+=` allocation in loops or //syubil:zero_alloc.
	if s.Tok == token.ADD_ASSIGN && len(s.Lhs) == 1 && len(s.Rhs) == 1 {
		if id, ok := s.Lhs[0].(*ast.Ident); ok && (a.vars[id.Name] == varString || a.inferExprKind(s.Rhs[0]) == varString) {
			if a.zeroAlloc {
				a.emit(
					"zero_alloc_violation",
					s.Pos(),
					report.SeverityError,
					fmt.Sprintf("string concatenation %q += ... allocates a new string on the heap", id.Name),
					"Write into a preallocated []byte buffer instead of concatenating strings.",
				)
			}
		}
	}

	// Track newly defined variables and unpreallocated slices.
	if s.Tok == token.DEFINE {
		for i, lhs := range s.Lhs {
			id, ok := lhs.(*ast.Ident)
			if !ok || id.Name == "_" {
				continue
			}
			var rhs ast.Expr
			if i < len(s.Rhs) {
				rhs = s.Rhs[i]
			}
			k := a.inferExprKind(rhs)
			a.vars[id.Name] = k
			if isUnpreallocatedSliceInit(rhs) {
				a.slices[id.Name] = &sliceState{
					unpreallocated: true,
					declLoopDepth:  len(a.loops),
				}
			} else if isPreallocatedSliceInit(rhs) {
				a.slices[id.Name] = &sliceState{
					unpreallocated: false,
					declLoopDepth:  len(a.loops),
				}
			}
		}
	} else {
		// Check interface boxing on assignment to an `any`/`interface{}` var or slice/map inside a tight numeric loop.
		if a.inLoop() && a.currentLoop().isNumericLoop && !inErrBranch {
			for i, lhs := range s.Lhs {
				if i >= len(s.Rhs) {
					break
				}
				if a.isAnyTarget(lhs) && a.inferExprKind(s.Rhs[i]) == varNumeric {
					a.emit(
						"hotloop_interface_boxing",
						s.Pos(),
						report.SeverityWarning,
						"boxing numeric value into interface{}/any inside tight numeric loop allocates on the heap",
						"Use a typed slice/variable or generic parameter instead of interface{}/any in numeric loops.",
					)
				}
			}
		}
	}

	// Check `out = append(out, ...)` inside a bounded loop for unpreallocated slices.
	if a.inLoop() && len(s.Lhs) == 1 && len(s.Rhs) == 1 {
		if id, ok := s.Lhs[0].(*ast.Ident); ok {
			if ce, ok := s.Rhs[0].(*ast.CallExpr); ok && isIdentCall(ce, "append") && len(ce.Args) >= 1 {
				if arg0, ok := ce.Args[0].(*ast.Ident); ok && arg0.Name == id.Name {
					if st, exists := a.slices[id.Name]; exists && st.unpreallocated && st.declLoopDepth < len(a.loops) && !st.reported {
						bound := a.currentLoop().knownBound
						if bound != "" {
							st.reported = true
							a.emit(
								"hotloop_unpreallocated_slice",
								ce.Pos(),
								report.SeverityWarning,
								fmt.Sprintf("slice %q is appended inside a loop with known bound (%s) without preallocated capacity", id.Name, bound),
								fmt.Sprintf("Preallocate before the loop: `%s := make([]T, 0, %s)`.", id.Name, bound),
							)
						}
					}
				}
			}
		}
	}

	for _, rhs := range s.Rhs {
		a.inspectExpr(rhs, nil, false, inErrBranch)
	}
}

func (a *allocAnalyzer) inspectExpr(e ast.Expr, parent ast.Node, inReturn bool, inErrBranch bool) {
	if e == nil {
		return
	}
	switch v := e.(type) {
	case *ast.CallExpr:
		a.checkCallExpr(v, parent, inReturn, inErrBranch)
		// Immediately-invoked closure: `func() { ... }()` resets loop depth for `defer` checks!
		if fl, ok := v.Fun.(*ast.FuncLit); ok && fl.Body != nil {
			savedLoops := a.loops
			a.loops = nil
			a.walkBlock(fl.Body, inErrBranch)
			a.loops = savedLoops
			for _, arg := range v.Args {
				a.inspectExpr(arg, v, false, inErrBranch)
			}
			return
		}
		for _, arg := range v.Args {
			a.inspectExpr(arg, v, false, inErrBranch)
		}

	case *ast.CompositeLit:
		if a.zeroAlloc {
			switch v.Type.(type) {
			case *ast.ArrayType:
				if at := v.Type.(*ast.ArrayType); at.Len == nil && len(v.Elts) > 0 {
					a.emit(
						"zero_alloc_violation",
						v.Pos(),
						report.SeverityError,
						"slice composite literal may allocate backing array on the heap",
						"Use a fixed-size array `[N]T{...}` or a caller-provided buffer.",
					)
				}
			case *ast.MapType:
				a.emit(
					"zero_alloc_violation",
					v.Pos(),
					report.SeverityError,
					"map composite literal allocates a map on the heap",
					"Reuse a caller-provided map or avoid map allocation in //syubil:zero_alloc functions.",
				)
			}
		}
		for _, elt := range v.Elts {
			a.inspectExpr(elt, v, false, inErrBranch)
		}

	case *ast.BinaryExpr:
		if a.zeroAlloc && v.Op == token.ADD {
			if !isConstStringExpr(v) && (a.inferExprKind(v.X) == varString || a.inferExprKind(v.Y) == varString) {
				a.emit(
					"zero_alloc_violation",
					v.Pos(),
					report.SeverityError,
					"dynamic string concatenation (`+`) allocates a new string on the heap",
					"Write into a caller-provided []byte slice instead of concatenating strings.",
				)
			}
		}
		a.inspectExpr(v.X, v, false, inErrBranch)
		a.inspectExpr(v.Y, v, false, inErrBranch)

	case *ast.UnaryExpr:
		a.inspectExpr(v.X, v, false, inErrBranch)

	case *ast.IndexExpr:
		a.inspectExpr(v.X, v, false, inErrBranch)
		// Pass `v` as parent so `m[string(b)]` is recognized as compiler-optimized zero-alloc!
		a.inspectExpr(v.Index, v, false, inErrBranch)

	case *ast.SliceExpr:
		a.inspectExpr(v.X, v, false, inErrBranch)
		a.inspectExpr(v.Low, v, false, inErrBranch)
		a.inspectExpr(v.High, v, false, inErrBranch)
		a.inspectExpr(v.Max, v, false, inErrBranch)

	case *ast.KeyValueExpr:
		a.inspectExpr(v.Key, v, false, inErrBranch)
		a.inspectExpr(v.Value, v, false, inErrBranch)

	case *ast.ParenExpr:
		a.inspectExpr(v.X, v, inReturn, inErrBranch)

	case *ast.FuncLit:
		// Non-IIFE closure literal inside a zero-alloc function or loop: walk body.
		if a.zeroAlloc && v.Body != nil {
			a.walkBlock(v.Body, inErrBranch)
		}
	}
}

func (a *allocAnalyzer) checkCallExpr(ce *ast.CallExpr, parent ast.Node, inReturn bool, inErrBranch bool) {
	active := a.inLoop() || a.zeroAlloc
	if !active {
		return
	}

	// 1. Builtin `make(...)` / `new(...)` / `append(...)`.
	if id, ok := ce.Fun.(*ast.Ident); ok {
		switch id.Name {
		case "make":
			if a.zeroAlloc {
				a.emit(
					"zero_alloc_violation",
					ce.Pos(),
					report.SeverityError,
					"make() allocates on the heap inside //syubil:zero_alloc function",
					"Accept a caller-provided buffer/slice or reuse a scratch buffer.",
				)
				return
			}
			if a.inLoop() && !inReturn && !inErrBranch {
				a.emit(
					"hotloop_make_alloc",
					ce.Pos(),
					report.SeverityWarning,
					"make() inside for/range loop allocates on every iteration",
					"Hoist make() outside the loop and reuse with `buf = buf[:0]` or `clear(m)`.",
				)
				return
			}

		case "new":
			if a.zeroAlloc {
				a.emit(
					"zero_alloc_violation",
					ce.Pos(),
					report.SeverityError,
					"new() allocates on the heap inside //syubil:zero_alloc function",
					"Use a stack-allocated value instead of new().",
				)
				return
			}

		case "append":
			if a.zeroAlloc {
				a.emit(
					"zero_alloc_violation",
					ce.Pos(),
					report.SeverityError,
					"append() may grow and heap-allocate backing storage inside //syubil:zero_alloc function",
					"Index into a pre-sized slice (`dst[i] = v`) or check capacity explicitly without reallocating.",
				)
				return
			}

		case "string":
			if len(ce.Args) == 1 && !isZeroAllocStringConv(ce, parent) && !inErrBranch {
				if a.inferExprKind(ce.Args[0]) == varByteSlice || isByteSliceExpr(ce.Args[0], a.vars) {
					a.emit(
						"hotloop_bytes_string_conv",
						ce.Pos(),
						report.SeverityWarning,
						"string([]byte) conversion inside loop allocates a new string copy on every iteration",
						"Operate on []byte directly (e.g. bytes.Equal / bytes.Index) or avoid converting per iteration.",
					)
					return
				}
			}

		case "any":
			if len(ce.Args) == 1 {
				if a.zeroAlloc || (a.inLoop() && a.currentLoop().isNumericLoop && !inErrBranch) {
					a.emit(
						"hotloop_interface_boxing",
						ce.Pos(),
						report.SeverityWarning,
						"explicit any(...) conversion boxes value onto the heap inside hot loop",
						"Keep values concrete or use type parameters instead of boxing to any.",
					)
					return
				}
			}
		}
	}

	// 2. `[]byte(s)` conversion.
	if isByteSliceType(ce.Fun) && len(ce.Args) == 1 && !inErrBranch {
		argKind := a.inferExprKind(ce.Args[0])
		if argKind == varString || isStringLit(ce.Args[0]) {
			a.emit(
				"hotloop_bytes_string_conv",
				ce.Pos(),
				report.SeverityWarning,
				"[]byte(string) conversion inside loop allocates a new byte slice on every iteration",
				"Convert once outside the loop, use io.WriteString, or use strings/strconv.Append*.",
			)
			return
		}
	}

	// 3. `interface{}(x)` conversion.
	if _, ok := ce.Fun.(*ast.InterfaceType); ok && len(ce.Args) == 1 {
		if a.zeroAlloc || (a.inLoop() && a.currentLoop().isNumericLoop && !inErrBranch) {
			a.emit(
				"hotloop_interface_boxing",
				ce.Pos(),
				report.SeverityWarning,
				"interface{}(...) conversion boxes value onto the heap inside hot loop",
				"Avoid boxing numeric/value types into interface{} inside loops.",
			)
			return
		}
	}

	// 4. `regexp.MustCompile` / `Compile` / `Match*` in loop or zero_alloc.
	if fn, ok := a.imports.matchCall(ce, "regexp", "MustCompile", "Compile", "MustCompilePOSIX", "CompilePOSIX", "MatchString", "Match", "MatchReader"); ok {
		a.emit(
			"hotloop_regexp_compile",
			ce.Pos(),
			report.SeverityError,
			fmt.Sprintf("regexp.%s() inside loop recompiles the regular expression on every iteration", fn),
			"Hoist regexp.MustCompile(...) to a package-level variable and reuse it inside the loop.",
		)
		return
	}

	// 5. `fmt.Sprintf` / `fmt.Errorf` / `fmt.Sprint*` in loop or zero_alloc.
	if fn, ok := a.imports.matchCall(ce, "fmt", "Sprintf", "Sprint", "Sprintln", "Errorf"); ok {
		if !inErrBranch || a.zeroAlloc {
			a.emit(
				"hotloop_fmt_alloc",
				ce.Pos(),
				report.SeverityWarning,
				fmt.Sprintf("fmt.%s() allocates a formatted string and boxes arguments on every iteration", fn),
				"Use strconv.Append*, strings.Builder, or fmt.Appendf with a reusable []byte buffer.",
			)
			return
		}
	}

	// 6. Interface boxing via `fmt.Print*`/`Fprint*` or `log.Print*` in tight numeric loops (or zero_alloc).
	if fn, ok := a.imports.matchCall(ce, "fmt", "Print", "Println", "Printf", "Fprint", "Fprintln", "Fprintf"); ok {
		if a.zeroAlloc || (a.inLoop() && a.currentLoop().isNumericLoop && !inErrBranch && a.hasNumericArg(ce.Args)) {
			a.emit(
				"hotloop_interface_boxing",
				ce.Pos(),
				report.SeverityWarning,
				fmt.Sprintf("fmt.%s() boxes arguments into ...any inside tight numeric loop", fn),
				"Format with strconv.Append* into a reusable []byte buffer outside fmt's ...any varargs.",
			)
			return
		}
	}

	// 7. Extra `//syubil:zero_alloc` stdlib allocating calls (`strings.Split`, `bytes.Split`, etc.).
	if a.zeroAlloc {
		if fn, ok := a.imports.matchCall(ce, "strings", "Split", "SplitN", "Join", "Replace", "ReplaceAll", "ToLower", "ToUpper", "Repeat"); ok {
			a.emit(
				"zero_alloc_violation",
				ce.Pos(),
				report.SeverityError,
				fmt.Sprintf("strings.%s() allocates on the heap", fn),
				"Use zero-alloc scanning (strings.Cut / strings.IndexByte) or caller-provided []byte buffers.",
			)
			return
		}
		if fn, ok := a.imports.matchCall(ce, "bytes", "Split", "SplitN", "Join", "Replace", "ReplaceAll", "Repeat"); ok {
			a.emit(
				"zero_alloc_violation",
				ce.Pos(),
				report.SeverityError,
				fmt.Sprintf("bytes.%s() allocates on the heap", fn),
				"Use bytes.Cut / bytes.IndexByte to iterate without allocating slices.",
			)
			return
		}
	}
}

func (a *allocAnalyzer) checkZeroAllocReturnEscape(r ast.Expr) {
	u, ok := r.(*ast.UnaryExpr)
	if !ok || u.Op != token.AND {
		return
	}
	switch u.X.(type) {
	case *ast.CompositeLit, *ast.Ident:
		a.emit(
			"zero_alloc_violation",
			u.Pos(),
			report.SeverityError,
			"returning address of local value (`&...`) escapes to the heap",
			"Return the value by copy or write into a caller-provided pointer parameter.",
		)
	}
}

func (a *allocAnalyzer) hasNumericArg(args []ast.Expr) bool {
	for _, arg := range args {
		if a.inferExprKind(arg) == varNumeric {
			return true
		}
	}
	return false
}

func (a *allocAnalyzer) isAnyTarget(lhs ast.Expr) bool {
	switch v := lhs.(type) {
	case *ast.Ident:
		return a.vars[v.Name] == varAny
	case *ast.IndexExpr:
		if id, ok := v.X.(*ast.Ident); ok {
			return a.vars[id.Name] == varAny
		}
	}
	return false
}
