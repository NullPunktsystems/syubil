package prover

import (
	"fmt"
	"go/ast"
	"go/token"
	"math"

	"github.com/NullPunktsystems/syubil/pkg/domain"
	"github.com/NullPunktsystems/syubil/pkg/smt"
)

const maxLoopWideningIters = 4

// analyzeFunc verifies all contracts on a single Go function declaration.
func (a *funcAnalyzer) analyzeFunc() FuncResult {
	st := a.seedEntryState()

	if a.fn.Body != nil {
		out := a.walkBlock(st, a.fn.Body)
		// Handle implicit fallthrough return on named-return functions.
		if out.Reachable && len(a.fc.Ensures) > 0 && len(a.resultNames) == 0 {
			// Void function with ensures: check at function exit.
			a.checkPostconditions(a.fn.Body.Rbrace, out)
		}
	}

	return FuncResult{
		FuncName: a.fc.FuncName,
		File:     a.fc.File,
		Line:     a.fc.Line,
		Proved:   len(a.findings) == 0,
		Checks:   a.checks,
		Findings: a.findings,
	}
}

func (a *funcAnalyzer) seedEntryState() *domain.State {
	st := domain.NewState()

	// Seed receiver if present.
	if a.fn.Recv != nil {
		for _, field := range a.fn.Recv.List {
			k := a.kindOfExpr(field.Type)
			if _, isStar := field.Type.(*ast.StarExpr); isStar {
				k = valPtr
			}
			for _, name := range field.Names {
				a.seedVar(st, name.Name, k)
			}
		}
	}

	// Seed parameters.
	if a.fn.Type.Params != nil {
		for _, field := range a.fn.Type.Params.List {
			k := a.kindOfExpr(field.Type)
			if k == valUnknown {
				k = kindFromTypeExpr(field.Type)
			}
			it := a.intTypeOfExpr(field.Type)
			if it == domain.IntTypeUnknown {
				it = intTypeFromTypeAST(field.Type)
			}
			for _, name := range field.Names {
				if k == valInt && it != domain.IntTypeUnknown {
					a.setVarIntType(name.Name, it)
					st.SetInt(name.Name, it.DefaultIntInterval())
				} else {
					a.seedVar(st, name.Name, k)
				}
			}
		}
	}

	// Seed named return variables with their Go zero values.
	if a.fn.Type.Results != nil {
		for _, field := range a.fn.Type.Results.List {
			k := a.kindOfExpr(field.Type)
			if k == valUnknown {
				k = kindFromTypeExpr(field.Type)
			}
			for _, name := range field.Names {
				switch k {
				case valFloat:
					st.SetFloat(name.Name, domain.FloatConst(0))
				case valInt:
					st.SetInt(name.Name, domain.IntConst(0))
				case valPtr:
					st.SetNull(name.Name, domain.NullNil)
				}
			}
		}
	}

	// Apply //syubil:requires preconditions.
	for _, req := range a.fc.Requires {
		AssumeContractExpr(st, req.Expr, true)
		a.linearFacts = append(a.linearFacts, extractContractLinearConstraints(req.Expr)...)
	}
	return st
}

func (a *funcAnalyzer) seedVar(st *domain.State, name string, k valueKind) {
	switch k {
	case valFloat:
		st.SetFloat(name, domain.FloatTop())
	case valInt:
		st.SetInt(name, domain.IntTop())
	case valPtr:
		st.SetNull(name, domain.NullMaybe)
	case valSlice:
		lenSym := "len(" + name + ")"
		st.SetInt(lenSym, domain.IntNonNeg())
		st.Rels.AddLE("0", lenSym)
	}
}

func kindFromTypeExpr(t ast.Expr) valueKind {
	switch x := t.(type) {
	case *ast.Ident:
		switch x.Name {
		case "float64", "float32":
			return valFloat
		case "int", "int64", "int32", "int16", "int8", "uint", "uint64", "uint32", "uint16", "uint8", "uintptr":
			return valInt
		case "bool":
			return valBool
		}
	case *ast.StarExpr:
		return valPtr
	case *ast.ArrayType:
		return valSlice
	}
	return valUnknown
}

func (a *funcAnalyzer) walkBlock(st *domain.State, block *ast.BlockStmt) *domain.State {
	if block == nil || !st.Reachable {
		return st
	}
	cur := st
	for _, stmt := range block.List {
		if !cur.Reachable {
			break
		}
		cur = a.walkStmt(cur, stmt)
	}
	return cur
}

func (a *funcAnalyzer) walkStmt(st *domain.State, stmt ast.Stmt) *domain.State {
	if stmt == nil || !st.Reachable {
		return st
	}
	switch s := stmt.(type) {
	case *ast.BlockStmt:
		return a.walkBlock(st, s)
	case *ast.DeclStmt:
		return a.walkDeclStmt(st, s)
	case *ast.AssignStmt:
		return a.walkAssignStmt(st, s)
	case *ast.IncDecStmt:
		return a.walkIncDecStmt(st, s)
	case *ast.ExprStmt:
		a.evalExpr(st, s.X)
		return st
	case *ast.IfStmt:
		return a.walkIfStmt(st, s)
	case *ast.SwitchStmt:
		return a.walkSwitchStmt(st, s)
	case *ast.ForStmt:
		return a.walkForStmt(st, s)
	case *ast.RangeStmt:
		return a.walkRangeStmt(st, s)
	case *ast.ReturnStmt:
		a.walkReturnStmt(st, s)
		return domain.UnreachableState()
	case *ast.BranchStmt:
		if s.Tok == token.BREAK || s.Tok == token.CONTINUE {
			return domain.UnreachableState()
		}
		return st
	default:
		return st
	}
}

func (a *funcAnalyzer) walkDeclStmt(st *domain.State, ds *ast.DeclStmt) *domain.State {
	gd, ok := ds.Decl.(*ast.GenDecl)
	if !ok || gd.Tok != token.VAR {
		return st
	}
	for _, spec := range gd.Specs {
		vs, ok := spec.(*ast.ValueSpec)
		if !ok {
			continue
		}
		declKind := kindFromTypeExpr(vs.Type)
		declIntType := intTypeFromTypeAST(vs.Type)
		for idx, name := range vs.Names {
			if name.Name == "_" {
				continue
			}
			if declIntType != domain.IntTypeUnknown {
				a.setVarIntType(name.Name, declIntType)
			}
			if idx < len(vs.Values) {
				val := a.evalExpr(st, vs.Values[idx])
				a.bindVar(st, name.Name, val)
				a.linearFacts = tryBindLinearAssignment(st, a.linearFacts, name.Name, vs.Values[idx])
			} else {
				a.linearFacts = killSMTVar(a.linearFacts, name.Name)
				switch declKind {
				case valFloat:
					st.SetFloat(name.Name, domain.FloatConst(0))
				case valInt:
					st.SetInt(name.Name, domain.IntConst(0))
					st.Rels.Assign(name.Name, "0")
				case valPtr:
					st.SetNull(name.Name, domain.NullNil)
				case valSlice:
					st.SetInt("len("+name.Name+")", domain.IntConst(0))
				}
			}
		}
	}
	return st
}

func (a *funcAnalyzer) walkAssignStmt(st *domain.State, as *ast.AssignStmt) *domain.State {
	switch as.Tok {
	case token.ASSIGN, token.DEFINE:
		vals := make([]evalResult, len(as.Rhs))
		for i, rhs := range as.Rhs {
			vals[i] = a.evalExpr(st, rhs)
		}
		for i, lhs := range as.Lhs {
			id, ok := lhs.(*ast.Ident)
			if !ok || id.Name == "_" {
				continue
			}
			if i < len(vals) {
				a.bindVar(st, id.Name, vals[i])
				if i < len(as.Rhs) {
					a.linearFacts = tryBindLinearAssignment(st, a.linearFacts, id.Name, as.Rhs[i])
				}
			} else {
				st.Rels.Kill(id.Name)
				a.linearFacts = killSMTVar(a.linearFacts, id.Name)
			}
		}
	case token.ADD_ASSIGN, token.SUB_ASSIGN, token.MUL_ASSIGN, token.QUO_ASSIGN:
		if len(as.Lhs) == 1 && len(as.Rhs) == 1 {
			if id, ok := as.Lhs[0].(*ast.Ident); ok && id.Name != "_" {
				a.linearFacts = killSMTVar(a.linearFacts, id.Name)
				binOp := compoundToBinary(as.Tok)
				synth := &ast.BinaryExpr{X: id, Op: binOp, Y: as.Rhs[0]}
				val := a.evalBinary(st, synth)
				// Preserve offset in RelGraph for i += c / i -= c.
				if val.kind == valInt {
					if lit, isLit := as.Rhs[0].(*ast.BasicLit); isLit && lit.Kind == token.INT {
						rv := a.evalBasicLit(lit)
						if binOp == token.ADD {
							st.Rels.AssignOffset(id.Name, id.Name, rv.i.Min)
						} else if binOp == token.SUB {
							st.Rels.AssignOffset(id.Name, id.Name, -rv.i.Min)
						} else {
							st.Rels.Kill(id.Name)
						}
						st.SetInt(id.Name, val.i)
						return st
					}
				}
				a.bindVar(st, id.Name, val)
			}
		}
	}
	return st
}

func compoundToBinary(tok token.Token) token.Token {
	switch tok {
	case token.ADD_ASSIGN:
		return token.ADD
	case token.SUB_ASSIGN:
		return token.SUB
	case token.MUL_ASSIGN:
		return token.MUL
	case token.QUO_ASSIGN:
		return token.QUO
	default:
		return token.ADD
	}
}

func (a *funcAnalyzer) walkIncDecStmt(st *domain.State, inc *ast.IncDecStmt) *domain.State {
	id, ok := inc.X.(*ast.Ident)
	if !ok {
		return st
	}
	a.checkIntIncDecOverflow(st, inc, id.Name)
	a.linearFacts = killSMTVar(a.linearFacts, id.Name)
	cur := st.GetInt(id.Name)
	if inc.Tok == token.INC {
		st.SetInt(id.Name, cur.Add(domain.IntConst(1)))
		st.Rels.AssignOffset(id.Name, id.Name, 1)
	} else {
		st.SetInt(id.Name, cur.Sub(domain.IntConst(1)))
		st.Rels.AssignOffset(id.Name, id.Name, -1)
	}
	return st
}

func (a *funcAnalyzer) bindVar(st *domain.State, name string, val evalResult) {
	switch val.kind {
	case valFloat:
		st.SetFloat(name, val.f)
	case valInt:
		st.SetInt(name, val.i)
		if val.intType != domain.IntTypeUnknown {
			a.setVarIntType(name, val.intType)
		}
	case valPtr:
		st.SetNull(name, val.n)
	case valSlice:
		lenSym := "len(" + name + ")"
		if !val.i.IsBottom() && val.i != (domain.IntInterval{}) {
			st.SetInt(lenSym, val.i.Meet(domain.IntNonNeg()))
		} else {
			st.SetInt(lenSym, domain.IntNonNeg())
		}
		st.Rels.AddLE("0", lenSym)
	}
	if val.sym != "" && val.sym != name {
		st.Rels.Assign(name, val.sym)
	} else if val.sym == "" {
		st.Rels.Kill(name)
	}
}

func (a *funcAnalyzer) walkIfStmt(st *domain.State, ifs *ast.IfStmt) *domain.State {
	cur := st.Clone()
	if ifs.Init != nil {
		cur = a.walkStmt(cur, ifs.Init)
		if !cur.Reachable {
			return cur
		}
	}
	// Evaluate condition for any safety checks inside the condition expression.
	a.evalExpr(cur, ifs.Cond)

	thenSt := a.refineGoCond(cur.Clone(), ifs.Cond, true)
	elseSt := a.refineGoCond(cur.Clone(), ifs.Cond, false)

	savedFacts := append([]smt.Constraint(nil), a.linearFacts...)
	thenOut := a.walkBlock(thenSt, ifs.Body)

	a.linearFacts = append([]smt.Constraint(nil), savedFacts...)
	var elseOut *domain.State
	if ifs.Else != nil {
		elseOut = a.walkStmt(elseSt, ifs.Else)
	} else {
		elseOut = elseSt
	}
	a.linearFacts = savedFacts
	return thenOut.Join(elseOut)
}

func (a *funcAnalyzer) walkSwitchStmt(st *domain.State, sw *ast.SwitchStmt) *domain.State {
	cur := st.Clone()
	if sw.Init != nil {
		cur = a.walkStmt(cur, sw.Init)
	}
	if sw.Tag != nil {
		a.evalExpr(cur, sw.Tag)
	}

	remaining := cur
	joined := domain.UnreachableState()
	hasDefault := false

	for _, clause := range sw.Body.List {
		cc, ok := clause.(*ast.CaseClause)
		if !ok {
			continue
		}
		if len(cc.List) == 0 {
			hasDefault = true
			out := a.walkStmts(remaining.Clone(), cc.Body)
			joined = joined.Join(out)
			remaining = domain.UnreachableState()
			continue
		}
		caseSt := domain.UnreachableState()
		nextRemaining := remaining.Clone()
		for _, expr := range cc.List {
			var cond ast.Expr = expr
			if sw.Tag != nil {
				cond = &ast.BinaryExpr{X: sw.Tag, Op: token.EQL, Y: expr}
			}
			branch := a.refineGoCond(nextRemaining.Clone(), cond, true)
			caseSt = caseSt.Join(branch)
			nextRemaining = a.refineGoCond(nextRemaining, cond, false)
		}
		out := a.walkStmts(caseSt, cc.Body)
		joined = joined.Join(out)
		remaining = nextRemaining
	}
	if !hasDefault {
		joined = joined.Join(remaining)
	}
	return joined
}

func (a *funcAnalyzer) walkStmts(st *domain.State, stmts []ast.Stmt) *domain.State {
	cur := st
	for _, s := range stmts {
		if !cur.Reachable {
			break
		}
		cur = a.walkStmt(cur, s)
	}
	return cur
}

func (a *funcAnalyzer) walkForStmt(st *domain.State, fs *ast.ForStmt) *domain.State {
	cur := st.Clone()
	if fs.Init != nil {
		cur = a.walkStmt(cur, fs.Init)
	}
	if !cur.Reachable {
		return cur
	}

	mutated := collectMutatedVars(fs.Body)
	if fs.Post != nil {
		for k := range collectMutatedVars(fs.Post) {
			mutated[k] = true
		}
	}
	for name := range mutated {
		a.linearFacts = killSMTVar(a.linearFacts, name)
	}

	// Fast path for canonical counted loops where no outer state is mutated
	// in the loop body and there is no break exiting early:
	//   for i := 0; i < len(s); i++
	//   for i := 0; i <= n; i++
	//   for i := n - 1; i >= 0; i--
	if fs.Cond != nil && fs.Post != nil && !hasLoopBreak(fs.Body) {
		if bodySt, exitSt, ok := a.tryCountedForLoop(cur, fs); ok {
			_ = a.walkBlock(bodySt, fs.Body)
			return exitSt
		}
	}

	// General loop: bounded fixed-point iteration with widening.
	loopSt := cur
	converged := false
	for iter := 0; iter < maxLoopWideningIters; iter++ {
		bodyEntry := loopSt.Clone()
		if fs.Cond != nil {
			bodyEntry = a.refineGoCond(bodyEntry, fs.Cond, true)
		}
		if !bodyEntry.Reachable {
			converged = true
			break
		}
		bodyExit := a.walkBlock(bodyEntry, fs.Body)
		if fs.Post != nil && bodyExit.Reachable {
			bodyExit = a.walkStmt(bodyExit, fs.Post)
		}
		next := loopSt.Widen(bodyExit)
		if statesApproxEqual(loopSt, next) {
			loopSt = next
			converged = true
			break
		}
		loopSt = next
	}
	if !converged {
		// Sound fallback: widen all loop-mutated variables to Top so we never
		// prove a false invariant from an unconverged loop.
		for name := range mutated {
			if _, ok := loopSt.Floats[name]; ok {
				loopSt.SetFloat(name, domain.FloatTop())
			}
			if _, ok := loopSt.Ints[name]; ok {
				loopSt.SetInt(name, domain.IntTop())
			}
			if _, ok := loopSt.Nulls[name]; ok {
				loopSt.SetNull(name, domain.NullMaybe)
			}
			loopSt.Rels.Kill(name)
		}
		bodyEntry := loopSt.Clone()
		if fs.Cond != nil {
			bodyEntry = a.refineGoCond(bodyEntry, fs.Cond, true)
		}
		if bodyEntry.Reachable {
			_ = a.walkBlock(bodyEntry, fs.Body)
		}
	}

	if fs.Cond != nil && !hasLoopBreak(fs.Body) {
		return a.refineGoCond(loopSt, fs.Cond, false)
	}
	return loopSt
}

func (a *funcAnalyzer) tryCountedForLoop(entry *domain.State, fs *ast.ForStmt) (bodySt, exitSt *domain.State, ok bool) {
	inc, isInc := fs.Post.(*ast.IncDecStmt)
	if !isInc {
		return nil, nil, false
	}
	varIdent, isId := inc.X.(*ast.Ident)
	if !isId {
		return nil, nil, false
	}
	varName := varIdent.Name

	// Only take the fast path if the loop body does not mutate the loop counter
	// or any outer tracked variable.
	bodyMut := collectMutatedVars(fs.Body)
	if bodyMut[varName] {
		return nil, nil, false
	}
	for name := range bodyMut {
		if _, ok := entry.Floats[name]; ok {
			return nil, nil, false
		}
		if _, ok := entry.Ints[name]; ok {
			return nil, nil, false
		}
		if _, ok := entry.Nulls[name]; ok {
			return nil, nil, false
		}
	}

	initVal := entry.GetInt(varName)

	widened := entry.Clone()
	if inc.Tok == token.INC {
		// Variable starts at initVal.Min and monotonically increases.
		widened.SetInt(varName, domain.IntRange(initVal.Min, math.MaxInt64))
		widened.Rels.Kill(varName)
		if initVal.Min >= 0 {
			widened.Rels.AddLE("0", varName)
		}
	} else {
		// Variable starts at initVal.Max and monotonically decreases.
		widened.SetInt(varName, domain.IntRange(math.MinInt64, initVal.Max))
		widened.Rels.Kill(varName)
	}

	bodySt = a.refineGoCond(widened.Clone(), fs.Cond, true)
	exitSt = a.refineGoCond(widened.Clone(), fs.Cond, false)
	return bodySt, exitSt, true
}

func (a *funcAnalyzer) walkRangeStmt(st *domain.State, rs *ast.RangeStmt) *domain.State {
	a.evalExpr(st, rs.X)
	baseSym := a.exprSym(rs.X)
	lenSym := "len(" + baseSym + ")"

	mutated := collectMutatedVars(rs.Body)
	for name := range mutated {
		a.linearFacts = killSMTVar(a.linearFacts, name)
	}

	loopSt := st.Clone()
	converged := false
	for iter := 0; iter < maxLoopWideningIters; iter++ {
		bodySt := loopSt.Clone()
		if rs.Key != nil {
			if id, ok := rs.Key.(*ast.Ident); ok && id.Name != "_" {
				// Inside `for i := range s`, Go guarantees 0 <= i < len(s).
				bodySt.SetInt(id.Name, domain.IntNonNeg())
				bodySt.Rels.Kill(id.Name)
				bodySt.Rels.AddLE("0", id.Name)
				if baseSym != "" {
					bodySt.Rels.AddLT(id.Name, lenSym)
					bodySt.Rels.AddLT("0", lenSym)
				}
			}
		}
		if rs.Value != nil {
			if id, ok := rs.Value.(*ast.Ident); ok && id.Name != "_" {
				k := a.kindOfExpr(id)
				a.seedVar(bodySt, id.Name, k)
			}
		}

		bodyOut := a.walkBlock(bodySt, rs.Body)
		next := loopSt.Widen(bodyOut)
		if statesApproxEqual(loopSt, next) {
			loopSt = next
			converged = true
			break
		}
		loopSt = next
	}
	if !converged {
		for name := range mutated {
			if _, ok := loopSt.Floats[name]; ok {
				loopSt.SetFloat(name, domain.FloatTop())
			}
			if _, ok := loopSt.Ints[name]; ok {
				loopSt.SetInt(name, domain.IntTop())
			}
			if _, ok := loopSt.Nulls[name]; ok {
				loopSt.SetNull(name, domain.NullMaybe)
			}
			loopSt.Rels.Kill(name)
		}
	}
	return loopSt
}

func collectMutatedVars(node ast.Node) map[string]bool {
	out := make(map[string]bool)
	if node == nil {
		return out
	}
	ast.Inspect(node, func(n ast.Node) bool {
		switch s := n.(type) {
		case *ast.AssignStmt:
			for _, lhs := range s.Lhs {
				if id, ok := lhs.(*ast.Ident); ok && id.Name != "_" {
					out[id.Name] = true
				}
			}
		case *ast.IncDecStmt:
			if id, ok := s.X.(*ast.Ident); ok && id.Name != "_" {
				out[id.Name] = true
			}
		}
		return true
	})
	return out
}

func hasLoopBreak(body *ast.BlockStmt) bool {
	if body == nil {
		return false
	}
	found := false
	ast.Inspect(body, func(n ast.Node) bool {
		if found {
			return false
		}
		switch x := n.(type) {
		case *ast.ForStmt, *ast.RangeStmt, *ast.SwitchStmt, *ast.TypeSwitchStmt, *ast.SelectStmt:
			// Unlabeled break inside a nested loop/switch/select targets that inner construct.
			return false
		case *ast.BranchStmt:
			if x.Tok == token.BREAK {
				found = true
				return false
			}
		}
		return true
	})
	return found
}

func statesApproxEqual(a, b *domain.State) bool {
	if a.Reachable != b.Reachable {
		return false
	}
	if !a.Reachable {
		return true
	}
	if len(a.Floats) != len(b.Floats) || len(a.Ints) != len(b.Ints) || len(a.Nulls) != len(b.Nulls) {
		return false
	}
	for k, va := range a.Floats {
		if vb, ok := b.Floats[k]; !ok || va != vb {
			return false
		}
	}
	for k, va := range a.Ints {
		if vb, ok := b.Ints[k]; !ok || va != vb {
			return false
		}
	}
	for k, va := range a.Nulls {
		if vb, ok := b.Nulls[k]; !ok || va != vb {
			return false
		}
	}
	return true
}

func (a *funcAnalyzer) walkReturnStmt(st *domain.State, ret *ast.ReturnStmt) {
	if !st.Reachable {
		return
	}
	retSt := st.Clone()
	retFacts := append([]smt.Constraint(nil), a.linearFacts...)

	if len(ret.Results) > 0 {
		for idx, expr := range ret.Results {
			val := a.evalExpr(retSt, expr)
			if a.fc.NoNaN && val.kind == valFloat {
				a.checks++
				if !val.f.IsFinite() {
					w := a.synthesizeExprWitness(retSt, expr)
					if w == "" {
						if nw, ok := val.f.PickNonFiniteWitness(); ok {
							w = fmt.Sprintf("%s = %s", exprText(expr), nw)
						}
					}
					a.addFinding(ret.Pos(), "no_nan", fmt.Sprintf("return value %s may be NaN or Inf (%s)", exprText(expr), val.f), w)
				}
			}
			// Bind canonical "result" (and named return if present).
			if idx == 0 {
				a.bindVar(retSt, "result", val)
				retFacts = tryBindLinearAssignment(retSt, retFacts, "result", expr)
			}
			if idx < len(a.resultNames) && a.resultNames[idx] != "" && a.resultNames[idx] != "result" {
				a.bindVar(retSt, a.resultNames[idx], val)
				retFacts = tryBindLinearAssignment(retSt, retFacts, a.resultNames[idx], expr)
			}
		}
	} else if len(a.resultNames) > 0 {
		// Naked return: alias first named return to "result".
		first := a.resultNames[0]
		if first != "result" {
			if f, ok := retSt.Floats[first]; ok {
				retSt.SetFloat("result", f)
			}
			if iv, ok := retSt.Ints[first]; ok {
				retSt.SetInt("result", iv)
			}
			if nv, ok := retSt.Nulls[first]; ok {
				retSt.SetNull("result", nv)
			}
			retSt.Rels.Assign("result", first)
		}
	}

	a.checkPostconditionsWithFacts(ret.Pos(), retSt, retFacts)
}

func (a *funcAnalyzer) checkPostconditions(pos token.Pos, retSt *domain.State) {
	a.checkPostconditionsWithFacts(pos, retSt, a.linearFacts)
}

func (a *funcAnalyzer) checkPostconditionsWithFacts(pos token.Pos, retSt *domain.State, facts []smt.Constraint) {
	for _, ens := range a.fc.Ensures {
		a.checks++
		if ok, reason, w := checkContractWithSMT(retSt, facts, ens.Expr); !ok {
			a.addFinding(pos, "ensures", fmt.Sprintf("postcondition %s not proved: %s", ens.Expr, reason), w)
		}
	}
}

// refineGoCond refines st assuming the Go boolean expression cond evaluates to truth.
func (a *funcAnalyzer) refineGoCond(st *domain.State, cond ast.Expr, truth bool) *domain.State {
	if !st.Reachable || cond == nil {
		return st
	}
	switch c := cond.(type) {
	case *ast.ParenExpr:
		return a.refineGoCond(st, c.X, truth)
	case *ast.UnaryExpr:
		if c.Op == token.NOT {
			return a.refineGoCond(st, c.X, !truth)
		}
	case *ast.CallExpr:
		return a.refineGoCallCond(st, c, truth)
	case *ast.BinaryExpr:
		switch c.Op {
		case token.LAND:
			if truth {
				s1 := a.refineGoCond(st, c.X, true)
				return a.refineGoCond(s1, c.Y, true)
			}
			// !(A && B) == (!A) || (!B)
			s1 := a.refineGoCond(st.Clone(), c.X, false)
			s2 := a.refineGoCond(st.Clone(), c.Y, false)
			return s1.Join(s2)
		case token.LOR:
			if !truth {
				s1 := a.refineGoCond(st, c.X, false)
				return a.refineGoCond(s1, c.Y, false)
			}
			// (A || B)
			s1 := a.refineGoCond(st.Clone(), c.X, true)
			s2 := a.refineGoCond(st.Clone(), c.Y, true)
			return s1.Join(s2)
		case token.LSS, token.LEQ, token.GTR, token.GEQ, token.EQL, token.NEQ:
			return a.refineGoComparison(st, c.Op, c.X, c.Y, truth)
		}
	}
	return st
}

func (a *funcAnalyzer) refineGoCallCond(st *domain.State, call *ast.CallExpr, truth bool) *domain.State {
	sel, ok := call.Fun.(*ast.SelectorExpr)
	if !ok {
		return st
	}
	pkg, ok := sel.X.(*ast.Ident)
	if !ok || pkg.Name != "math" || len(call.Args) == 0 {
		return st
	}
	sym := a.exprSym(call.Args[0])
	if sym == "" {
		return st
	}
	switch sel.Sel.Name {
	case "IsNaN":
		f := st.GetFloat(sym)
		if truth {
			st.SetFloat(sym, f.Meet(domain.FloatNaN()))
		} else {
			f.MayNaN = false
			st.SetFloat(sym, f)
		}
	case "IsInf":
		f := st.GetFloat(sym)
		sign := 0
		if len(call.Args) == 2 {
			sv := a.evalExpr(st, call.Args[1])
			if sv.kind == valInt && sv.i.Min == sv.i.Max {
				sign = int(sv.i.Min)
			}
		}
		if !truth {
			if sign >= 0 {
				f.MayPosInf = false
			}
			if sign <= 0 {
				f.MayNegInf = false
			}
			st.SetFloat(sym, f)
		} else {
			infOnly := domain.FloatInterval{Empty: true, MayPosInf: sign >= 0, MayNegInf: sign <= 0}
			st.SetFloat(sym, f.Meet(infOnly))
		}
	}
	return st
}

func (a *funcAnalyzer) refineGoComparison(st *domain.State, op token.Token, lhs, rhs ast.Expr, truth bool) *domain.State {
	// Pointer nil comparisons: p == nil / p != nil.
	if isNilIdent(rhs) {
		if sym := a.exprSym(lhs); sym != "" {
			wantNil := (op == token.EQL && truth) || (op == token.NEQ && !truth)
			if wantNil {
				st.SetNull(sym, st.GetNull(sym).Meet(domain.NullNil))
			} else {
				st.SetNull(sym, st.GetNull(sym).Meet(domain.NullNonNil))
			}
		}
		return st
	}
	if isNilIdent(lhs) {
		return a.refineGoComparison(st, op, rhs, lhs, truth)
	}

	lv := a.evalExpr(st, lhs)
	rv := a.evalExpr(st, rhs)
	lSym := lv.sym
	rSym := rv.sym

	// Integer comparison refinement (only when neither operand is a float).
	if lv.kind != valFloat && rv.kind != valFloat && (lv.kind == valInt || rv.kind == valInt) {
		effOp := op
		if !truth {
			effOp = invertGoCmp(op)
		}
		if lSym != "" && rSym != "" {
			ok := true
			switch effOp {
			case token.LSS:
				ok = st.Rels.AddLT(lSym, rSym)
			case token.LEQ:
				ok = st.Rels.AddLE(lSym, rSym)
			case token.GTR:
				ok = st.Rels.AddLT(rSym, lSym)
			case token.GEQ:
				ok = st.Rels.AddLE(rSym, lSym)
			case token.EQL:
				ok = st.Rels.AddEQ(lSym, rSym)
			}
			if !ok {
				st.MarkUnreachable()
				return st
			}
		}
		var nl, nr domain.IntInterval
		switch effOp {
		case token.LSS:
			nl, nr = domain.RefineIntLT(lv.i, rv.i)
		case token.LEQ:
			nl, nr = domain.RefineIntLE(lv.i, rv.i)
		case token.GTR:
			nr, nl = domain.RefineIntLT(rv.i, lv.i)
		case token.GEQ:
			nr, nl = domain.RefineIntLE(rv.i, lv.i)
		case token.EQL:
			m := lv.i.Meet(rv.i)
			nl, nr = m, m
		case token.NEQ:
			nl, nr = lv.i, rv.i
			if rv.i.Min == 0 && rv.i.Max == 0 {
				nl.ExclZero = true
				if nl.Min == 0 && nl.Max == 0 {
					nl = domain.IntBottom()
				}
			}
			if lv.i.Min == 0 && lv.i.Max == 0 {
				nr.ExclZero = true
				if nr.Min == 0 && nr.Max == 0 {
					nr = domain.IntBottom()
				}
			}
		}
		if isAssignableSym(lhs) && lSym != "" {
			st.SetInt(lSym, nl)
		}
		if isAssignableSym(rhs) && rSym != "" {
			st.SetInt(rSym, nr)
		}
		return st
	}

	// IEEE-754 Float comparison refinement!
	// Critical soundness rule:
	//   - If `x < y` is TRUE, neither x nor y can be NaN.
	//   - If `x < y` is FALSE, x or y MAY STILL BE NaN! We can only assume x >= y
	//     when neither operand may be NaN!
	lf := lv.asFloat()
	rf := rv.asFloat()

	if truth {
		switch op {
		case token.LSS:
			nl, nr := domain.RefineFloatLT(lf, rf)
			if nl.IsBottom() || nr.IsBottom() {
				st.MarkUnreachable()
				return st
			}
			if isAssignableSym(lhs) && lSym != "" {
				st.SetFloat(lSym, nl)
			}
			if isAssignableSym(rhs) && rSym != "" {
				st.SetFloat(rSym, nr)
			}
			if lSym != "" && rSym != "" && !st.Rels.AddLT(lSym, rSym) {
				st.MarkUnreachable()
			}
		case token.LEQ:
			nl, nr := domain.RefineFloatLE(lf, rf)
			if nl.IsBottom() || nr.IsBottom() {
				st.MarkUnreachable()
				return st
			}
			if isAssignableSym(lhs) && lSym != "" {
				st.SetFloat(lSym, nl)
			}
			if isAssignableSym(rhs) && rSym != "" {
				st.SetFloat(rSym, nr)
			}
			if lSym != "" && rSym != "" && !st.Rels.AddLE(lSym, rSym) {
				st.MarkUnreachable()
			}
		case token.GTR:
			nr, nl := domain.RefineFloatLT(rf, lf)
			if nl.IsBottom() || nr.IsBottom() {
				st.MarkUnreachable()
				return st
			}
			if isAssignableSym(lhs) && lSym != "" {
				st.SetFloat(lSym, nl)
			}
			if isAssignableSym(rhs) && rSym != "" {
				st.SetFloat(rSym, nr)
			}
			if lSym != "" && rSym != "" && !st.Rels.AddLT(rSym, lSym) {
				st.MarkUnreachable()
			}
		case token.GEQ:
			nr, nl := domain.RefineFloatLE(rf, lf)
			if nl.IsBottom() || nr.IsBottom() {
				st.MarkUnreachable()
				return st
			}
			if isAssignableSym(lhs) && lSym != "" {
				st.SetFloat(lSym, nl)
			}
			if isAssignableSym(rhs) && rSym != "" {
				st.SetFloat(rSym, nr)
			}
			if lSym != "" && rSym != "" && !st.Rels.AddLE(rSym, lSym) {
				st.MarkUnreachable()
			}
		case token.EQL:
			lf.MayNaN = false
			rf.MayNaN = false
			m := lf.Meet(rf)
			if m.IsBottom() {
				st.MarkUnreachable()
				return st
			}
			if isAssignableSym(lhs) && lSym != "" {
				st.SetFloat(lSym, m)
			}
			if isAssignableSym(rhs) && rSym != "" {
				st.SetFloat(rSym, m)
			}
			if lSym != "" && rSym != "" && !st.Rels.AddEQ(lSym, rSym) {
				st.MarkUnreachable()
			}
		case token.NEQ:
			// x != x is true iff x is NaN.
			if lSym != "" && lSym == rSym {
				st.SetFloat(lSym, lf.Meet(domain.FloatNaN()))
				return st
			}
			if !rf.Empty && rf.Min == 0 && rf.Max == 0 && rf.IsFinite() && isAssignableSym(lhs) && lSym != "" {
				lf.ExclZero = true
				if !lf.Empty && lf.Min == 0 && lf.Max == 0 {
					lf.Empty = true
				}
				st.SetFloat(lSym, lf)
			}
			if !lf.Empty && lf.Min == 0 && lf.Max == 0 && lf.IsFinite() && isAssignableSym(rhs) && rSym != "" {
				rf.ExclZero = true
				if !rf.Empty && rf.Min == 0 && rf.Max == 0 {
					rf.Empty = true
				}
				st.SetFloat(rSym, rf)
			}
		}
		return st
	}

	// truth == false:
	switch op {
	case token.NEQ:
		// !(x != y) means x == y (non-NaN).
		return a.refineGoComparison(st, token.EQL, lhs, rhs, true)
	case token.EQL:
		// !(x == y) means x != y (may still be NaN, or non-zero if comparing to 0).
		return a.refineGoComparison(st, token.NEQ, lhs, rhs, true)
	default:
		// !(x < y) etc.: only invert to x >= y if neither side may be NaN!
		if !lf.MayNaN && !rf.MayNaN {
			return a.refineGoComparison(st, invertGoCmp(op), lhs, rhs, true)
		}
		// Otherwise NaN may still flow through the false branch!
		return st
	}
}

func invertGoCmp(op token.Token) token.Token {
	switch op {
	case token.LSS:
		return token.GEQ
	case token.LEQ:
		return token.GTR
	case token.GTR:
		return token.LEQ
	case token.GEQ:
		return token.LSS
	case token.EQL:
		return token.NEQ
	case token.NEQ:
		return token.EQL
	default:
		return op
	}
}

func isNilIdent(e ast.Expr) bool {
	id, ok := e.(*ast.Ident)
	return ok && id.Name == "nil"
}

func isAssignableSym(e ast.Expr) bool {
	switch e.(type) {
	case *ast.Ident, *ast.SelectorExpr:
		return true
	case *ast.CallExpr:
		// Allow len(s) to be refined in st.Ints["len(s)"].
		if call, ok := e.(*ast.CallExpr); ok {
			if id, ok := call.Fun.(*ast.Ident); ok && id.Name == "len" {
				return true
			}
		}
	}
	return false
}
