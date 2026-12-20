// SPDX-License-Identifier: Apache-2.0

package prover

import (
	"fmt"
	"go/ast"
	"go/token"
	"math"

	"github.com/NullPunktsystems/syubil/pkg/domain"
)

const (
	// maxLoopUnrollIters is the bounded symbolic unrolling depth (2-4 iterations)
	// used to catch concrete early-iteration bugs (i == 0, s[i-1], x/i, Sqrt)
	// and exact small-constant loops before falling back to widening.
	maxLoopUnrollIters = 4
	// maxRangeUnrollIters unrolls iter=0 and iter=1 for `for i := range s`.
	maxRangeUnrollIters = 2
)

// tryUnrollForLoop performs bounded symbolic unrolling (up to 4 iterations) on
// counted `for i := a; cond; post` loops.
//
// Returns (exitState, exactDone):
//   - exactDone == true means the loop provably terminated within <= 4 iterations
//     and exitState is the exact post-loop state (no widening needed).
//   - exactDone == false means the loop may run more than 4 iterations; all
//     findings from iterations 0..3 (and any off-by-one `i <= len(s)` boundary)
//     have been recorded with concrete iteration counterexamples, and the caller
//     should proceed with sound widening for the remaining iterations.
func (a *funcAnalyzer) tryUnrollForLoop(entry *domain.State, fs *ast.ForStmt) (*domain.State, bool) {
	if fs.Cond == nil || fs.Post == nil || hasLoopBreak(fs.Body) {
		return nil, false
	}
	counterVar, ok := extractLoopCounterVar(fs.Post)
	if !ok {
		return nil, false
	}
	initIV := entry.GetInt(counterVar)
	if initIV.IsBottom() || initIV.Min != initIV.Max {
		return nil, false
	}

	cur := entry.Clone()
	prevHint := a.loopIterHint
	defer func() { a.loopIterHint = prevHint }()

	for iter := 0; iter < maxLoopUnrollIters; iter++ {
		condTrue := a.refineGoCond(cur.Clone(), fs.Cond, true)
		if !condTrue.Reachable {
			// Exact termination within bounded unroll!
			exitSt := a.refineGoCond(cur.Clone(), fs.Cond, false)
			return exitSt, true
		}

		curCounter := condTrue.GetInt(counterVar)
		if curCounter.Min == curCounter.Max {
			a.loopIterHint = fmt.Sprintf("iter=%d, %s=%d", iter, counterVar, curCounter.Min)
		} else {
			a.loopIterHint = fmt.Sprintf("iter=%d, %s=%s", iter, counterVar, curCounter)
		}

		bodyOut := a.walkBlock(condTrue, fs.Body)
		if !bodyOut.Reachable {
			exitSt := a.refineGoCond(cur.Clone(), fs.Cond, false)
			return exitSt, true
		}
		cur = a.walkStmt(bodyOut, fs.Post)
		if !cur.Reachable {
			return cur, true
		}
	}

	// Probe inclusive upper-bound off-by-one: `for i := a; i <= len(s); i++`.
	if sliceSym, ok := extractInclusiveLenBound(fs.Cond, counterVar); ok {
		boundSt := entry.Clone()
		lenSym := "len(" + sliceSym + ")"
		boundSt.SetInt(counterVar, domain.IntNonNeg())
		boundSt.Rels.Kill(counterVar)
		boundSt.Rels.AddLE("0", counterVar)
		boundSt.Rels.Assign(counterVar, lenSym)
		a.loopIterHint = fmt.Sprintf("boundary iter, %s=%s", counterVar, lenSym)
		_ = a.walkBlock(boundSt, fs.Body)
	}

	return nil, false
}

// unrollRangeLoop probes the first 2 concrete iterations (i=0, i=1) of
// `for i := range s` with concrete iteration counterexamples so bugs like
// `s[i-1]`, `x / float64(i)`, or `math.Sqrt(float64(i-1))` at `i == 0` are
// caught with exact witnesses before the sound widened pass runs.
func (a *funcAnalyzer) unrollRangeLoop(entry *domain.State, rs *ast.RangeStmt, baseSym, lenSym string) {
	keyName := ""
	if rs.Key != nil {
		if id, ok := rs.Key.(*ast.Ident); ok && id.Name != "_" {
			keyName = id.Name
		}
	}
	if keyName == "" {
		return
	}

	prevHint := a.loopIterHint
	defer func() { a.loopIterHint = prevHint }()

	cur := entry.Clone()
	for iter := 0; iter < maxRangeUnrollIters; iter++ {
		iterSt := cur.Clone()
		iterSt.SetInt(keyName, domain.IntConst(int64(iter)))
		iterSt.Rels.Kill(keyName)
		iterSt.Rels.AddLE("0", keyName)
		if baseSym != "" {
			iterSt.Rels.AddLT(keyName, lenSym)
			minLen := int64(iter + 1)
			curLen := iterSt.GetInt(lenSym)
			iterSt.SetInt(lenSym, curLen.Meet(domain.IntRange(minLen, curLen.Max)))
		}
		if rs.Value != nil {
			if id, ok := rs.Value.(*ast.Ident); ok && id.Name != "_" {
				a.seedVar(iterSt, id.Name, a.kindOfExpr(id))
			}
		}

		a.loopIterHint = fmt.Sprintf("iter=%d, %s=%d", iter, keyName, iter)
		next := a.walkBlock(iterSt, rs.Body)
		if !next.Reachable {
			break
		}
		cur = next
	}
}

func extractLoopCounterVar(post ast.Stmt) (string, bool) {
	switch p := post.(type) {
	case *ast.IncDecStmt:
		if id, ok := p.X.(*ast.Ident); ok {
			return id.Name, true
		}
	case *ast.AssignStmt:
		if (p.Tok == token.ADD_ASSIGN || p.Tok == token.SUB_ASSIGN) && len(p.Lhs) == 1 {
			if id, ok := p.Lhs[0].(*ast.Ident); ok {
				return id.Name, true
			}
		}
	}
	return "", false
}

// extractInclusiveLenBound matches `counterVar <= len(s)` and returns `s`.
func extractInclusiveLenBound(cond ast.Expr, counterVar string) (string, bool) {
	bin, ok := cond.(*ast.BinaryExpr)
	if !ok || bin.Op != token.LEQ {
		return "", false
	}
	lhs, ok := bin.X.(*ast.Ident)
	if !ok || lhs.Name != counterVar {
		return "", false
	}
	call, ok := bin.Y.(*ast.CallExpr)
	if !ok || len(call.Args) != 1 {
		return "", false
	}
	fn, ok := call.Fun.(*ast.Ident)
	if !ok || fn.Name != "len" {
		return "", false
	}
	arg, ok := call.Args[0].(*ast.Ident)
	if !ok {
		return "", false
	}
	return arg.Name, true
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
		widened.SetInt(varName, domain.IntRange(initVal.Min, math.MaxInt64))
		widened.Rels.Kill(varName)
		if initVal.Min >= 0 {
			widened.Rels.AddLE("0", varName)
		}
	} else {
		widened.SetInt(varName, domain.IntRange(math.MinInt64, initVal.Max))
		widened.Rels.Kill(varName)
	}

	bodySt = a.refineGoCond(widened.Clone(), fs.Cond, true)
	exitSt = a.refineGoCond(widened.Clone(), fs.Cond, false)
	return bodySt, exitSt, true
}
