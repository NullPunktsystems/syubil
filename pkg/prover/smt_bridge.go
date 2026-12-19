package prover

import (
	"fmt"
	"go/ast"
	"go/token"
	"math"
	"strconv"
	"strings"

	"github.com/NullPunktsystems/syubil/pkg/contract"
	"github.com/NullPunktsystems/syubil/pkg/domain"
	"github.com/NullPunktsystems/syubil/pkg/smt"
)

// linForm represents a linear expression: sum(coeffs[v] * v) + constant.
type linForm struct {
	coeffs map[string]smt.Rat
	c      smt.Rat
}

func newLinFormConst(v float64) linForm {
	return linForm{coeffs: make(map[string]smt.Rat), c: smt.RatFloat(v)}
}

func newLinFormInt(v int64) linForm {
	return linForm{coeffs: make(map[string]smt.Rat), c: smt.RatInt(v)}
}

func newLinFormVar(name string) linForm {
	return linForm{coeffs: map[string]smt.Rat{name: smt.RatInt(1)}, c: smt.RatInt(0)}
}

func (a linForm) add(b linForm) linForm {
	out := linForm{coeffs: make(map[string]smt.Rat, len(a.coeffs)+len(b.coeffs)), c: a.c.Add(b.c)}
	for k, v := range a.coeffs {
		out.coeffs[k] = v
	}
	for k, v := range b.coeffs {
		if cur, ok := out.coeffs[k]; ok {
			sum := cur.Add(v)
			if sum.IsZero() {
				delete(out.coeffs, k)
			} else {
				out.coeffs[k] = sum
			}
		} else if !v.IsZero() {
			out.coeffs[k] = v
		}
	}
	return out
}

func (a linForm) sub(b linForm) linForm {
	return a.add(b.scale(smt.RatInt(-1)))
}

func (a linForm) scale(k smt.Rat) linForm {
	out := linForm{coeffs: make(map[string]smt.Rat, len(a.coeffs)), c: a.c.Mul(k)}
	if k.IsZero() {
		return out
	}
	for name, v := range a.coeffs {
		p := v.Mul(k)
		if !p.IsZero() {
			out.coeffs[name] = p
		}
	}
	return out
}

func (a linForm) isConst() bool {
	return len(a.coeffs) == 0
}

func (a linForm) toConstraint(op smt.Op) (smt.Constraint, bool) {
	if len(a.coeffs) == 0 {
		return smt.Constraint{}, false
	}
	terms := make([]smt.LinTerm, 0, len(a.coeffs))
	for name, coeff := range a.coeffs {
		terms = append(terms, smt.LinTerm{Var: name, Coeff: coeff})
	}
	// sum(coeffs * v) + c <op> 0  ==>  sum(coeffs * v) <op> -c
	return smt.Constraint{
		Terms: terms,
		Op:    op,
		RHS:   a.c.Neg(),
	}, true
}

// linearizeContractExpr converts a linear arithmetic contract.Expr into linForm.
func linearizeContractExpr(e contract.Expr) (linForm, bool) {
	switch x := e.(type) {
	case *contract.NumberExpr:
		if x.IsInt {
			return newLinFormInt(x.IntVal), true
		}
		if math.IsNaN(x.FloatVal) || math.IsInf(x.FloatVal, 0) {
			return linForm{}, false
		}
		return newLinFormConst(x.FloatVal), true
	case *contract.IdentExpr:
		return newLinFormVar(x.Name), true
	case *contract.SelectorExpr:
		return newLinFormVar(x.String()), true
	case *contract.CallExpr:
		if x.Name == "len" && len(x.Args) == 1 {
			if sym := symNameOfContract(x); sym != "" {
				return newLinFormVar(sym), true
			}
		}
		return linForm{}, false
	case *contract.UnaryExpr:
		inner, ok := linearizeContractExpr(x.X)
		if !ok {
			return linForm{}, false
		}
		if x.Op == contract.TokMinus {
			return inner.scale(smt.RatInt(-1)), true
		}
		return inner, true
	case *contract.BinaryExpr:
		l, ok1 := linearizeContractExpr(x.Left)
		r, ok2 := linearizeContractExpr(x.Right)
		if !ok1 || !ok2 {
			return linForm{}, false
		}
		switch x.Op {
		case contract.TokPlus:
			return l.add(r), true
		case contract.TokMinus:
			return l.sub(r), true
		case contract.TokStar:
			if l.isConst() {
				return r.scale(l.c), true
			}
			if r.isConst() {
				return l.scale(r.c), true
			}
		case contract.TokSlash:
			if r.isConst() && !r.c.IsZero() {
				inv := smt.RatInt(1).Div(r.c)
				return l.scale(inv), true
			}
		}
	}
	return linForm{}, false
}

// linearizeGoExpr converts a linear Go AST expression into linForm.
func linearizeGoExpr(e ast.Expr) (linForm, bool) {
	switch x := e.(type) {
	case *ast.ParenExpr:
		return linearizeGoExpr(x.X)
	case *ast.BasicLit:
		clean := strings.ReplaceAll(x.Value, "_", "")
		if x.Kind == token.INT {
			if v, err := strconv.ParseInt(clean, 0, 64); err == nil {
				return newLinFormInt(v), true
			}
		}
		if x.Kind == token.FLOAT {
			if v, err := strconv.ParseFloat(clean, 64); err == nil && !math.IsNaN(v) && !math.IsInf(v, 0) {
				return newLinFormConst(v), true
			}
		}
		return linForm{}, false
	case *ast.Ident:
		if x.Name == "nil" || x.Name == "true" || x.Name == "false" {
			return linForm{}, false
		}
		return newLinFormVar(x.Name), true
	case *ast.SelectorExpr:
		if base, ok := x.X.(*ast.Ident); ok {
			return newLinFormVar(base.Name + "." + x.Sel.Name), true
		}
		return linForm{}, false
	case *ast.CallExpr:
		if id, ok := x.Fun.(*ast.Ident); ok {
			if id.Name == "len" && len(x.Args) == 1 {
				if argId, ok := x.Args[0].(*ast.Ident); ok {
					return newLinFormVar("len(" + argId.Name + ")"), true
				}
			}
			if (id.Name == "float64" || id.Name == "int" || id.Name == "int64") && len(x.Args) == 1 {
				return linearizeGoExpr(x.Args[0])
			}
		}
		return linForm{}, false
	case *ast.UnaryExpr:
		inner, ok := linearizeGoExpr(x.X)
		if !ok {
			return linForm{}, false
		}
		if x.Op == token.SUB {
			return inner.scale(smt.RatInt(-1)), true
		}
		if x.Op == token.ADD {
			return inner, true
		}
		return linForm{}, false
	case *ast.BinaryExpr:
		l, ok1 := linearizeGoExpr(x.X)
		r, ok2 := linearizeGoExpr(x.Y)
		if !ok1 || !ok2 {
			return linForm{}, false
		}
		switch x.Op {
		case token.ADD:
			return l.add(r), true
		case token.SUB:
			return l.sub(r), true
		case token.MUL:
			if l.isConst() {
				return r.scale(l.c), true
			}
			if r.isConst() {
				return l.scale(r.c), true
			}
		case token.QUO:
			if r.isConst() && !r.c.IsZero() {
				inv := smt.RatInt(1).Div(r.c)
				return l.scale(inv), true
			}
		}
	}
	return linForm{}, false
}

func contractOpToSMT(op contract.TokenKind) (smt.Op, bool) {
	switch op {
	case contract.TokLE:
		return smt.OpLE, true
	case contract.TokLT:
		return smt.OpLT, true
	case contract.TokGE:
		return smt.OpGE, true
	case contract.TokGT:
		return smt.OpGT, true
	case contract.TokEQ:
		return smt.OpEQ, true
	default:
		return smt.OpLE, false
	}
}

func goOpToSMT(op token.Token) (smt.Op, bool) {
	switch op {
	case token.LEQ:
		return smt.OpLE, true
	case token.LSS:
		return smt.OpLT, true
	case token.GEQ:
		return smt.OpGE, true
	case token.GTR:
		return smt.OpGT, true
	case token.EQL:
		return smt.OpEQ, true
	default:
		return smt.OpLE, false
	}
}

// extractContractLinearConstraints extracts all linear constraints from a
// conjunctive contract.Expr (e.g., requires clauses).
func extractContractLinearConstraints(e contract.Expr) []smt.Constraint {
	if e == nil {
		return nil
	}
	switch x := e.(type) {
	case *contract.BinaryExpr:
		if x.Op == contract.TokAnd {
			out := extractContractLinearConstraints(x.Left)
			out = append(out, extractContractLinearConstraints(x.Right)...)
			return out
		}
		op, ok := contractOpToSMT(x.Op)
		if !ok {
			return nil
		}
		l, ok1 := linearizeContractExpr(x.Left)
		r, ok2 := linearizeContractExpr(x.Right)
		if !ok1 || !ok2 {
			return nil
		}
		if c, ok := l.sub(r).toConstraint(op); ok {
			return []smt.Constraint{c}
		}
	}
	return nil
}

// buildSMTSolver populates a fresh Dual-Simplex / Octagon SMT solver from
// abstract domain intervals and accumulated linear facts.
func buildSMTSolver(st *domain.State, facts []smt.Constraint) *smt.Solver {
	s := smt.NewSolver()
	const boundCap = 1e15

	for name, f := range st.Floats {
		if f.Empty {
			continue
		}
		if !f.MayNegInf && f.Min > -boundCap {
			s.Assert(smt.GE(f.Min, smt.T(1, name)))
		}
		if !f.MayPosInf && f.Max < boundCap {
			s.Assert(smt.LE(f.Max, smt.T(1, name)))
		}
	}
	for name, iv := range st.Ints {
		if iv.IsBottom() {
			continue
		}
		if iv.Min > math.MinInt64/2 {
			s.Assert(smt.Constraint{
				Terms: []smt.LinTerm{smt.TI(1, name)},
				Op:    smt.OpGE,
				RHS:   smt.RatInt(iv.Min),
			})
		}
		if iv.Max < math.MaxInt64/2 {
			s.Assert(smt.Constraint{
				Terms: []smt.LinTerm{smt.TI(1, name)},
				Op:    smt.OpLE,
				RHS:   smt.RatInt(iv.Max),
			})
		}
	}
	for _, c := range facts {
		s.Assert(c)
	}
	return s
}

// trySMTProve attempts to discharge a contract comparison using pkg/smt.
// Returns (handled, proved, reason, counterexample).
func trySMTProve(st *domain.State, facts []smt.Constraint, op contract.TokenKind, left, right contract.Expr) (handled bool, proved bool, reason string, witness string) {
	smtOp, ok := contractOpToSMT(op)
	if !ok {
		return false, false, "", ""
	}
	// Ensure neither side may be NaN when dealing with floats.
	lf := evalContractFloat(st, left)
	rf := evalContractFloat(st, right)
	_, lIsInt := evalContractInt(st, left)
	_, rIsInt := evalContractInt(st, right)
	if !(lIsInt && rIsInt) && (lf.MayNaN || rf.MayNaN) {
		return false, false, "", ""
	}

	lLin, ok1 := linearizeContractExpr(left)
	rLin, ok2 := linearizeContractExpr(right)
	if !ok1 || !ok2 {
		return false, false, "", ""
	}
	goal, ok := lLin.sub(rLin).toConstraint(smtOp)
	if !ok {
		return false, false, "", ""
	}

	solver := buildSMTSolver(st, facts)
	if ok, ce := solver.Prove(goal); ok {
		return true, true, "", ""
	} else {
		w := ce.String()
		return true, false, fmt.Sprintf("SMT refuted %s %s %s", left, op, right), w
	}
}

// tryBindLinearAssignment records exact linear equality `dst == rhs` (and
// convex-combination lerp bounds `a + t*(b - a) in [a, b]` when `0 <= t <= 1`
// and `a <= b`) into the linear facts slice.
func tryBindLinearAssignment(st *domain.State, facts []smt.Constraint, dst string, rhs ast.Expr) []smt.Constraint {
	if dst == "" || rhs == nil {
		return facts
	}
	// Drop stale constraints referencing dst before re-binding.
	filtered := killSMTVar(facts, dst)

	if lin, ok := linearizeGoExpr(rhs); ok {
		// dst - lin == 0
		if _, selfRef := lin.coeffs[dst]; !selfRef {
			diff := newLinFormVar(dst).sub(lin)
			if c, ok := diff.toConstraint(smt.OpEQ); ok {
				filtered = append(filtered, c)
			}
			return filtered
		}
	}

	// Recognize bilinear convex combination lerp: `a + t*(b - a)` or `(1-t)*a + t*b`.
	if aSym, bSym, tExpr, ok := matchLerpPattern(rhs); ok {
		if tf := evalGoFloatQuick(st, tExpr); tf.IsFinite() && !tf.Empty && tf.Min >= 0 && tf.Max <= 1 {
			if st.Rels.ProvesLE(aSym, bSym) {
				st.Rels.AddLE(aSym, dst)
				st.Rels.AddLE(dst, bSym)
				filtered = append(filtered,
					smt.LE(0, smt.TI(1, aSym), smt.TI(-1, dst)),
					smt.LE(0, smt.TI(1, dst), smt.TI(-1, bSym)),
				)
			}
		}
	}
	return filtered
}

func killSMTVar(facts []smt.Constraint, name string) []smt.Constraint {
	if len(facts) == 0 {
		return nil
	}
	out := make([]smt.Constraint, 0, len(facts))
	for _, c := range facts {
		mentions := false
		for _, t := range c.Terms {
			if t.Var == name {
				mentions = true
				break
			}
		}
		if !mentions {
			out = append(out, c)
		}
	}
	return out
}

// matchLerpPattern detects `a + t*(b - a)` or `a + (b - a)*t`.
func matchLerpPattern(e ast.Expr) (aSym, bSym string, tExpr ast.Expr, ok bool) {
	add, isAdd := unwrapParens(e).(*ast.BinaryExpr)
	if !isAdd || add.Op != token.ADD {
		return "", "", nil, false
	}
	aId, isIdent := unwrapParens(add.X).(*ast.Ident)
	if !isIdent {
		return "", "", nil, false
	}
	mul, isMul := unwrapParens(add.Y).(*ast.BinaryExpr)
	if !isMul || mul.Op != token.MUL {
		return "", "", nil, false
	}
	checkSub := func(cand ast.Expr) (string, bool) {
		sub, isSub := unwrapParens(cand).(*ast.BinaryExpr)
		if !isSub || sub.Op != token.SUB {
			return "", false
		}
		bId, okB := unwrapParens(sub.X).(*ast.Ident)
		a2Id, okA := unwrapParens(sub.Y).(*ast.Ident)
		if okB && okA && a2Id.Name == aId.Name {
			return bId.Name, true
		}
		return "", false
	}
	if b, ok := checkSub(mul.Y); ok {
		return aId.Name, b, mul.X, true
	}
	if b, ok := checkSub(mul.X); ok {
		return aId.Name, b, mul.Y, true
	}
	return "", "", nil, false
}

func unwrapParens(e ast.Expr) ast.Expr {
	for {
		p, ok := e.(*ast.ParenExpr)
		if !ok {
			return e
		}
		e = p.X
	}
}

func evalGoFloatQuick(st *domain.State, e ast.Expr) domain.FloatInterval {
	if id, ok := unwrapParens(e).(*ast.Ident); ok {
		return st.GetFloat(id.Name)
	}
	return domain.FloatTop()
}

// checkContractWithSMT checks expr using the fast RelGraph/interval engine first,
// then falls back to the exact pkg/smt Dual-Simplex/Octagon solver on linear
// comparisons and implications.
func checkContractWithSMT(st *domain.State, facts []smt.Constraint, expr contract.Expr) (bool, string, string) {
	if st == nil || !st.Reachable {
		return true, "", ""
	}
	switch e := expr.(type) {
	case *contract.BinaryExpr:
		switch e.Op {
		case contract.TokAnd:
			if ok, r, w := checkContractWithSMT(st, facts, e.Left); !ok {
				return false, r, w
			}
			return checkContractWithSMT(st, facts, e.Right)
		case contract.TokOr:
			if ok, _, _ := checkContractWithSMT(st, facts, e.Left); ok {
				return true, "", ""
			}
			return checkContractWithSMT(st, facts, e.Right)
		case contract.TokImplies:
			sub := st.Clone()
			AssumeContractExpr(sub, e.Left, true)
			if !sub.Reachable {
				return true, "", ""
			}
			subFacts := append(append([]smt.Constraint(nil), facts...), extractContractLinearConstraints(e.Left)...)
			return checkContractWithSMT(sub, subFacts, e.Right)
		case contract.TokLT, contract.TokLE, contract.TokGT, contract.TokGE, contract.TokEQ:
			if ok, _, _ := CheckContractExpr(st, e); ok {
				return true, "", ""
			}
			if handled, proved, reason, w := trySMTProve(st, facts, e.Op, e.Left, e.Right); handled {
				return proved, reason, w
			}
			return CheckContractExpr(st, e)
		}
	}
	return CheckContractExpr(st, expr)
}
