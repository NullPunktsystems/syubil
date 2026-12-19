// SPDX-License-Identifier: Apache-2.0

package deadcode

import (
	"fmt"
	"go/ast"
	"go/token"
	"math"
	"strconv"

	"github.com/NullPunktsystems/syubil/pkg/smt"
)

// guardTruth represents the SMT-proved truth value of a boolean condition.
type guardTruth uint8

const (
	truthUnknown guardTruth = iota
	truthAlwaysTrue
	truthAlwaysFalse
)

// proveGuard uses pkg/smt to determine whether cond is mathematically always true
// or always false under the current path constraints.
func (p *funcProver) proveGuard(cond ast.Expr) (guardTruth, string) {
	if cond == nil {
		return truthUnknown, ""
	}
	if p.isConstOrPlatformGuard(cond) {
		return truthUnknown, ""
	}

	// Check if cond is satisfiable (can be true) and if !cond is satisfiable (can be false).
	canTrue, knownT := p.isExprSat(cond, false)
	canFalse, knownF := p.isExprSat(cond, true)

	if knownT && !canTrue {
		return truthAlwaysFalse, "condition is mathematically unsatisfiable under current bounds/path constraints"
	}
	if knownF && !canFalse {
		return truthAlwaysTrue, "condition is mathematically always true (tautology) under current bounds/path constraints"
	}
	return truthUnknown, ""
}

// isExprSat checks whether cond (or !cond when negated=true) is satisfiable in
// the current SMT solver scope. Returns (satisfiable, exact).
// If exact is false, the expression contains non-linear/unmodeled subexpressions
// and we conservatively avoid false positives.
func (p *funcProver) isExprSat(cond ast.Expr, negated bool) (bool, bool) {
	cond = stripParens(cond)

	switch v := cond.(type) {
	case *ast.Ident:
		if v.Name == "true" {
			return !negated, true
		}
		if v.Name == "false" {
			return negated, true
		}
		if cv, ok := p.allConsts()[v.Name]; ok && cv.isBool {
			if negated {
				return !cv.bval, true
			}
			return cv.bval, true
		}
		return true, false

	case *ast.UnaryExpr:
		if v.Op == token.NOT {
			return p.isExprSat(v.X, !negated)
		}
		return true, false

	case *ast.BinaryExpr:
		if v.Op == token.LAND {
			if !negated {
				// A && B is sat iff asserting A and B together is sat.
				return p.checkConjunctionSat(v)
			}
			// !(A && B) == !A || !B: sat iff !A is sat OR !B is sat.
			satA, exA := p.isExprSat(v.X, true)
			satB, exB := p.isExprSat(v.Y, true)
			if satA || satB {
				return true, exA && exB
			}
			return false, exA && exB
		}
		if v.Op == token.LOR {
			if !negated {
				// A || B is sat iff A is sat OR B is sat.
				satA, exA := p.isExprSat(v.X, false)
				satB, exB := p.isExprSat(v.Y, false)
				if satA || satB {
					return true, exA && exB
				}
				return false, exA && exB
			}
			// !(A || B) == !A && !B.
			return p.checkNegatedDisjunctionSat(v)
		}

		// Atomic linear comparison.
		return p.checkAtomicComparisonSat(v, negated)
	}
	return true, false
}

func (p *funcProver) checkConjunctionSat(e *ast.BinaryExpr) (bool, bool) {
	clauses := flattenBinOp(e, token.LAND)
	p.solver.Push()
	defer p.solver.Pop()

	anyModeled := false
	allExact := true
	for _, cl := range clauses {
		cl = stripParens(cl)
		if id, ok := cl.(*ast.Ident); ok {
			if id.Name == "false" {
				return false, true
			}
			if id.Name == "true" {
				anyModeled = true
				continue
			}
		}
		cs, ok := p.encodeCondConstraints(cl, false)
		if !ok {
			// If a single sub-clause itself is provably unsat (e.g. nested ||), check it.
			subSat, subEx := p.isExprSat(cl, false)
			if subEx && !subSat {
				return false, true
			}
			allExact = false
			continue
		}
		anyModeled = true
		if len(cs) == 0 {
			// Contradictory atomic constraint (e.g. 1 == 2)
			return false, true
		}
		if len(cs) == 1 {
			p.solver.Assert(cs[0])
		} else {
			// Disjunctive atomic (e.g. != encoded as < OR >): test both branches.
			// Conservatively skip asserting into joint scope unless one side is unsat.
			allExact = false
		}
	}
	if !anyModeled {
		return true, false
	}
	if p.solver.Check() == smt.Unsat {
		return false, true
	}
	return true, allExact
}

func (p *funcProver) checkNegatedDisjunctionSat(e *ast.BinaryExpr) (bool, bool) {
	clauses := flattenBinOp(e, token.LOR)
	p.solver.Push()
	defer p.solver.Pop()

	anyModeled := false
	allExact := true
	for _, cl := range clauses {
		cl = stripParens(cl)
		cs, ok := p.encodeCondConstraints(cl, true)
		if !ok {
			allExact = false
			continue
		}
		anyModeled = true
		if len(cs) == 0 {
			return false, true
		}
		if len(cs) == 1 {
			p.solver.Assert(cs[0])
		} else {
			allExact = false
		}
	}
	if !anyModeled {
		return true, false
	}
	if p.solver.Check() == smt.Unsat {
		return false, true
	}
	return true, allExact
}

func (p *funcProver) checkAtomicComparisonSat(be *ast.BinaryExpr, negated bool) (bool, bool) {
	cs, ok := p.encodeCondConstraints(be, negated)
	if !ok {
		return true, false
	}
	if len(cs) == 0 {
		return false, true
	}
	// Disjunction of constraints (len == 1 for normal ops, len == 2 for !=).
	for _, c := range cs {
		p.solver.Push()
		p.solver.Assert(c)
		st := p.solver.Check()
		p.solver.Pop()
		if st != smt.Unsat {
			return true, true
		}
	}
	return false, true
}

func (p *funcProver) assertPathCondition(cond ast.Expr, negated bool) {
	cond = stripParens(cond)
	switch v := cond.(type) {
	case *ast.UnaryExpr:
		if v.Op == token.NOT {
			p.assertPathCondition(v.X, !negated)
		}
	case *ast.BinaryExpr:
		if v.Op == token.LAND && !negated {
			p.assertPathCondition(v.X, false)
			p.assertPathCondition(v.Y, false)
			return
		}
		if v.Op == token.LOR && negated {
			p.assertPathCondition(v.X, true)
			p.assertPathCondition(v.Y, true)
			return
		}
		cs, ok := p.encodeCondConstraints(v, negated)
		if ok && len(cs) == 1 {
			p.solver.Assert(cs[0])
		}
	}
}

// encodeCondConstraints encodes an atomic comparison as a disjunction of SMT
// constraints (1 element for <, <=, >, >=, ==; 2 elements for !=; 0 elements
// for a constant contradiction like 5 < 3).
func (p *funcProver) encodeCondConstraints(e ast.Expr, negated bool) ([]smt.Constraint, bool) {
	e = stripParens(e)
	if ue, ok := e.(*ast.UnaryExpr); ok && ue.Op == token.NOT {
		return p.encodeCondConstraints(ue.X, !negated)
	}
	be, ok := e.(*ast.BinaryExpr)
	if !ok {
		return nil, false
	}
	op := be.Op
	if negated {
		op = negateRelOp(op)
	}
	switch op {
	case token.LSS, token.LEQ, token.GTR, token.GEQ, token.EQL, token.NEQ:
	default:
		return nil, false
	}

	lhs, okL := p.extractLinear(be.X)
	rhs, okR := p.extractLinear(be.Y)
	if !okL || !okR {
		return nil, false
	}

	// Build (lhs - rhs) <op> 0 => sum(terms) <op> (rhs.offset - lhs.offset)
	diff := make(map[string]int64)
	for v, c := range lhs.coeffs {
		diff[v] += c
	}
	for v, c := range rhs.coeffs {
		diff[v] -= c
	}
	var terms []smt.LinTerm
	for v, c := range diff {
		if c != 0 {
			terms = append(terms, smt.TI(c, v))
		}
	}
	rhsVal := rhs.offset - lhs.offset

	// Constant comparison (no variables left).
	if len(terms) == 0 {
		var holds bool
		switch op {
		case token.LSS:
			holds = 0 < rhsVal
		case token.LEQ:
			holds = 0 <= rhsVal
		case token.GTR:
			holds = 0 > rhsVal
		case token.GEQ:
			holds = 0 >= rhsVal
		case token.EQL:
			holds = 0 == rhsVal
		case token.NEQ:
			holds = 0 != rhsVal
		}
		if holds {
			// Tautology: return a trivially satisfiable constraint 0 <= 0 via dummy?
			// Better: signal trivially sat by returning a constraint on a tautological bound.
			// Actually we handle constant comparison directly by asserting nothing:
			return []smt.Constraint{smt.LE(0, smt.TI(0, "__zero"))}, true
		}
		return []smt.Constraint{}, true // empty slice = contradiction
	}

	isInt := lhs.isInt && rhs.isInt

	switch op {
	case token.LEQ:
		return []smt.Constraint{{Terms: terms, Op: smt.OpLE, RHS: smt.RatInt(rhsVal)}}, true
	case token.LSS:
		if isInt {
			return []smt.Constraint{{Terms: terms, Op: smt.OpLE, RHS: smt.RatInt(rhsVal - 1)}}, true
		}
		return []smt.Constraint{{Terms: terms, Op: smt.OpLT, RHS: smt.RatInt(rhsVal)}}, true
	case token.GEQ:
		return []smt.Constraint{{Terms: terms, Op: smt.OpGE, RHS: smt.RatInt(rhsVal)}}, true
	case token.GTR:
		if isInt {
			return []smt.Constraint{{Terms: terms, Op: smt.OpGE, RHS: smt.RatInt(rhsVal + 1)}}, true
		}
		return []smt.Constraint{{Terms: terms, Op: smt.OpGT, RHS: smt.RatInt(rhsVal)}}, true
	case token.EQL:
		return []smt.Constraint{{Terms: terms, Op: smt.OpEQ, RHS: smt.RatInt(rhsVal)}}, true
	case token.NEQ:
		if isInt {
			return []smt.Constraint{
				{Terms: terms, Op: smt.OpLE, RHS: smt.RatInt(rhsVal - 1)},
				{Terms: terms, Op: smt.OpGE, RHS: smt.RatInt(rhsVal + 1)},
			}, true
		}
		return []smt.Constraint{
			{Terms: terms, Op: smt.OpLT, RHS: smt.RatInt(rhsVal)},
			{Terms: terms, Op: smt.OpGT, RHS: smt.RatInt(rhsVal)},
		}, true
	}
	return nil, false
}

type linearExpr struct {
	coeffs map[string]int64
	offset int64
	isInt  bool
}

func (p *funcProver) extractLinear(e ast.Expr) (linearExpr, bool) {
	switch v := e.(type) {
	case *ast.ParenExpr:
		return p.extractLinear(v.X)
	case *ast.BasicLit:
		if v.Kind == token.INT {
			n, err := strconv.ParseInt(v.Value, 0, 64)
			if err != nil {
				return linearExpr{}, false
			}
			return linearExpr{coeffs: map[string]int64{}, offset: n, isInt: true}, true
		}
		return linearExpr{}, false
	case *ast.Ident:
		if cv, ok := p.allConsts()[v.Name]; ok && cv.isNum {
			return linearExpr{coeffs: map[string]int64{}, offset: cv.nval, isInt: true}, true
		}
		if v.Name == "true" || v.Name == "false" || v.Name == "nil" {
			return linearExpr{}, false
		}
		k := p.varTypes[v.Name]
		sym := p.getSSA(v.Name)
		isInt := k.isInteger() || k == kindUnknown
		if k == kindFloat {
			isInt = false
		}
		return linearExpr{coeffs: map[string]int64{sym: 1}, offset: 0, isInt: isInt}, true
	case *ast.CallExpr:
		// Model len(x) and cap(x) as non-negative integer symbols.
		if id, ok := v.Fun.(*ast.Ident); ok && (id.Name == "len" || id.Name == "cap") && len(v.Args) == 1 {
			if argID, ok := v.Args[0].(*ast.Ident); ok {
				sym := fmt.Sprintf("__%s_%s", id.Name, p.getSSA(argID.Name))
				p.solver.Assert(smt.GE(0, smt.TI(1, sym)))
				return linearExpr{coeffs: map[string]int64{sym: 1}, offset: 0, isInt: true}, true
			}
			p.lenSymIdx++
			sym := fmt.Sprintf("__%s_%d", id.Name, p.lenSymIdx)
			p.solver.Assert(smt.GE(0, smt.TI(1, sym)))
			return linearExpr{coeffs: map[string]int64{sym: 1}, offset: 0, isInt: true}, true
		}
		return linearExpr{}, false
	case *ast.UnaryExpr:
		inner, ok := p.extractLinear(v.X)
		if !ok {
			return linearExpr{}, false
		}
		if v.Op == token.ADD {
			return inner, true
		}
		if v.Op == token.SUB {
			neg := linearExpr{coeffs: make(map[string]int64, len(inner.coeffs)), offset: -inner.offset, isInt: inner.isInt}
			for k, c := range inner.coeffs {
				neg.coeffs[k] = -c
			}
			return neg, true
		}
		return linearExpr{}, false
	case *ast.BinaryExpr:
		l, okL := p.extractLinear(v.X)
		r, okR := p.extractLinear(v.Y)
		if !okL || !okR {
			return linearExpr{}, false
		}
		switch v.Op {
		case token.ADD:
			out := linearExpr{coeffs: make(map[string]int64), offset: l.offset + r.offset, isInt: l.isInt && r.isInt}
			for k, c := range l.coeffs {
				out.coeffs[k] += c
			}
			for k, c := range r.coeffs {
				out.coeffs[k] += c
			}
			return out, true
		case token.SUB:
			out := linearExpr{coeffs: make(map[string]int64), offset: l.offset - r.offset, isInt: l.isInt && r.isInt}
			for k, c := range l.coeffs {
				out.coeffs[k] += c
			}
			for k, c := range r.coeffs {
				out.coeffs[k] -= c
			}
			return out, true
		case token.MUL:
			// Allow constant * linear.
			if len(l.coeffs) == 0 {
				return scaleLinear(r, l.offset, l.isInt && r.isInt)
			}
			if len(r.coeffs) == 0 {
				return scaleLinear(l, r.offset, l.isInt && r.isInt)
			}
		}
	}
	return linearExpr{}, false
}

func scaleLinear(le linearExpr, k int64, isInt bool) (linearExpr, bool) {
	if math.Abs(float64(k)) > 1e9 {
		return linearExpr{}, false
	}
	out := linearExpr{coeffs: make(map[string]int64, len(le.coeffs)), offset: le.offset * k, isInt: isInt}
	for name, c := range le.coeffs {
		out.coeffs[name] = c * k
	}
	return out, true
}
