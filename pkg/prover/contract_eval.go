package prover

import (
	"fmt"
	"math"
	"strings"

	"github.com/NullPunktsystems/syubil/pkg/contract"
	"github.com/NullPunktsystems/syubil/pkg/domain"
)

// symNameOfContract extracts a canonical symbolic name for a contract expression
// suitable for RelGraph queries (e.g., "x", "lo", "len(s)", "0", "result").
func symNameOfContract(e contract.Expr) string {
	switch x := e.(type) {
	case *contract.IdentExpr:
		return x.Name
	case *contract.SelectorExpr:
		return x.String()
	case *contract.NumberExpr:
		if x.IsInt {
			return fmt.Sprintf("%d", x.IntVal)
		}
		if x.FloatVal == 0 {
			return "0"
		}
		return ""
	case *contract.CallExpr:
		if x.Name == "len" && len(x.Args) == 1 {
			if inner := symNameOfContract(x.Args[0]); inner != "" {
				return "len(" + inner + ")"
			}
		}
	}
	return ""
}

// substExpr replaces identifier references using substMap (for inter-procedural
// summary instantiation).
func substExpr(e contract.Expr, subst map[string]contract.Expr) contract.Expr {
	if len(subst) == 0 || e == nil {
		return e
	}
	switch x := e.(type) {
	case *contract.IdentExpr:
		if repl, ok := subst[x.Name]; ok {
			return repl
		}
		return x
	case *contract.SelectorExpr:
		return &contract.SelectorExpr{X: substExpr(x.X, subst), Sel: x.Sel}
	case *contract.UnaryExpr:
		return &contract.UnaryExpr{Op: x.Op, X: substExpr(x.X, subst)}
	case *contract.BinaryExpr:
		return &contract.BinaryExpr{
			Op:    x.Op,
			Left:  substExpr(x.Left, subst),
			Right: substExpr(x.Right, subst),
		}
	case *contract.CallExpr:
		args := make([]contract.Expr, len(x.Args))
		for i, a := range x.Args {
			args[i] = substExpr(a, subst)
		}
		return &contract.CallExpr{Name: x.Name, Args: args}
	default:
		return e
	}
}

// evalContractFloat evaluates a contract arithmetic expression in the float domain.
func evalContractFloat(st *domain.State, e contract.Expr) domain.FloatInterval {
	switch x := e.(type) {
	case *contract.NumberExpr:
		return domain.FloatConst(x.FloatVal)
	case *contract.IdentExpr:
		if iv, ok := st.Ints[x.Name]; ok {
			if iv.IsBottom() {
				return domain.FloatBottom()
			}
			return domain.FloatRange(float64(iv.Min), float64(iv.Max))
		}
		return st.GetFloat(x.Name)
	case *contract.SelectorExpr:
		return st.GetFloat(x.String())
	case *contract.CallExpr:
		if x.Name == "abs" && len(x.Args) == 1 {
			return evalContractFloat(st, x.Args[0]).Abs()
		}
		if x.Name == "len" && len(x.Args) == 1 {
			sym := symNameOfContract(x)
			iv := st.GetInt(sym)
			if iv.IsBottom() {
				return domain.FloatBottom()
			}
			return domain.FloatRange(float64(iv.Min), float64(iv.Max))
		}
		return domain.FloatTop()
	case *contract.UnaryExpr:
		v := evalContractFloat(st, x.X)
		if x.Op == contract.TokMinus {
			return v.Neg()
		}
		return v
	case *contract.BinaryExpr:
		l := evalContractFloat(st, x.Left)
		r := evalContractFloat(st, x.Right)
		switch x.Op {
		case contract.TokPlus:
			return l.Add(r)
		case contract.TokMinus:
			return l.Sub(r)
		case contract.TokStar:
			return l.Mul(r)
		case contract.TokSlash:
			return l.Div(r)
		}
	}
	return domain.FloatTop()
}

// evalContractInt evaluates a contract arithmetic expression in the int domain.
func evalContractInt(st *domain.State, e contract.Expr) (domain.IntInterval, bool) {
	switch x := e.(type) {
	case *contract.NumberExpr:
		if x.IsInt {
			return domain.IntConst(x.IntVal), true
		}
		return domain.IntTop(), false
	case *contract.IdentExpr:
		if iv, ok := st.Ints[x.Name]; ok {
			return iv, true
		}
		return domain.IntTop(), false
	case *contract.CallExpr:
		if x.Name == "len" && len(x.Args) == 1 {
			sym := symNameOfContract(x)
			if iv, ok := st.Ints[sym]; ok {
				return iv, true
			}
			return domain.IntNonNeg(), true
		}
		return domain.IntTop(), false
	case *contract.UnaryExpr:
		v, ok := evalContractInt(st, x.X)
		if !ok {
			return domain.IntTop(), false
		}
		if x.Op == contract.TokMinus {
			return v.Neg(), true
		}
		return v, true
	case *contract.BinaryExpr:
		l, ok1 := evalContractInt(st, x.Left)
		r, ok2 := evalContractInt(st, x.Right)
		if !ok1 || !ok2 {
			return domain.IntTop(), false
		}
		switch x.Op {
		case contract.TokPlus:
			return l.Add(r), true
		case contract.TokMinus:
			return l.Sub(r), true
		case contract.TokStar:
			return l.Mul(r), true
		case contract.TokSlash:
			return l.Div(r), true
		}
	}
	return domain.IntTop(), false
}

// AssumeContractExpr refines st by assuming expr holds (when positive is true)
// or its negation holds (when positive is false).
func AssumeContractExpr(st *domain.State, expr contract.Expr, positive bool) {
	if st == nil || !st.Reachable || expr == nil {
		return
	}
	switch e := expr.(type) {
	case *contract.BoolExpr:
		if e.Val != positive {
			st.MarkUnreachable()
		}
	case *contract.UnaryExpr:
		if e.Op == contract.TokNot {
			AssumeContractExpr(st, e.X, !positive)
		}
	case *contract.CallExpr:
		assumeContractCall(st, e, positive)
	case *contract.BinaryExpr:
		switch e.Op {
		case contract.TokAnd:
			if positive {
				AssumeContractExpr(st, e.Left, true)
				AssumeContractExpr(st, e.Right, true)
			}
		case contract.TokOr:
			if !positive {
				AssumeContractExpr(st, e.Left, false)
				AssumeContractExpr(st, e.Right, false)
			}
		case contract.TokImplies:
			if positive {
				ok, _, _ := CheckContractExpr(st, e.Left)
				if ok {
					AssumeContractExpr(st, e.Right, true)
				}
			}
		case contract.TokLT, contract.TokLE, contract.TokGT, contract.TokGE, contract.TokEQ, contract.TokNE:
			if !positive {
				// IEEE-754 soundness: !(x < y) is true when x or y is NaN!
				// Only invert to x >= y when both sides are integers or provably non-NaN.
				_, lIsInt := evalContractInt(st, e.Left)
				_, rIsInt := evalContractInt(st, e.Right)
				if !(lIsInt && rIsInt) && e.Op != contract.TokEQ && e.Op != contract.TokNE {
					lf := evalContractFloat(st, e.Left)
					rf := evalContractFloat(st, e.Right)
					if lf.MayNaN || rf.MayNaN {
						return
					}
				}
				assumeComparison(st, invertCmp(e.Op), e.Left, e.Right)
				return
			}
			assumeComparison(st, e.Op, e.Left, e.Right)
		}
	}
}

func invertCmp(op contract.TokenKind) contract.TokenKind {
	switch op {
	case contract.TokLT:
		return contract.TokGE
	case contract.TokLE:
		return contract.TokGT
	case contract.TokGT:
		return contract.TokLE
	case contract.TokGE:
		return contract.TokLT
	case contract.TokEQ:
		return contract.TokNE
	case contract.TokNE:
		return contract.TokEQ
	default:
		return op
	}
}

func assumeContractCall(st *domain.State, call *contract.CallExpr, positive bool) {
	if len(call.Args) != 1 {
		return
	}
	sym := symNameOfContract(call.Args[0])
	if sym == "" {
		return
	}
	switch call.Name {
	case "finite":
		f := st.GetFloat(sym)
		if positive {
			f.MayNaN = false
			f.MayPosInf = false
			f.MayNegInf = false
			st.SetFloat(sym, f)
		}
	case "nan":
		f := st.GetFloat(sym)
		if positive {
			st.SetFloat(sym, f.Meet(domain.FloatNaN()))
		} else {
			f.MayNaN = false
			st.SetFloat(sym, f)
		}
	case "inf":
		f := st.GetFloat(sym)
		if !positive {
			f.MayPosInf = false
			f.MayNegInf = false
			st.SetFloat(sym, f)
		}
	case "nonnil":
		if positive {
			st.SetNull(sym, st.GetNull(sym).Meet(domain.NullNonNil))
		} else {
			st.SetNull(sym, st.GetNull(sym).Meet(domain.NullNil))
		}
	case "nil":
		if positive {
			st.SetNull(sym, st.GetNull(sym).Meet(domain.NullNil))
		} else {
			st.SetNull(sym, st.GetNull(sym).Meet(domain.NullNonNil))
		}
	}
}

func assumeComparison(st *domain.State, op contract.TokenKind, left, right contract.Expr) {
	// Handle pointer nil comparisons: p == nil / p != nil.
	if _, isNil := right.(*contract.NilExpr); isNil {
		if sym := symNameOfContract(left); sym != "" {
			if op == contract.TokEQ {
				st.SetNull(sym, st.GetNull(sym).Meet(domain.NullNil))
			} else if op == contract.TokNE {
				st.SetNull(sym, st.GetNull(sym).Meet(domain.NullNonNil))
			}
		}
		return
	}
	if _, isNil := left.(*contract.NilExpr); isNil {
		assumeComparison(st, op, right, left)
		return
	}

	lSym := symNameOfContract(left)
	rSym := symNameOfContract(right)

	// Record symbolic relation in RelGraph.
	if lSym != "" && rSym != "" {
		ok := true
		switch op {
		case contract.TokLT:
			ok = st.Rels.AddLT(lSym, rSym)
		case contract.TokLE:
			ok = st.Rels.AddLE(lSym, rSym)
		case contract.TokGT:
			ok = st.Rels.AddLT(rSym, lSym)
		case contract.TokGE:
			ok = st.Rels.AddLE(rSym, lSym)
		case contract.TokEQ:
			ok = st.Rels.AddEQ(lSym, rSym)
		}
		if !ok {
			st.MarkUnreachable()
			return
		}
	}

	// Refine integer domain when both sides are integer expressions.
	if li, okL := evalContractInt(st, left); okL {
		if ri, okR := evalContractInt(st, right); okR {
			var nl, nr domain.IntInterval
			switch op {
			case contract.TokLT:
				nl, nr = domain.RefineIntLT(li, ri)
			case contract.TokLE:
				nl, nr = domain.RefineIntLE(li, ri)
			case contract.TokGT:
				nr, nl = domain.RefineIntLT(ri, li)
			case contract.TokGE:
				nr, nl = domain.RefineIntLE(ri, li)
			case contract.TokEQ:
				m := li.Meet(ri)
				nl, nr = m, m
			case contract.TokNE:
				nl, nr = li, ri
				if ri.Min == 0 && ri.Max == 0 {
					nl.ExclZero = true
					if nl.Min == 0 && nl.Max == 0 {
						nl = domain.IntBottom()
					}
				}
				if li.Min == 0 && li.Max == 0 {
					nr.ExclZero = true
					if nr.Min == 0 && nr.Max == 0 {
						nr = domain.IntBottom()
					}
				}
			}
			if lSym != "" && !isNumericLiteral(left) {
				st.SetInt(lSym, nl)
			}
			if rSym != "" && !isNumericLiteral(right) {
				st.SetInt(rSym, nr)
			}
			return
		}
	}

	// Refine float domain.
	lf := evalContractFloat(st, left)
	rf := evalContractFloat(st, right)
	var nl, nr domain.FloatInterval
	switch op {
	case contract.TokLT:
		nl, nr = domain.RefineFloatLT(lf, rf)
	case contract.TokLE:
		nl, nr = domain.RefineFloatLE(lf, rf)
	case contract.TokGT:
		nr, nl = domain.RefineFloatLT(rf, lf)
	case contract.TokGE:
		nr, nl = domain.RefineFloatLE(rf, lf)
	case contract.TokEQ:
		lf.MayNaN = false
		rf.MayNaN = false
		m := lf.Meet(rf)
		nl, nr = m, m
	case contract.TokNE:
		nl, nr = lf, rf
		if !rf.Empty && rf.Min == 0 && rf.Max == 0 && rf.IsFinite() {
			nl.ExclZero = true
			if !nl.Empty && nl.Min == 0 && nl.Max == 0 {
				nl.Empty = true
			}
		}
		if !lf.Empty && lf.Min == 0 && lf.Max == 0 && lf.IsFinite() {
			nr.ExclZero = true
			if !nr.Empty && nr.Min == 0 && nr.Max == 0 {
				nr.Empty = true
			}
		}
	}
	if lSym != "" && !isNumericLiteral(left) {
		if _, isInt := st.Ints[lSym]; !isInt {
			st.SetFloat(lSym, nl)
		}
	}
	if rSym != "" && !isNumericLiteral(right) {
		if _, isInt := st.Ints[rSym]; !isInt {
			st.SetFloat(rSym, nr)
		}
	}
}

func isNumericLiteral(e contract.Expr) bool {
	_, ok := e.(*contract.NumberExpr)
	return ok
}

// CheckContractExpr checks whether expr is provably true in st.
// Returns (true, "", "") when proved, or (false, reason, counterexample).
func CheckContractExpr(st *domain.State, expr contract.Expr) (bool, string, string) {
	if st == nil || !st.Reachable {
		return true, "", ""
	}
	switch e := expr.(type) {
	case *contract.BoolExpr:
		if e.Val {
			return true, "", ""
		}
		return false, "contract condition is false", ""
	case *contract.UnaryExpr:
		if e.Op == contract.TokNot {
			return checkNegatedContract(st, e.X)
		}
	case *contract.CallExpr:
		return checkContractCall(st, e)
	case *contract.BinaryExpr:
		switch e.Op {
		case contract.TokAnd:
			if ok, r, w := CheckContractExpr(st, e.Left); !ok {
				return false, r, w
			}
			return CheckContractExpr(st, e.Right)
		case contract.TokOr:
			if ok, _, _ := CheckContractExpr(st, e.Left); ok {
				return true, "", ""
			}
			return CheckContractExpr(st, e.Right)
		case contract.TokImplies:
			sub := st.Clone()
			AssumeContractExpr(sub, e.Left, true)
			if !sub.Reachable {
				return true, "", ""
			}
			return CheckContractExpr(sub, e.Right)
		case contract.TokLT, contract.TokLE, contract.TokGT, contract.TokGE, contract.TokEQ, contract.TokNE:
			return checkComparison(st, e.Op, e.Left, e.Right)
		}
	}
	return false, fmt.Sprintf("unable to prove %s", expr.String()), ""
}

func checkNegatedContract(st *domain.State, inner contract.Expr) (bool, string, string) {
	if call, ok := inner.(*contract.CallExpr); ok && len(call.Args) == 1 {
		sym := symNameOfContract(call.Args[0])
		switch call.Name {
		case "nan":
			f := evalContractFloat(st, call.Args[0])
			if !f.MayNaN {
				return true, "", ""
			}
			return false, fmt.Sprintf("%s may be NaN", call.Args[0]), fmt.Sprintf("%s = NaN", symOrExpr(sym, call.Args[0]))
		case "inf":
			f := evalContractFloat(st, call.Args[0])
			if !f.MayPosInf && !f.MayNegInf {
				return true, "", ""
			}
			w := "+Inf"
			if f.MayNegInf {
				w = "-Inf"
			}
			return false, fmt.Sprintf("%s may be infinite", call.Args[0]), fmt.Sprintf("%s = %s", symOrExpr(sym, call.Args[0]), w)
		case "nil":
			if st.GetNull(sym).MustBeNonNil() {
				return true, "", ""
			}
			return false, fmt.Sprintf("%s may be nil", call.Args[0]), fmt.Sprintf("%s = nil", symOrExpr(sym, call.Args[0]))
		}
	}
	if bin, ok := inner.(*contract.BinaryExpr); ok {
		return checkComparison(st, invertCmp(bin.Op), bin.Left, bin.Right)
	}
	return false, fmt.Sprintf("unable to prove !(%s)", inner.String()), ""
}

func checkContractCall(st *domain.State, call *contract.CallExpr) (bool, string, string) {
	if len(call.Args) != 1 {
		return false, fmt.Sprintf("unsupported predicate %s", call.String()), ""
	}
	sym := symNameOfContract(call.Args[0])
	switch call.Name {
	case "finite":
		f := evalContractFloat(st, call.Args[0])
		if f.IsFinite() {
			return true, "", ""
		}
		w, _ := f.PickNonFiniteWitness()
		return false, fmt.Sprintf("%s may be non-finite (%s)", call.Args[0], f), fmt.Sprintf("%s = %s", symOrExpr(sym, call.Args[0]), w)
	case "nan":
		f := evalContractFloat(st, call.Args[0])
		if f.Empty && f.MayNaN && !f.MayPosInf && !f.MayNegInf {
			return true, "", ""
		}
		return false, fmt.Sprintf("%s is not provably NaN", call.Args[0]), fmt.Sprintf("%s = 0", symOrExpr(sym, call.Args[0]))
	case "nonnil":
		if st.GetNull(sym).MustBeNonNil() {
			return true, "", ""
		}
		return false, fmt.Sprintf("%s may be nil", call.Args[0]), fmt.Sprintf("%s = nil", symOrExpr(sym, call.Args[0]))
	case "nil":
		if st.GetNull(sym) == domain.NullNil {
			return true, "", ""
		}
		return false, fmt.Sprintf("%s may be non-nil", call.Args[0]), ""
	default:
		return false, fmt.Sprintf("unknown predicate %s", call.Name), ""
	}
}

func checkComparison(st *domain.State, op contract.TokenKind, left, right contract.Expr) (bool, string, string) {
	// Pointer nil checks.
	if _, isNil := right.(*contract.NilExpr); isNil {
		sym := symNameOfContract(left)
		n := st.GetNull(sym)
		if op == contract.TokNE && n.MustBeNonNil() {
			return true, "", ""
		}
		if op == contract.TokEQ && n == domain.NullNil {
			return true, "", ""
		}
		return false, fmt.Sprintf("cannot prove %s %s nil", left, op), fmt.Sprintf("%s = nil", symOrExpr(sym, left))
	}

	lSym := symNameOfContract(left)
	rSym := symNameOfContract(right)

	// 1. Symbolic proof via RelGraph (handles arbitrary unknown floats/ints!).
	// For floats, ensure neither side may be NaN before accepting relational proof.
	lFloat := evalContractFloat(st, left)
	rFloat := evalContractFloat(st, right)
	_, lIsInt := evalContractInt(st, left)
	_, rIsInt := evalContractInt(st, right)
	bothInt := lIsInt && rIsInt

	noNaN := bothInt || (!lFloat.MayNaN && !rFloat.MayNaN)
	if noNaN && lSym != "" && rSym != "" {
		switch op {
		case contract.TokLE:
			if st.Rels.ProvesLE(lSym, rSym) {
				return true, "", ""
			}
		case contract.TokLT:
			if st.Rels.ProvesLT(lSym, rSym) {
				return true, "", ""
			}
		case contract.TokGE:
			if st.Rels.ProvesLE(rSym, lSym) {
				return true, "", ""
			}
		case contract.TokGT:
			if st.Rels.ProvesLT(rSym, lSym) {
				return true, "", ""
			}
		case contract.TokEQ:
			if st.Rels.ProvesEQ(lSym, rSym) {
				return true, "", ""
			}
		case contract.TokNE:
			if st.Rels.ProvesLT(lSym, rSym) || st.Rels.ProvesLT(rSym, lSym) {
				return true, "", ""
			}
		}
	}

	// 2. Integer interval proof.
	if bothInt {
		li, _ := evalContractInt(st, left)
		ri, _ := evalContractInt(st, right)
		switch op {
		case contract.TokLT:
			if li.Max < ri.Min {
				return true, "", ""
			}
		case contract.TokLE:
			if li.Max <= ri.Min {
				return true, "", ""
			}
		case contract.TokGT:
			if li.Min > ri.Max {
				return true, "", ""
			}
		case contract.TokGE:
			if li.Min >= ri.Max {
				return true, "", ""
			}
		case contract.TokEQ:
			if li.Min == li.Max && ri.Min == ri.Max && li.Min == ri.Min {
				return true, "", ""
			}
		case contract.TokNE:
			if li.Max < ri.Min || li.Min > ri.Max || (ri.Min == 0 && ri.Max == 0 && li.ExcludesZero()) {
				return true, "", ""
			}
		}
		witness := fmt.Sprintf("%s = %d, %s = %d", symOrExpr(lSym, left), li.PickWitness(), symOrExpr(rSym, right), ri.PickWitness())
		return false, fmt.Sprintf("cannot prove %s %s %s (got %s vs %s)", left, op, right, li, ri), witness
	}

	// 3. Float interval proof.
	if !lFloat.MayNaN && !rFloat.MayNaN && lFloat.IsFinite() && rFloat.IsFinite() && !lFloat.Empty && !rFloat.Empty {
		switch op {
		case contract.TokLT:
			if lFloat.Max < rFloat.Min {
				return true, "", ""
			}
		case contract.TokLE:
			if lFloat.Max <= rFloat.Min {
				return true, "", ""
			}
		case contract.TokGT:
			if lFloat.Min > rFloat.Max {
				return true, "", ""
			}
		case contract.TokGE:
			if lFloat.Min >= rFloat.Max {
				return true, "", ""
			}
		case contract.TokEQ:
			if lFloat.Min == lFloat.Max && rFloat.Min == rFloat.Max && lFloat.Min == rFloat.Min {
				return true, "", ""
			}
		case contract.TokNE:
			if lFloat.Max < rFloat.Min || lFloat.Min > rFloat.Max || (rFloat.Min == 0 && rFloat.Max == 0 && lFloat.ExcludesZero()) {
				return true, "", ""
			}
		}
	}

	// Synthesize concrete witness for float comparison failure.
	witness := synthesizeFloatCmpWitness(lSym, rSym, left, right, lFloat, rFloat, op)
	return false, fmt.Sprintf("cannot prove %s %s %s", left, op, right), witness
}

func synthesizeFloatCmpWitness(lSym, rSym string, left, right contract.Expr, lf, rf domain.FloatInterval, op contract.TokenKind) string {
	var parts []string
	if lf.MayNaN {
		parts = append(parts, fmt.Sprintf("%s = NaN", symOrExpr(lSym, left)))
	} else if rf.MayNaN {
		parts = append(parts, fmt.Sprintf("%s = NaN", symOrExpr(rSym, right)))
	} else {
		lv := pickViolatingFloat(lf, op, true)
		rv := pickViolatingFloat(rf, op, false)
		if !isNumericLiteral(left) {
			parts = append(parts, fmt.Sprintf("%s = %s", symOrExpr(lSym, left), lv))
		}
		if !isNumericLiteral(right) {
			parts = append(parts, fmt.Sprintf("%s = %s", symOrExpr(rSym, right), rv))
		}
	}
	return strings.Join(parts, ", ")
}

func pickViolatingFloat(f domain.FloatInterval, op contract.TokenKind, isLeft bool) string {
	if w, ok := f.PickNonFiniteWitness(); ok {
		return w
	}
	if f.Empty {
		return "0"
	}
	// Pick extreme that breaks the inequality.
	wantLarge := (isLeft && (op == contract.TokLT || op == contract.TokLE)) ||
		(!isLeft && (op == contract.TokGT || op == contract.TokGE))
	if wantLarge {
		if math.Abs(f.Max) > 1e12 {
			return "1"
		}
		return fmt.Sprintf("%g", f.Max)
	}
	if math.Abs(f.Min) > 1e12 {
		return "-1"
	}
	return fmt.Sprintf("%g", f.Min)
}

func symOrExpr(sym string, e contract.Expr) string {
	if sym != "" {
		return sym
	}
	return e.String()
}
