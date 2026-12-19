package smt

import (
	"fmt"
	"sort"
	"strings"
)

// Op is a linear comparison operator.
type Op int

const (
	OpLE Op = iota // <=
	OpLT           // <
	OpGE           // >=
	OpGT           // >
	OpEQ           // ==
)

// Negate returns the logical negation of op for refutation-based proving.
// Note: OpEQ cannot be negated into a single linear inequality; Solver.Prove
// handles OpEQ by checking both (<) and (>).
func (op Op) Negate() Op {
	switch op {
	case OpLE:
		return OpGT
	case OpLT:
		return OpGE
	case OpGE:
		return OpLT
	case OpGT:
		return OpLE
	default:
		return OpEQ
	}
}

// LinTerm represents Coeff * VarName.
type LinTerm struct {
	Var   string
	Coeff Rat
}

// Constraint represents sum(Terms) <Op> RHS.
type Constraint struct {
	Terms []LinTerm
	Op    Op
	RHS   Rat
}

// LE builds sum(terms) <= rhs.
func LE(rhs float64, terms ...LinTerm) Constraint {
	return Constraint{Terms: terms, Op: OpLE, RHS: RatFloat(rhs)}
}

// LT builds sum(terms) < rhs.
func LT(rhs float64, terms ...LinTerm) Constraint {
	return Constraint{Terms: terms, Op: OpLT, RHS: RatFloat(rhs)}
}

// GE builds sum(terms) >= rhs.
func GE(rhs float64, terms ...LinTerm) Constraint {
	return Constraint{Terms: terms, Op: OpGE, RHS: RatFloat(rhs)}
}

// GT builds sum(terms) > rhs.
func GT(rhs float64, terms ...LinTerm) Constraint {
	return Constraint{Terms: terms, Op: OpGT, RHS: RatFloat(rhs)}
}

// EQ builds sum(terms) == rhs.
func EQ(rhs float64, terms ...LinTerm) Constraint {
	return Constraint{Terms: terms, Op: OpEQ, RHS: RatFloat(rhs)}
}

// T builds a LinTerm with a float64 coefficient.
func T(coeff float64, varName string) LinTerm {
	return LinTerm{Var: varName, Coeff: RatFloat(coeff)}
}

// TI builds a LinTerm with an int64 coefficient.
func TI(coeff int64, varName string) LinTerm {
	return LinTerm{Var: varName, Coeff: RatInt(coeff)}
}

// Model holds a concrete satisfying assignment (used for counterexample synthesis).
type Model struct {
	Floats map[string]float64
	Rats   map[string]Rat
}

// String formats the model deterministically as "a=1, b=2".
func (m Model) String() string {
	if len(m.Rats) == 0 && len(m.Floats) == 0 {
		return ""
	}
	keys := make([]string, 0, len(m.Floats))
	for k := range m.Floats {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	parts := make([]string, 0, len(keys))
	for _, k := range keys {
		if r, ok := m.Rats[k]; ok {
			parts = append(parts, fmt.Sprintf("%s=%s", k, r.String()))
		} else {
			parts = append(parts, fmt.Sprintf("%s=%g", k, m.Floats[k]))
		}
	}
	return strings.Join(parts, ", ")
}

type solverScope struct {
	nonOctCount int
}

// Solver is a unified linear-arithmetic SMT solver combining a fast-path
// Octagon DBM engine with a full exact-rational Dual-Simplex engine.
//
// When all asserted constraints are octagonal (±x ± y <= c, ±x <= c), Check()
// and Model() run on the fast Octagon DBM; whenever any general multi-variable
// linear inequality is present, Solver automatically uses Dual-Simplex.
type Solver struct {
	oct         *Octagon
	simp        *Simplex
	nonOctCount int
	stack       []solverScope
}

// NewSolver creates a new unified linear-arithmetic SMT solver.
func NewSolver() *Solver {
	return &Solver{
		oct:  NewOctagon(),
		simp: NewSimplex(),
	}
}

// Push opens a new incremental assertion scope.
func (s *Solver) Push() {
	s.oct.Push()
	s.simp.Push()
	s.stack = append(s.stack, solverScope{nonOctCount: s.nonOctCount})
}

// Pop reverts all assertions made since the matching Push.
func (s *Solver) Pop() {
	if len(s.stack) == 0 {
		return
	}
	sc := s.stack[len(s.stack)-1]
	s.stack = s.stack[:len(s.stack)-1]
	s.nonOctCount = sc.nonOctCount
	s.oct.Pop()
	s.simp.Pop()
}

// Assert adds a linear constraint to the current scope.
func (s *Solver) Assert(c Constraint) {
	// Always register in Simplex so switching from octagon-only to general linear is seamless.
	terms := make([]Term, len(c.Terms))
	for i, lt := range c.Terms {
		terms[i] = Term{Var: s.simp.Var(lt.Var), Coeff: lt.Coeff}
	}
	switch c.Op {
	case OpLE:
		s.simp.AssertLE(terms, c.RHS, false)
	case OpLT:
		s.simp.AssertLE(terms, c.RHS, true)
	case OpGE:
		s.simp.AssertGE(terms, c.RHS, false)
	case OpGT:
		s.simp.AssertGE(terms, c.RHS, true)
	case OpEQ:
		s.simp.AssertEQ(terms, c.RHS)
	}

	// Also mirror into Octagon if this constraint is octagonal.
	if !s.tryAssertOctagon(c) {
		s.nonOctCount++
	}
}

// tryAssertOctagon attempts to encode c into the Octagon DBM.
// Returns true iff c is purely octagonal with unit ±1 coefficients.
func (s *Solver) tryAssertOctagon(c Constraint) bool {
	// Combine duplicate vars.
	comb := make(map[string]Rat, len(c.Terms))
	for _, lt := range c.Terms {
		if lt.Coeff.IsZero() {
			continue
		}
		if prev, ok := comb[lt.Var]; ok {
			sum := prev.Add(lt.Coeff)
			if sum.IsZero() {
				delete(comb, lt.Var)
			} else {
				comb[lt.Var] = sum
			}
		} else {
			comb[lt.Var] = lt.Coeff
		}
	}
	if len(comb) == 0 || len(comb) > 2 {
		return false
	}

	type kv struct {
		name string
		sgn  int
	}
	var items []kv
	for name, r := range comb {
		if r.Cmp(RatOne) == 0 {
			items = append(items, kv{name: name, sgn: 1})
		} else if r.Cmp(RatNeg1) == 0 {
			items = append(items, kv{name: name, sgn: -1})
		} else {
			return false
		}
	}

	rhs := c.RHS.Float64()
	assertDir := func(signFlip int, bound float64, strict bool) {
		if len(items) == 1 {
			v := s.oct.Var(items[0].name)
			if items[0].sgn*signFlip > 0 {
				s.oct.AssertUpper(v, bound, strict)
			} else {
				s.oct.AssertLower(v, -bound, strict)
			}
			return
		}
		v1 := s.oct.Var(items[0].name)
		v2 := s.oct.Var(items[1].name)
		s.oct.AssertOctagon(items[0].sgn*signFlip, v1, items[1].sgn*signFlip, v2, bound, strict)
	}

	switch c.Op {
	case OpLE:
		assertDir(1, rhs, false)
	case OpLT:
		assertDir(1, rhs, true)
	case OpGE:
		assertDir(-1, -rhs, false)
	case OpGT:
		assertDir(-1, -rhs, true)
	case OpEQ:
		assertDir(1, rhs, false)
		assertDir(-1, -rhs, false)
	}
	return true
}

// Check decides whether all currently asserted constraints are satisfiable.
func (s *Solver) Check() Status {
	if s.nonOctCount == 0 {
		return s.oct.Check()
	}
	return s.simp.Check()
}

// Model extracts a concrete satisfying assignment if the constraints are Sat.
func (s *Solver) Model() (Model, bool) {
	if s.nonOctCount == 0 {
		fm, ok := s.oct.Model()
		if !ok {
			return Model{}, false
		}
		rm := make(map[string]Rat, len(fm))
		for k, v := range fm {
			rm[k] = RatFloat(v)
		}
		return Model{Floats: fm, Rats: rm}, true
	}
	rm, ok := s.simp.ModelRat()
	if !ok {
		return Model{}, false
	}
	fm := make(map[string]float64, len(rm))
	for k, r := range rm {
		fm[k] = r.Float64()
	}
	return Model{Floats: fm, Rats: rm}, true
}

// Prove checks whether the currently asserted premises mathematically imply goal.
// If proved, returns (true, Model{}).
// If not proved, returns (false, counterexample) where counterexample satisfies
// all premises AND violates goal.
func (s *Solver) Prove(goal Constraint) (bool, Model) {
	if goal.Op == OpEQ {
		// To prove lhs == rhs, refute both (lhs < rhs) and (lhs > rhs).
		if ok, ce := s.Prove(Constraint{Terms: goal.Terms, Op: OpLE, RHS: goal.RHS}); !ok {
			return false, ce
		}
		return s.Prove(Constraint{Terms: goal.Terms, Op: OpGE, RHS: goal.RHS})
	}

	s.Push()
	defer s.Pop()

	neg := Constraint{
		Terms: goal.Terms,
		Op:    goal.Op.Negate(),
		RHS:   goal.RHS,
	}
	s.Assert(neg)
	if s.Check() == Unsat {
		return true, Model{}
	}
	ce, _ := s.Model()
	return false, ce
}

// ProveAll checks whether every goal in goals is implied by the current premises.
// Returns (true, -1, Model{}) if all are proved, or (false, idx, counterexample)
// for the first unproved goal.
func (s *Solver) ProveAll(goals ...Constraint) (bool, int, Model) {
	for i, g := range goals {
		if ok, ce := s.Prove(g); !ok {
			return false, i, ce
		}
	}
	return true, -1, Model{}
}
