package smt

import (
	"math"
	"math/rand"
	"testing"
)

func evalConstraintExact(c Constraint, m map[string]Rat) bool {
	sum := RatZero
	for _, t := range c.Terms {
		v := m[t.Var]
		sum = sum.Add(t.Coeff.Mul(v))
	}
	cmp := sum.Cmp(c.RHS)
	switch c.Op {
	case OpLE:
		return cmp <= 0
	case OpLT:
		return cmp < 0
	case OpGE:
		return cmp >= 0
	case OpGT:
		return cmp > 0
	case OpEQ:
		return cmp == 0
	default:
		return false
	}
}

func assertModelSatisfies(t *testing.T, constraints []Constraint, m Model) {
	t.Helper()
	for i, c := range constraints {
		if !evalConstraintExact(c, m.Rats) {
			t.Fatalf("model %s violates constraint #%d (%v)", m, i, c)
		}
	}
}

// TestSMTDifferentialSoundnessOracle tests 2,500+ random linear & octagonal systems:
//   - Every Sat model MUST literally satisfy 100% of constraints in exact Rat arithmetic.
//   - Every Unsat result MUST disagree with 0 random witness points.
//   - Pure octagonal systems MUST produce identical Sat/Unsat answers on Octagon and Simplex.
func TestSMTDifferentialSoundnessOracle(t *testing.T) {
	rng := rand.New(rand.NewSource(20261219))
	varNames := []string{"x0", "x1", "x2", "x3", "x4"}
	ops := []Op{OpLE, OpLT, OpGE, OpGT, OpEQ}

	satCount := 0
	unsatCount := 0

	// 1. 1,500 general multi-variable linear systems (Dual-Simplex).
	for trial := 0; trial < 1500; trial++ {
		numVars := 2 + rng.Intn(4)
		numCons := 2 + rng.Intn(8)
		s := NewSolver()
		cons := make([]Constraint, 0, numCons)

		// On half the trials, plant a guaranteed witness so we heavily test Sat + Model extraction.
		planted := make(map[string]Rat, numVars)
		usePlanted := trial%2 == 0
		if usePlanted {
			for v := 0; v < numVars; v++ {
				planted[varNames[v]] = RatFrac(int64(rng.Intn(11)-5), int64(1+rng.Intn(3)))
			}
		}

		for ci := 0; ci < numCons; ci++ {
			kTerms := 1 + rng.Intn(numVars)
			perm := rng.Perm(numVars)
			terms := make([]LinTerm, 0, kTerms)
			plantedSum := RatZero
			for j := 0; j < kTerms; j++ {
				coeff := RatFrac(int64(rng.Intn(9)-4), int64(1+rng.Intn(2)))
				if coeff.IsZero() {
					coeff = RatOne
				}
				vn := varNames[perm[j]]
				terms = append(terms, LinTerm{Var: vn, Coeff: coeff})
				if usePlanted {
					plantedSum = plantedSum.Add(coeff.Mul(planted[vn]))
				}
			}
			op := ops[rng.Intn(len(ops))]
			var rhs Rat
			if usePlanted && ci < numCons-1 {
				// Make constraint satisfied by planted witness.
				slack := RatFrac(int64(1+rng.Intn(5)), int64(1+rng.Intn(2)))
				switch op {
				case OpLE:
					rhs = plantedSum.Add(slack)
				case OpLT:
					rhs = plantedSum.Add(slack)
				case OpGE:
					rhs = plantedSum.Sub(slack)
				case OpGT:
					rhs = plantedSum.Sub(slack)
				case OpEQ:
					rhs = plantedSum
				}
			} else {
				rhs = RatFrac(int64(rng.Intn(21)-10), int64(1+rng.Intn(3)))
			}
			c := Constraint{Terms: terms, Op: op, RHS: rhs}
			cons = append(cons, c)
			s.Assert(c)
		}

		st := s.Check()
		switch st {
		case Sat:
			satCount++
			m, ok := s.Model()
			if !ok {
				t.Fatalf("trial %d: Check() == Sat but Model() returned ok=false", trial)
			}
			assertModelSatisfies(t, cons, m)
		case Unsat:
			unsatCount++
			if usePlanted {
				// Check if planted witness actually satisfied all constraints (including the last random one).
				allSat := true
				for _, c := range cons {
					if !evalConstraintExact(c, planted) {
						allSat = false
						break
					}
				}
				if allSat {
					t.Fatalf("trial %d: FALSE UNSAT! planted witness %v satisfies all constraints", trial, planted)
				}
			}
			// Sample 64 random witnesses; 0 may satisfy an Unsat system.
			for w := 0; w < 64; w++ {
				cand := make(map[string]Rat, numVars)
				for v := 0; v < numVars; v++ {
					cand[varNames[v]] = RatFrac(int64(rng.Intn(13)-6), int64(1+rng.Intn(3)))
				}
				allSat := true
				for _, c := range cons {
					if !evalConstraintExact(c, cand) {
						allSat = false
						break
					}
				}
				if allSat {
					t.Fatalf("trial %d: FALSE UNSAT! random witness %v satisfies all constraints", trial, cand)
				}
			}
		default:
			t.Fatalf("trial %d: unexpected status %v", trial, st)
		}
	}

	// 2. 1,000 pure-octagonal systems: differentially cross-check Octagon vs Simplex!
	for trial := 0; trial < 1000; trial++ {
		numVars := 2 + rng.Intn(4)
		numCons := 2 + rng.Intn(8)
		octSolver := NewSolver()
		simp := NewSimplex()
		cons := make([]Constraint, 0, numCons)

		for ci := 0; ci < numCons; ci++ {
			op := ops[rng.Intn(len(ops))]
			rhs := RatFrac(int64(rng.Intn(15)-7), int64(1+rng.Intn(3)))
			var terms []LinTerm
			v1 := rng.Intn(numVars)
			s1 := int64(1)
			if rng.Intn(2) == 0 {
				s1 = -1
			}
			terms = append(terms, TI(s1, varNames[v1]))
			if rng.Intn(3) != 0 {
				v2 := rng.Intn(numVars)
				if v2 != v1 {
					s2 := int64(1)
					if rng.Intn(2) == 0 {
						s2 = -1
					}
					terms = append(terms, TI(s2, varNames[v2]))
				}
			}
			c := Constraint{Terms: terms, Op: op, RHS: rhs}
			cons = append(cons, c)
			octSolver.Assert(c)

			sTerms := make([]Term, len(terms))
			for i, lt := range terms {
				sTerms[i] = Term{Var: simp.Var(lt.Var), Coeff: lt.Coeff}
			}
			switch op {
			case OpLE:
				simp.AssertLE(sTerms, rhs, false)
			case OpLT:
				simp.AssertLE(sTerms, rhs, true)
			case OpGE:
				simp.AssertGE(sTerms, rhs, false)
			case OpGT:
				simp.AssertGE(sTerms, rhs, true)
			case OpEQ:
				simp.AssertEQ(sTerms, rhs)
			}
		}

		if octSolver.nonOctCount != 0 {
			t.Fatalf("trial %d: expected pure octagon path, got nonOctCount=%d", trial, octSolver.nonOctCount)
		}
		octSt := octSolver.Check()
		simpSt := simp.Check()
		if octSt != simpSt {
			t.Fatalf("oct-trial %d: Octagon (%v) != Simplex (%v) on constraints %v", trial, octSt, simpSt, cons)
		}
		if octSt == Sat {
			satCount++
			m, ok := octSolver.Model()
			if !ok {
				t.Fatalf("oct-trial %d: Octagon Sat but Model() failed", trial)
			}
			assertModelSatisfies(t, cons, m)
		} else {
			unsatCount++
		}
	}

	if satCount < 500 || unsatCount < 500 {
		t.Fatalf("expected balanced Sat/Unsat coverage, got sat=%d unsat=%d", satCount, unsatCount)
	}
}

func TestOctagonExactRationalNoFloatDrift(t *testing.T) {
	// Classic IEEE-754 rounding trap: (-0.1) + (-0.2) + 0.3 = -5.55e-17 < 0 in float64,
	// but mathematically (-1/10) + (-2/10) + (3/10) == 0, so x=0, y=1/10, z=3/10 is SAT!
	s := NewSolver()
	c1 := Constraint{Terms: []LinTerm{TI(1, "x"), TI(-1, "y")}, Op: OpLE, RHS: RatFrac(-1, 10)}
	c2 := Constraint{Terms: []LinTerm{TI(1, "y"), TI(-1, "z")}, Op: OpLE, RHS: RatFrac(-2, 10)}
	c3 := Constraint{Terms: []LinTerm{TI(1, "z"), TI(-1, "x")}, Op: OpLE, RHS: RatFrac(3, 10)}
	s.Assert(c1)
	s.Assert(c2)
	s.Assert(c3)

	if s.Check() != Sat {
		t.Fatalf("expected Sat for exact zero-sum rational octagon cycle, got %v", s.Check())
	}
	m, ok := s.Model()
	if !ok {
		t.Fatalf("expected model for exact zero-sum rational octagon cycle")
	}
	assertModelSatisfies(t, []Constraint{c1, c2, c3}, m)
}

func TestRatMinInt64OverflowSafety(t *testing.T) {
	minR := RatInt(math.MinInt64)
	if minR.Sign() >= 0 {
		t.Fatalf("RatInt(MinInt64) should be negative, got %s", minR)
	}
	negMin := minR.Neg()
	if negMin.Sign() <= 0 {
		t.Fatalf("-RatInt(MinInt64) should be positive, got %s", negMin)
	}
	prod := minR.Mul(RatFrac(1, 2))
	if prod.Cmp(RatInt(math.MinInt64/2)) != 0 {
		t.Fatalf("MinInt64 * 1/2 = %s, want %d", prod, math.MinInt64/2)
	}
	sum := minR.Add(negMin)
	if !sum.IsZero() {
		t.Fatalf("MinInt64 + (-MinInt64) = %s, want 0", sum)
	}
}

func TestSimplexPushPopSoundnessFuzz(t *testing.T) {
	rng := rand.New(rand.NewSource(991122))
	vars := []string{"a", "b", "c"}
	s := NewSolver()
	base := []Constraint{
		GE(0, TI(1, "a")),
		GE(0, TI(1, "b")),
		GE(0, TI(1, "c")),
		LE(10, TI(1, "a"), TI(1, "b"), TI(1, "c")),
	}
	for _, c := range base {
		s.Assert(c)
	}

	for i := 0; i < 200; i++ {
		s.Push()
		extra := Constraint{
			Terms: []LinTerm{
				TI(int64(rng.Intn(5)-2), vars[0]),
				TI(int64(rng.Intn(5)-2), vars[1]),
				TI(int64(rng.Intn(5)-2), vars[2]),
			},
			Op:  Op(rng.Intn(5)),
			RHS: RatInt(int64(rng.Intn(21) - 10)),
		}
		s.Assert(extra)
		if s.Check() == Sat {
			m, ok := s.Model()
			if !ok {
				t.Fatalf("iter %d: Sat without model", i)
			}
			assertModelSatisfies(t, append(append([]Constraint(nil), base...), extra), m)
		}
		s.Pop()

		// Base system must ALWAYS remain Sat after Pop.
		if s.Check() != Sat {
			t.Fatalf("iter %d: base system became %v after Pop", i, s.Check())
		}
	}
}
