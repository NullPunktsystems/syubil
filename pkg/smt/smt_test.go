package smt

import (
	"math"
	"sync"
	"testing"
)

func TestRatArithmeticAndOverflow(t *testing.T) {
	a := RatFrac(2, 3)
	b := RatFrac(3, 4)
	if got := a.Add(b); got.Cmp(RatFrac(17, 12)) != 0 {
		t.Fatalf("2/3 + 3/4 = %s, want 17/12", got)
	}
	if got := a.Sub(b); got.Cmp(RatFrac(-1, 12)) != 0 {
		t.Fatalf("2/3 - 3/4 = %s, want -1/12", got)
	}
	if got := a.Mul(b); got.Cmp(RatFrac(1, 2)) != 0 {
		t.Fatalf("2/3 * 3/4 = %s, want 1/2", got)
	}
	if got := a.Div(b); got.Cmp(RatFrac(8, 9)) != 0 {
		t.Fatalf("2/3 / 3/4 = %s, want 8/9", got)
	}

	// Overflow into big.Rat transparently.
	bigA := RatInt(math.MaxInt64 / 2)
	bigB := RatInt(math.MaxInt64 / 2)
	prod := bigA.Mul(bigB)
	if prod.Sign() <= 0 {
		t.Fatalf("expected positive product on int64 overflow, got %s", prod)
	}
	if back := prod.Div(bigA); back.Cmp(bigB) != 0 {
		t.Fatalf("overflow round-trip failed: got %s, want %s", back, bigB)
	}
}

func TestOctagonMidpointAndStrongClosure(t *testing.T) {
	// lo <= mid && mid <= hi => lo <= hi
	s := NewSolver()
	s.Assert(LE(0, TI(1, "lo"), TI(-1, "mid"))) // lo - mid <= 0
	s.Assert(LE(0, TI(1, "mid"), TI(-1, "hi"))) // mid - hi <= 0

	proved, ce := s.Prove(LE(0, TI(1, "lo"), TI(-1, "hi")))
	if !proved {
		t.Fatalf("expected lo <= hi to be proved, got counterexample %s", ce)
	}

	// Strong closure: x + y <= 2 && x - y <= 4 => x <= 3
	s2 := NewSolver()
	s2.Assert(LE(2, TI(1, "x"), TI(1, "y")))
	s2.Assert(LE(4, TI(1, "x"), TI(-1, "y")))
	if ok, ce := s2.Prove(LE(3, TI(1, "x"))); !ok {
		t.Fatalf("expected x <= 3 via strong closure, got ce=%s", ce)
	}
	// x <= 2 is NOT implied (e.g. x=3, y=-1 satisfies x+y=2 <= 2 and x-y=4 <= 4).
	if ok, ce := s2.Prove(LE(2, TI(1, "x"))); ok {
		t.Fatalf("expected x <= 2 to be refutable, but was proved")
	} else {
		x, y := ce.Floats["x"], ce.Floats["y"]
		if !(x+y <= 2+1e-9 && x-y <= 4+1e-9 && x > 2) {
			t.Fatalf("invalid counterexample for x <= 2: %s", ce)
		}
	}
}

func TestOctagonStrictAndPushPop(t *testing.T) {
	o := NewOctagon()
	x := o.Var("x")
	y := o.Var("y")

	o.AssertDiff(x, y, 0, true) // x < y
	if o.Check() != Sat {
		t.Fatalf("expected x < y to be Sat")
	}
	m, ok := o.Model()
	if !ok || !(m["x"] < m["y"]) {
		t.Fatalf("expected concrete model with x < y, got %v (ok=%v)", m, ok)
	}

	o.Push()
	o.AssertDiff(y, x, 0, false) // y <= x contradicts x < y
	if o.Check() != Unsat {
		t.Fatalf("expected x < y && y <= x to be Unsat")
	}
	o.Pop()

	if o.Check() != Sat {
		t.Fatalf("expected Sat after Pop")
	}
}

func TestSimplexSliceOffsetLengthCap(t *testing.T) {
	// offset >= 0 && length >= 0 && offset + length <= cap => offset <= cap && length <= cap
	s := NewSolver()
	s.Assert(GE(0, TI(1, "offset")))
	s.Assert(GE(0, TI(1, "length")))
	s.Assert(LE(0, TI(1, "offset"), TI(1, "length"), TI(-1, "cap")))

	ok, idx, ce := s.ProveAll(
		LE(0, TI(1, "offset"), TI(-1, "cap")),
		LE(0, TI(1, "length"), TI(-1, "cap")),
		GE(0, TI(1, "cap")),
	)
	if !ok {
		t.Fatalf("goal %d failed to prove, ce=%s", idx, ce)
	}

	// Unproved claim: offset + length < cap (fails when offset + length == cap).
	ok, ce = s.Prove(LT(0, TI(1, "offset"), TI(1, "length"), TI(-1, "cap")))
	if ok {
		t.Fatalf("expected strict offset + length < cap to be refutable")
	}
	if ce.Floats["offset"]+ce.Floats["length"] != ce.Floats["cap"] {
		t.Fatalf("counterexample should satisfy offset+length == cap, got %s", ce)
	}
}

func TestSimplexMassBudgetAndConvexLerp(t *testing.T) {
	// x >= 0, y >= 0, z >= 0, x + y <= maxMass, maxMass <= 100 => x + y <= 100
	s := NewSolver()
	s.Assert(GE(0, TI(1, "x")))
	s.Assert(GE(0, TI(1, "y")))
	s.Assert(LE(0, TI(1, "x"), TI(1, "y"), TI(-1, "maxMass")))
	s.Assert(LE(100, TI(1, "maxMass")))

	if ok, ce := s.Prove(LE(100, TI(1, "x"), TI(1, "y"))); !ok {
		t.Fatalf("expected x + y <= 100 to be proved, ce=%s", ce)
	}

	// Lerp invariant: for any concrete interval [min, max] = [10, 50],
	// 0 <= t <= 1 && lerp == 10 + 40*t => 10 <= lerp <= 50.
	lerp := NewSolver()
	lerp.Assert(GE(0, TI(1, "t")))
	lerp.Assert(LE(1, TI(1, "t")))
	lerp.Assert(EQ(10, TI(1, "lerp"), TI(-40, "t"))) // lerp - 40*t == 10

	if ok, idx, ce := lerp.ProveAll(
		GE(10, TI(1, "lerp")),
		LE(50, TI(1, "lerp")),
	); !ok {
		t.Fatalf("lerp bound %d not proved, ce=%s", idx, ce)
	}

	// Without t <= 1, lerp <= 50 MUST fail with a concrete counterexample where t > 1.
	badLerp := NewSolver()
	badLerp.Assert(GE(0, TI(1, "t")))
	badLerp.Assert(EQ(10, TI(1, "lerp"), TI(-40, "t")))
	ok, ce := badLerp.Prove(LE(50, TI(1, "lerp")))
	if ok {
		t.Fatalf("expected unbounded lerp <= 50 to fail")
	}
	if !(ce.Floats["t"] > 1 && ce.Floats["lerp"] > 50) {
		t.Fatalf("expected counterexample with t > 1 and lerp > 50, got %s", ce)
	}
}

func TestSimplexStrictModelExtraction(t *testing.T) {
	// 4 < x < 5 && 2*x + y == 10 && y > 0
	s := NewSolver()
	s.Assert(GT(4, TI(1, "x")))
	s.Assert(LT(5, TI(1, "x")))
	s.Assert(EQ(10, TI(2, "x"), TI(1, "y")))
	s.Assert(GT(0, TI(1, "y")))

	if s.Check() != Sat {
		t.Fatalf("expected Sat")
	}
	m, ok := s.Model()
	if !ok {
		t.Fatalf("expected concrete model")
	}
	x := m.Rats["x"]
	y := m.Rats["y"]
	if !(x.Cmp(RatInt(4)) > 0 && x.Cmp(RatInt(5)) < 0) {
		t.Fatalf("expected 4 < x < 5, got x=%s", x)
	}
	if sum := x.Mul(RatInt(2)).Add(y); sum.Cmp(RatInt(10)) != 0 {
		t.Fatalf("expected 2*x + y == 10, got %s", sum)
	}
	if !(y.Sign() > 0) {
		t.Fatalf("expected y > 0, got y=%s", y)
	}
}

func TestSimplexPushPopNested(t *testing.T) {
	s := NewSolver()
	s.Assert(GE(0, TI(1, "a")))
	s.Assert(GE(0, TI(1, "b")))
	s.Assert(LE(10, TI(1, "a"), TI(1, "b"), TI(1, "c")))

	s.Push()
	s.Assert(GE(6, TI(1, "a")))
	s.Assert(GE(6, TI(1, "b")))
	s.Assert(GE(0, TI(1, "c")))
	if s.Check() != Unsat {
		t.Fatalf("expected Unsat when a>=6, b>=6, c>=0, a+b+c<=10")
	}
	s.Pop()

	// After Pop, adding a==5, b==5, c==0 must be Sat.
	s.Push()
	s.Assert(EQ(5, TI(1, "a")))
	s.Assert(EQ(5, TI(1, "b")))
	s.Assert(EQ(0, TI(1, "c")))
	if s.Check() != Sat {
		t.Fatalf("expected Sat after Pop")
	}
	s.Pop()
}

func TestSolverConcurrentRace(t *testing.T) {
	var wg sync.WaitGroup
	for g := 0; g < 8; g++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			s := NewSolver()
			s.Assert(GE(0, TI(1, "off")))
			s.Assert(GE(0, TI(1, "n")))
			s.Assert(LE(0, TI(1, "off"), TI(1, "n"), TI(-1, "cap")))
			if ok, _ := s.Prove(LE(0, TI(1, "off"), TI(-1, "cap"))); !ok {
				t.Errorf("goroutine %d failed proof", id)
			}
		}(g)
	}
	wg.Wait()
}

func BenchmarkOctagonCheck(b *testing.B) {
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		o := NewOctagon()
		lo := o.Var("lo")
		mid := o.Var("mid")
		hi := o.Var("hi")
		x := o.Var("x")
		o.AssertDiff(lo, mid, 0, false)
		o.AssertDiff(mid, hi, 0, false)
		o.AssertDiff(lo, x, 0, false)
		o.AssertDiff(x, hi, 0, false)
		o.Push()
		o.AssertDiff(hi, lo, 0, true) // hi < lo -> Unsat
		if o.Check() != Unsat {
			b.Fatal("expected Unsat")
		}
		o.Pop()
	}
}

func BenchmarkSimplexCheck(b *testing.B) {
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		s := NewSimplex()
		off := s.Var("offset")
		ln := s.Var("length")
		cp := s.Var("cap")
		s.AssertGE([]Term{{Var: off, Coeff: RatOne}}, RatZero, false)
		s.AssertGE([]Term{{Var: ln, Coeff: RatOne}}, RatZero, false)
		s.AssertLE([]Term{{Var: off, Coeff: RatOne}, {Var: ln, Coeff: RatOne}, {Var: cp, Coeff: RatNeg1}}, RatZero, false)
		s.Push()
		s.AssertGE([]Term{{Var: off, Coeff: RatOne}, {Var: cp, Coeff: RatNeg1}}, RatZero, true)
		if s.Check() != Unsat {
			b.Fatal("expected Unsat")
		}
		s.Pop()
	}
}
