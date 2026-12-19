package domain

import (
	"math"
	"testing"
)

func TestFloatIntervalArithmetic(t *testing.T) {
	// 0 / 0 must set MayNaN.
	zero := FloatConst(0)
	q := zero.Div(zero)
	if !q.MayNaN {
		t.Fatalf("0/0 must have MayNaN=true, got %v", q)
	}

	// +Inf - +Inf must set MayNaN.
	posInf := FloatConst(math.Inf(1))
	diff := posInf.Sub(posInf)
	if !diff.MayNaN {
		t.Fatalf("+Inf - +Inf must have MayNaN=true, got %v", diff)
	}

	// Sqrt of negative may be NaN.
	negRange := FloatRange(-1, 4)
	if !negRange.Sqrt().MayNaN {
		t.Fatalf("Sqrt([-1,4]) must have MayNaN=true")
	}

	// Sqrt of [0, 4] is finite in [0, 2+eps].
	posSqrt := FloatRange(0, 4).Sqrt()
	if !posSqrt.IsFinite() || posSqrt.Min < 0 || posSqrt.Max < 2 {
		t.Fatalf("Sqrt([0,4]) = %v, want finite containing [0,2]", posSqrt)
	}

	// Acos outside [-1, 1] sets MayNaN; inside [-1, 1] is finite.
	if !FloatRange(-1.1, 0.5).Acos().MayNaN {
		t.Fatalf("Acos([-1.1,0.5]) must set MayNaN")
	}
	unitAcos := FloatRange(-1, 1).Acos()
	if !unitAcos.IsFinite() {
		t.Fatalf("Acos([-1,1]) must be finite, got %v", unitAcos)
	}

	// Log(0) sets MayNegInf; Log([1, e]) is finite.
	if !FloatRange(0, 2).Log().MayNegInf {
		t.Fatalf("Log([0,2]) must set MayNegInf")
	}
	if !FloatRange(1, 10).Log().IsFinite() {
		t.Fatalf("Log([1,10]) must be finite")
	}
}

func TestIntIntervalOverflowSafety(t *testing.T) {
	big := IntConst(math.MaxInt64)
	sum := big.Add(IntConst(1))
	if sum.Min != math.MinInt64 || sum.Max != math.MaxInt64 {
		t.Fatalf("MaxInt64 + 1 must widen to IntTop, got %v", sum)
	}

	minInt := IntConst(math.MinInt64)
	neg := minInt.Neg()
	if neg.Min != math.MinInt64 || neg.Max != math.MaxInt64 {
		t.Fatalf("-MinInt64 must widen to IntTop, got %v", neg)
	}

	divZero := IntRange(1, 10).Div(IntRange(-1, 1))
	if divZero.Min != math.MinInt64 || divZero.Max != math.MaxInt64 {
		t.Fatalf("div by interval containing 0 must widen to IntTop, got %v", divZero)
	}
}

func TestRelGraphSymbolicClampAndSliceBounds(t *testing.T) {
	// Branch 1: x < lo -> result = lo, given lo <= hi
	b1 := NewRelGraph()
	b1.AddLE("lo", "hi")
	b1.AddLT("x", "lo")
	b1.Assign("result", "lo")

	// Branch 2: x > hi -> result = hi, given lo <= hi
	b2 := NewRelGraph()
	b2.AddLE("lo", "hi")
	b2.AddLT("hi", "x")
	b2.Assign("result", "hi")

	// Branch 3: lo <= x <= hi -> result = x
	b3 := NewRelGraph()
	b3.AddLE("lo", "hi")
	b3.AddLE("lo", "x")
	b3.AddLE("x", "hi")
	b3.Assign("result", "x")

	joined := b1.Join(b2).Join(b3)
	if !joined.ProvesLE("lo", "result") {
		t.Fatalf("joined graph failed to prove lo <= result")
	}
	if !joined.ProvesLE("result", "hi") {
		t.Fatalf("joined graph failed to prove result <= hi")
	}

	// Slice bounds: 0 <= i < len(s)
	g := NewRelGraph()
	g.AddLE("0", "i")
	g.AddLT("i", "len(s)")
	if !g.ProvesLE("0", "i") || !g.ProvesLT("i", "len(s)") {
		t.Fatalf("failed to prove 0 <= i < len(s)")
	}
	if g.AddLE("len(s)", "i") {
		t.Fatalf("expected contradiction when adding len(s) <= i to i < len(s)")
	}
}

func TestRelGraphKillPreservesTransitivity(t *testing.T) {
	g := NewRelGraph()
	g.AddLE("a", "tmp")
	g.AddLT("tmp", "b")
	g.Kill("tmp")
	if !g.ProvesLT("a", "b") {
		t.Fatalf("Kill(tmp) should preserve a < b")
	}
}

func TestNullabilityLattice(t *testing.T) {
	if NullNonNil.Join(NullNil) != NullMaybe {
		t.Fatalf("nonnil join nil must be maybe")
	}
	if NullNonNil.Meet(NullNil) != NullBottom {
		t.Fatalf("nonnil meet nil must be bottom")
	}
	if !NullNonNil.MustBeNonNil() || NullMaybe.MustBeNonNil() {
		t.Fatalf("MustBeNonNil mismatch")
	}
}
