package domain

import (
	"math"
	"testing"
)

func floatContains(iv FloatInterval, x float64) bool {
	if math.IsNaN(x) {
		return iv.MayNaN
	}
	if math.IsInf(x, 1) {
		return iv.MayPosInf
	}
	if math.IsInf(x, -1) {
		return iv.MayNegInf
	}
	if iv.Empty {
		return false
	}
	if x == 0 && iv.ExclZero {
		return false
	}
	return x >= iv.Min && x <= iv.Max
}

func TestFloatIntervalSoundnessContainment(t *testing.T) {
	samples := []float64{
		math.NaN(), math.Inf(-1), math.Inf(1),
		-math.MaxFloat64, -1e100, -1.5, -1.0, -math.SmallestNonzeroFloat64,
		math.Copysign(0, -1), 0.0,
		math.SmallestNonzeroFloat64, 1e-100, 0.3, 1.0, 1.5, 1e100, math.MaxFloat64,
	}

	intervals := []FloatInterval{
		FloatTop(),
		FloatFiniteTop(),
		FloatNaN(),
		FloatConst(0),
		FloatConst(math.Copysign(0, -1)),
		FloatConst(math.Inf(1)),
		FloatConst(math.Inf(-1)),
		FloatRange(-2, 3),
		{Min: -2, Max: 3, ExclZero: true},
		FloatRange(0.1, 0.3),
		FloatRange(-1e308, -1e-308),
		FloatRange(1e-308, 1e308),
	}

	for _, a := range intervals {
		for _, b := range intervals {
			sumIV := a.Add(b)
			subIV := a.Sub(b)
			mulIV := a.Mul(b)
			divIV := a.Div(b)
			joinIV := a.Join(b)

			for _, x := range samples {
				if !floatContains(a, x) {
					continue
				}
				// Lattice Join axiom: a <= Join(a, b)
				if !floatContains(joinIV, x) {
					t.Fatalf("Join unsound: %v in %v but not in Join(%v, %v) = %v", x, a, a, b, joinIV)
				}
				if !floatContains(a.Neg(), -x) {
					t.Fatalf("Neg unsound: -(%v) not in Neg(%v)=%v", x, a, a.Neg())
				}
				if !floatContains(a.Sqrt(), math.Sqrt(x)) {
					t.Fatalf("Sqrt unsound: sqrt(%v)=%v not in Sqrt(%v)=%v", x, math.Sqrt(x), a, a.Sqrt())
				}
				for _, y := range samples {
					if !floatContains(b, y) {
						continue
					}
					if !floatContains(joinIV, y) {
						t.Fatalf("Join unsound: %v in %v but not in Join(%v, %v) = %v", y, b, a, b, joinIV)
					}
					if !floatContains(sumIV, x+y) {
						t.Fatalf("Add unsound: %v + %v = %v not in %v + %v = %v", x, y, x+y, a, b, sumIV)
					}
					if !floatContains(subIV, x-y) {
						t.Fatalf("Sub unsound: %v - %v = %v not in %v - %v = %v", x, y, x-y, a, b, subIV)
					}
					if !floatContains(mulIV, x*y) {
						t.Fatalf("Mul unsound: %v * %v = %v not in %v * %v = %v", x, y, x*y, a, b, mulIV)
					}
					if !floatContains(divIV, x/y) {
						t.Fatalf("Div unsound: %v / %v = %v not in %v / %v = %v", x, y, x/y, a, b, divIV)
					}
				}
			}
		}
	}
}

func TestWidenDoesNotPreserveExclZeroAcrossZero(t *testing.T) {
	// Loop decrementing x = 1.0 -> 0.5 -> 0.0: Widen([1,1], [0.5,0.5]) MUST NOT exclude zero!
	wf := FloatConst(1.0).Widen(FloatConst(0.5))
	if wf.ExcludesZero() {
		t.Fatalf("FloatInterval.Widen([1,1], [0.5,0.5]) unsoundly set ExclZero=true: %+v", wf)
	}
	wi := IntConst(2).Widen(IntConst(1))
	if wi.ExcludesZero() {
		t.Fatalf("IntInterval.Widen([2,2], [1,1]) unsoundly set ExclZero=true: %+v", wi)
	}
}

func TestRelGraphComposeNegativeUnderflowSound(t *testing.T) {
	g := NewRelGraph()
	g.AddDiff("a", "b", -math.MaxInt64, false)
	g.AddDiff("b", "c", -math.MaxInt64, false)
	// Composing -MaxInt64 + -MaxInt64 underflows int64 and must be dropped, not clamped to MinInt64.
	if b, ok := g.query("a", "c"); ok {
		t.Fatalf("expected underflowing negative diff edge to be dropped, got %+v", b)
	}
}
