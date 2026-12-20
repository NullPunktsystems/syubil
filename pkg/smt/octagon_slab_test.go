package smt

import (
	"fmt"
	"math"
	"testing"
)

func TestOctagonGeometricGrowAndPushPopSlab(t *testing.T) {
	oct := NewOctagon()
	// Add 24 variables (dim = 48) to exercise multiple geometric capDim doublings (8->16->32->64).
	vars := make([]int, 24)
	for i := range vars {
		vars[i] = oct.Var(fmt.Sprintf("v%d", i))
	}
	for i := 0; i < len(vars)-1; i++ {
		oct.AssertDiffRat(vars[i], vars[i+1], RatInt(1), false) // v_i - v_{i+1} <= 1
	}
	oct.AssertLowerRat(vars[len(vars)-1], RatInt(0), false)
	oct.AssertUpperRat(vars[0], RatInt(100), false)

	if oct.Check() != Sat {
		t.Fatalf("expected base constraints to be Sat")
	}

	// Deep nested Push/Pop cycles reusing the flat snapBuf arena.
	for round := 0; round < 5; round++ {
		oct.Push()
		oct.AssertUpperRat(vars[0], RatInt(-5), false)
		oct.AssertLowerRat(vars[0], RatInt(10), false)
		if oct.Check() != Unsat {
			t.Fatalf("round %d: expected inner contradiction to be Unsat", round)
		}
		oct.Pop()
		if oct.Check() != Sat {
			t.Fatalf("round %d: expected restored octagon to be Sat", round)
		}
	}

	// Exercise >64-bit big.Rat overflow cell fallback inside Octagon.
	oct.Push()
	huge := RatInt(math.MaxInt64 - 1).Mul(RatInt(4))
	oct.AssertUpperRat(vars[1], huge, false)
	if oct.Check() != Sat {
		t.Fatalf("expected huge rational bound to stay Sat")
	}
	oct.Pop()
}
