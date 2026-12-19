package prover

import (
	"strings"
	"testing"
)

func TestPositiveContracts(t *testing.T) {
	src := `package positive

import "math"

//syubil:requires finite(lo) && finite(hi) && lo <= hi
//syubil:ensures finite(result) && result >= lo && result <= hi
//syubil:no_nan
func ClampWithNaNGuard(x, lo, hi float64) float64 {
	if math.IsNaN(x) || math.IsInf(x, 0) {
		return lo
	}
	if x < lo {
		return lo
	}
	if x > hi {
		return hi
	}
	return x
}

//prove:requires finite(x) && finite(lo) && finite(hi) && lo <= hi
//prove:ensures finite(result) && lo <= result <= hi
//prove:no_nan
func ClampPrecondition(x, lo, hi float64) float64 {
	if x < lo {
		return lo
	}
	if x > hi {
		return hi
	}
	return x
}

//syubil:requires finite(a) && finite(d)
//syubil:no_div_zero
//syubil:no_nan
func SafeDiv(a, d float64) float64 {
	if d == 0 {
		return 0
	}
	return a / d
}

//syubil:no_div_zero
func SafeIntDiv(a, d int) int {
	if d == 0 {
		return 0
	}
	return a / d
}

//syubil:requires finite(mach) && mach >= 0 && mach <= 0.95
//syubil:no_nan
//syubil:no_div_zero
func PrandtlGlauert(mach float64) float64 {
	beta := math.Sqrt(1.0 - mach*mach)
	if beta == 0 {
		return 1.0
	}
	return 1.0 / beta
}

//syubil:requires finite(x) && x >= -1 && x <= 1
//syubil:no_nan
func SafeAcos(x float64) float64 {
	return math.Acos(x)
}

//syubil:requires finite(x) && x > 0
//syubil:no_nan
func SafeLog(x float64) float64 {
	return math.Log(x)
}

//syubil:no_oob
func SumForLoop(s []float64) float64 {
	sum := 0.0
	for i := 0; i < len(s); i++ {
		sum += s[i]
	}
	return sum
}

//syubil:no_oob
func SumRangeLoop(s []float64) float64 {
	sum := 0.0
	for i := range s {
		sum += s[i]
	}
	return sum
}

//syubil:requires 0 <= lo && lo <= hi && hi <= len(s)
//syubil:no_oob
func SliceWindow(s []float64, lo, hi int) []float64 {
	return s[lo:hi]
}

//syubil:no_nil
func SafeDeref(p *int) int {
	if p == nil {
		return 0
	}
	return *p
}

//syubil:requires finite(x)
//syubil:ensures finite(result) && result >= -1 && result <= 1
//syubil:no_nan
func InterprocClampedAcos(x float64) float64 {
	u := ClampPrecondition(x, -1.0, 1.0)
	_ = math.Acos(u)
	return u
}
`
	rep, err := VerifySource("positive.go", src)
	if err != nil {
		t.Fatalf("VerifySource: %v", err)
	}
	if !rep.OK() {
		for _, f := range rep.Findings() {
			t.Errorf("unexpected failure: %s", f.String())
		}
		t.Fatalf("expected all %d contracts to pass, %d failed", rep.TotalContracts, rep.FailedContracts)
	}
	if rep.ProvedContracts != 12 {
		t.Fatalf("ProvedContracts = %d, want 12", rep.ProvedContracts)
	}
}

func TestNegativeContractsCatchRealBugs(t *testing.T) {
	tests := []struct {
		name        string
		src         string
		wantKind    string
		wantWitness string
	}{
		{
			name: "buggy clamp allows NaN bypass",
			src: `package neg
//syubil:requires finite(lo) && finite(hi) && lo <= hi
//syubil:ensures finite(result) && result >= lo && result <= hi
//syubil:no_nan
func BuggyClamp(x, lo, hi float64) float64 {
	if x < lo {
		return lo
	}
	if x > hi {
		return hi
	}
	return x
}`,
			wantKind:    "no_nan",
			wantWitness: "NaN",
		},
		{
			name: "sqrt domain violation when Mach >= 1",
			src: `package neg
import "math"
//syubil:requires finite(Mach) && Mach >= 0 && Mach <= 1.2
//syubil:no_nan
func BadPrandtl(Mach float64) float64 {
	return math.Sqrt(1.0 - Mach*Mach)
}`,
			wantKind:    "no_nan",
			wantWitness: "Mach",
		},
		{
			name: "unguarded float division by zero",
			src: `package neg
//syubil:requires finite(a) && finite(d)
//syubil:no_div_zero
func BadDiv(a, d float64) float64 {
	return a / d
}`,
			wantKind:    "no_div_zero",
			wantWitness: "d = 0",
		},
		{
			name: "unguarded integer division by zero",
			src: `package neg
//syubil:no_div_zero
func BadIntDiv(a, d int) int {
	return a / d
}`,
			wantKind:    "no_div_zero",
			wantWitness: "d = 0",
		},
		{
			name: "slice OOB missing lower bound",
			src: `package neg
//syubil:requires i < len(s)
//syubil:no_oob
func BadOOBLower(s []float64, i int) float64 {
	return s[i]
}`,
			wantKind:    "no_oob",
			wantWitness: "i = -1",
		},
		{
			name: "slice OOB off-by-one upper bound",
			src: `package neg
//syubil:requires 0 <= i && i <= len(s)
//syubil:no_oob
func BadOOBUpper(s []float64, i int) float64 {
	return s[i]
}`,
			wantKind:    "no_oob",
			wantWitness: "len(s)",
		},
		{
			name: "nil pointer dereference",
			src: `package neg
//syubil:no_nil
func BadDeref(p *int) int {
	return *p
}`,
			wantKind:    "no_nil",
			wantWitness: "p = nil",
		},
		{
			name: "inter-procedural precondition violation",
			src: `package neg
import "math"
//syubil:requires finite(x) && x >= 0
//syubil:no_nan
func SafeSqrt(x float64) float64 {
	return math.Sqrt(x)
}

//syubil:requires finite(y)
func BadCaller(y float64) float64 {
	return SafeSqrt(y)
}`,
			wantKind:    "requires",
			wantWitness: "y =",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			rep, err := VerifySource("neg.go", tc.src)
			if err != nil {
				t.Fatalf("VerifySource: %v", err)
			}
			if rep.OK() {
				t.Fatalf("expected failure for %s, but all contracts passed", tc.name)
			}
			findings := rep.Findings()
			matched := false
			for _, f := range findings {
				if f.Kind == tc.wantKind && strings.Contains(f.Counterexample, tc.wantWitness) {
					matched = true
					break
				}
			}
			if !matched {
				t.Fatalf("expected finding kind=%q with witness containing %q; got %+v", tc.wantKind, tc.wantWitness, findings)
			}
		})
	}
}

func BenchmarkProveSuite(b *testing.B) {
	src := `package bench

import "math"

//syubil:requires finite(lo) && finite(hi) && lo <= hi
//syubil:ensures finite(result) && result >= lo && result <= hi
//syubil:no_nan
func Clamp(x, lo, hi float64) float64 {
	if math.IsNaN(x) || math.IsInf(x, 0) {
		return lo
	}
	if x < lo {
		return lo
	}
	if x > hi {
		return hi
	}
	return x
}

//syubil:requires finite(a) && finite(d)
//syubil:no_div_zero
//syubil:no_nan
func SafeDiv(a, d float64) float64 {
	if d == 0 {
		return 0
	}
	return a / d
}

//syubil:requires finite(mach) && mach >= 0 && mach <= 0.95
//syubil:no_nan
//syubil:no_div_zero
func PrandtlGlauert(mach float64) float64 {
	beta := math.Sqrt(1.0 - mach*mach)
	if beta == 0 {
		return 1.0
	}
	return 1.0 / beta
}

//syubil:no_oob
func SumSlice(s []float64) float64 {
	sum := 0.0
	for i := 0; i < len(s); i++ {
		sum += s[i]
	}
	return sum
}

//syubil:no_nil
func SafeDeref(p *int) int {
	if p == nil {
		return 0
	}
	return *p
}
`
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		rep, err := VerifySource("bench.go", src)
		if err != nil || !rep.OK() {
			b.Fatalf("VerifySource failed: err=%v rep=%+v", err, rep)
		}
	}
}
