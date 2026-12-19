package prover

import "testing"

func TestIEEE754NaNBranchRefinementSoundness(t *testing.T) {
	tests := []struct {
		name       string
		src        string
		wantProved bool
	}{
		{
			name: "false_branch_of_lt_preserves_NaN",
			src: `package p
//syubil:ensures !nan(result)
func Bad(x float64) float64 {
	if x < 0 {
		return 0
	}
	return x // x may still be NaN!
}
`,
			wantProved: false,
		},
		{
			name: "self_eq_x_eq_x_eliminates_NaN",
			src: `package p
//syubil:ensures !nan(result)
func Good(x float64) float64 {
	if x == x {
		return x
	}
	return 0
}
`,
			wantProved: true,
		},
		{
			name: "math_IsNaN_false_branch_eliminates_NaN",
			src: `package p
import "math"
//syubil:ensures !nan(result)
func Good(x float64) float64 {
	if math.IsNaN(x) {
		return 0
	}
	return x
}
`,
			wantProved: true,
		},
		{
			name: "not_geq_includes_NaN",
			src: `package p
//syubil:ensures !nan(result)
func Bad(x float64) float64 {
	if !(x >= 0) {
		return x // x may be NaN!
	}
	return 0
}
`,
			wantProved: false,
		},
		{
			name: "unbounded_finite_div_catches_overflow_inf_under_no_nan",
			src: `package p
//syubil:requires finite(a) && finite(d)
//syubil:no_nan
func OverflowDiv(a, d float64) float64 {
	if d == 0 {
		return 0
	}
	return a / d // 1e308 / 1e-308 == +Inf!
}
`,
			wantProved: false,
		},
		{
			name: "counted_loop_post_loop_code_stays_reachable",
			src: `package p
//syubil:no_div_zero
func PostLoopDivZero(d int) int {
	for i := 0; i < 10; i++ {
		_ = i
	}
	return 100 / d // MUST NOT be silently skipped as unreachable!
}
`,
			wantProved: false,
		},
		{
			name: "loop_mutation_invalidates_pre_loop_value",
			src: `package p
//syubil:no_div_zero
func LoopMutatesDivisor(n int) int {
	x := 2
	for i := 0; i < n; i++ {
		x--
	}
	return 10 / x // x can reach 0!
}
`,
			wantProved: false,
		},
		{
			name: "inc_invalidates_smt_linear_facts",
			src: `package p
//syubil:requires x == 0
//syubil:ensures result == 0
func IncKillsSMT(x int) int {
	x++
	return x // x is 1, NOT 0! Stale SMT fact x==0 must NOT cause ex-falso proof!
}
`,
			wantProved: false,
		},
		{
			name: "math_Inf_neg1_is_not_positive",
			src: `package p
import "math"
//syubil:ensures result > 0
func NegInf() float64 {
	return math.Inf(-1)
}
`,
			wantProved: false,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			rep, err := VerifySource("sound.go", tc.src)
			if err != nil {
				t.Fatalf("VerifySource: %v", err)
			}
			if rep.OK() != tc.wantProved {
				t.Fatalf("OK() = %v, want %v; findings: %+v", rep.OK(), tc.wantProved, rep.Findings())
			}
		})
	}
}
