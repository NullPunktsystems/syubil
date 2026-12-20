// SPDX-License-Identifier: Apache-2.0

package prover

import (
	"strings"
	"testing"
)

func TestBoundedLoopUnrolling_BugsAndWitnesses(t *testing.T) {
	src := `package looptest

import "math"

//syubil:no_oob
func OffByOneSlice(s []int) int {
	sum := 0
	for i := 0; i <= len(s); i++ {
		sum += s[i]
	}
	return sum
}

//syubil:no_oob
func PrevIndexAtZero(s []int) int {
	sum := 0
	for i := 0; i < len(s); i++ {
		sum += s[i-1]
	}
	return sum
}

//syubil:no_oob
func RangePrevIndexAtZero(s []int) int {
	sum := 0
	for i := range s {
		sum += s[i-1]
	}
	return sum
}

//syubil:no_div_zero
func DivByLoopCounterZero(x float64, n int) float64 {
	sum := 0.0
	for i := 0; i < n; i++ {
		sum += x / float64(i)
	}
	return sum
}

//syubil:no_div_zero
func DivByLoopCounterSafe(x float64, n int) float64 {
	sum := 0.0
	for i := 1; i < n; i++ {
		sum += x / float64(i)
	}
	return sum
}

//syubil:no_nan
func SqrtInLoopNegAtZero(n int) float64 {
	sum := 0.0
	for i := 0; i < n; i++ {
		sum += math.Sqrt(float64(i - 1))
	}
	return sum
}

//syubil:no_nan
func SqrtInLoopSafeFromOne() float64 {
	last := 0.0
	for i := 1; i < 4; i++ {
		last = math.Sqrt(float64(i - 1))
	}
	return last
}

//syubil:no_oob
func SafeSmallConstantLoop(s []int) int {
	if len(s) < 3 {
		return 0
	}
	sum := 0
	for i := 0; i < 3; i++ {
		sum += s[i]
	}
	return sum
}
`
	rep, err := VerifySource("loop_unroll.go", src)
	if err != nil {
		t.Fatalf("VerifySource: %v", err)
	}
	if len(rep.Packages) != 1 {
		t.Fatalf("expected 1 package, got %d", len(rep.Packages))
	}

	byFunc := make(map[string]FuncResult)
	for _, fn := range rep.Packages[0].Functions {
		byFunc[fn.FuncName] = fn
	}

	expectFailWithIter := func(name string) {
		t.Helper()
		res, ok := byFunc[name]
		if !ok {
			t.Fatalf("missing result for %s", name)
		}
		if res.Proved {
			t.Fatalf("expected %s to fail verification, but it was PROVED", name)
		}
		foundIter := false
		for _, f := range res.Findings {
			if strings.Contains(f.Counterexample, "iter") {
				foundIter = true
			}
		}
		if !foundIter {
			t.Fatalf("expected %s finding counterexample to include concrete iteration witness, got %+v", name, res.Findings)
		}
	}

	expectProved := func(name string) {
		t.Helper()
		res, ok := byFunc[name]
		if !ok {
			t.Fatalf("missing result for %s", name)
		}
		if !res.Proved {
			t.Fatalf("expected %s to be PROVED, got findings: %+v", name, res.Findings)
		}
	}

	expectFailWithIter("OffByOneSlice")
	expectFailWithIter("PrevIndexAtZero")
	expectFailWithIter("RangePrevIndexAtZero")
	expectFailWithIter("DivByLoopCounterZero")
	expectFailWithIter("SqrtInLoopNegAtZero")

	expectProved("DivByLoopCounterSafe")
	expectProved("SqrtInLoopSafeFromOne")
	expectProved("SafeSmallConstantLoop")
}

func TestProver_InferredInterprocSummary(t *testing.T) {
	src := `package infprover

type Node struct{ V int }

// Zero //syubil: annotations on LeafDeref and MidDeref!
func LeafDeref(n *Node) int {
	return n.V
}

func MidDeref(n *Node) int {
	return LeafDeref(n)
}

func LeafDiv(a, b float64) float64 {
	return a / b
}

//syubil:no_nil
func BadNilCall(n *Node) int {
	return MidDeref(n)
}

//syubil:no_nil
func SafeNilCall(n *Node) int {
	if n == nil {
		return 0
	}
	return MidDeref(n)
}

//syubil:no_div_zero
func BadDivCall(a, b float64) float64 {
	return LeafDiv(a, b)
}

//syubil:no_div_zero
func SafeDivCall(a, b float64) float64 {
	if !(b > 0) {
		return 0
	}
	return LeafDiv(a, b)
}
`
	rep, err := VerifySource("inferred_interproc.go", src)
	if err != nil {
		t.Fatalf("VerifySource: %v", err)
	}
	byFunc := make(map[string]FuncResult)
	for _, fn := range rep.Packages[0].Functions {
		byFunc[fn.FuncName] = fn
	}

	if byFunc["BadNilCall"].Proved {
		t.Fatalf("expected BadNilCall to fail via inferred summary")
	}
	if !byFunc["SafeNilCall"].Proved {
		t.Fatalf("expected SafeNilCall to pass, got %+v", byFunc["SafeNilCall"].Findings)
	}
	if byFunc["BadDivCall"].Proved {
		t.Fatalf("expected BadDivCall to fail via inferred summary")
	}
	if !byFunc["SafeDivCall"].Proved {
		t.Fatalf("expected SafeDivCall to pass, got %+v", byFunc["SafeDivCall"].Findings)
	}
}
