package prover

import (
	"strings"
	"testing"
)

func TestNoOverflowProver(t *testing.T) {
	src := `package arith

//syubil:requires 0 <= a && a <= 1000000 && 0 <= b && b <= 1000000
//syubil:no_overflow
func SafeAdd32(a, b int32) int32 {
	return a + b
}

//syubil:no_overflow
func SafeWidenAdd(a, b int32) int64 {
	return int64(a) + int64(b)
}

//syubil:requires 0 <= a && a <= 10000 && 0 <= b && b <= 10000
//syubil:no_overflow
func SafeMul64(a, b int64) int64 {
	return a * b
}

//syubil:requires 0 <= x && x <= 2147483647
//syubil:no_overflow
func SafeNarrowCast(x int64) int32 {
	return int32(x)
}

//syubil:no_overflow
func BadAdd64(a, b int64) int64 {
	return a + b
}

//syubil:no_overflow
func BadSubUint32(a, b uint32) uint32 {
	return a - b
}

//syubil:no_overflow
func BadMul32(a, b int32) int32 {
	return a * b
}

//syubil:no_overflow
func BadNarrowInt32(x int64) int32 {
	return int32(x)
}

//syubil:no_overflow
func BadSignCastUint32(x int64) uint32 {
	return uint32(x)
}

//syubil:no_overflow
func BadAddUint64(a uint64) uint64 {
	return a + 1
}
`
	rep, err := VerifySource("arith.go", src)
	if err != nil {
		t.Fatalf("VerifySource: %v", err)
	}

	byFunc := make(map[string]FuncResult)
	for _, pkg := range rep.Packages {
		for _, fn := range pkg.Functions {
			byFunc[fn.FuncName] = fn
		}
	}

	for _, safe := range []string{"SafeAdd32", "SafeWidenAdd", "SafeMul64", "SafeNarrowCast"} {
		fn, ok := byFunc[safe]
		if !ok {
			t.Fatalf("missing function %s in report", safe)
		}
		if !fn.Proved {
			t.Errorf("expected %s to be PROVED, got findings: %+v", safe, fn.Findings)
		}
	}

	wantFail := map[string]string{
		"BadAdd64":          "a = MaxInt64, b = 1",
		"BadSubUint32":      "a = 0, b = 1",
		"BadMul32":          "MaxInt32",
		"BadNarrowInt32":    "x = -2147483649",
		"BadSignCastUint32": "x = -1",
		"BadAddUint64":      "MaxUint64",
	}
	for name, wantWitness := range wantFail {
		fn, ok := byFunc[name]
		if !ok {
			t.Fatalf("missing function %s in report", name)
		}
		if fn.Proved {
			t.Errorf("expected %s to FAIL no_overflow, but it was proved", name)
			continue
		}
		if len(fn.Findings) == 0 || fn.Findings[0].Kind != "no_overflow" {
			t.Errorf("%s: expected no_overflow finding, got %+v", name, fn.Findings)
			continue
		}
		if !strings.Contains(fn.Findings[0].Counterexample, wantWitness) {
			t.Errorf("%s: expected counterexample containing %q, got %q", name, wantWitness, fn.Findings[0].Counterexample)
		}
	}
}
