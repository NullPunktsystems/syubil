// SPDX-License-Identifier: Apache-2.0

package prover

import "testing"

func TestV010ContractDirectives(t *testing.T) {
	t.Parallel()

	src := `package sample

import "fmt"

var globalCount int

//syubil:pure
func PureAdd(a, b int) int {
	return a + b
}

//syubil:pure
func ImpureGlobal(a int) int {
	globalCount++
	return a
}

//syubil:pure
func ImpureIO(a int) int {
	fmt.Println(a)
	return a
}

//syubil:no_panic
func SafeNoPanic(x int) int {
	return x + 1
}

//syubil:no_panic
func BadPanic(x int) int {
	if x < 0 {
		panic("negative")
	}
	return x
}

//syubil:requires x <= 1000
//syubil:invariant x >= 0
func KeepInvariant(x int) int {
	x = x + 1
	return x
}

//syubil:invariant x >= 0
func BreakInvariant(x int) int {
	x = -1
	return x
}
`
	rep, err := VerifySource("sample.go", src)
	if err != nil {
		t.Fatalf("VerifySource: %v", err)
	}

	failed := make(map[string]string)
	for _, f := range rep.Findings() {
		failed[f.FuncName] = f.Kind
	}

	if _, bad := failed["PureAdd"]; bad {
		t.Errorf("PureAdd unexpectedly failed: %v", failed["PureAdd"])
	}
	if failed["ImpureGlobal"] != "pure" {
		t.Errorf("ImpureGlobal expected pure failure, got %q", failed["ImpureGlobal"])
	}
	if failed["ImpureIO"] != "pure" {
		t.Errorf("ImpureIO expected pure failure, got %q", failed["ImpureIO"])
	}
	if _, bad := failed["SafeNoPanic"]; bad {
		t.Errorf("SafeNoPanic unexpectedly failed: %v", failed["SafeNoPanic"])
	}
	if failed["BadPanic"] != "no_panic" {
		t.Errorf("BadPanic expected no_panic failure, got %q", failed["BadPanic"])
	}
	if _, bad := failed["KeepInvariant"]; bad {
		t.Errorf("KeepInvariant unexpectedly failed: %v", failed["KeepInvariant"])
	}
	if failed["BreakInvariant"] != "invariant" {
		t.Errorf("BreakInvariant expected invariant failure, got %q", failed["BreakInvariant"])
	}
}
