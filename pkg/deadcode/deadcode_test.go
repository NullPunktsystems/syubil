// SPDX-License-Identifier: Apache-2.0

package deadcode

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestUnreachableBranchesSMT(t *testing.T) {
	src := `package demo

func nestedContradiction(x int) int {
	if x > 10 {
		if x < 5 {
			return -1
		}
		return x
	}
	return 0
}

func relationalContradiction(a, b int) int {
	if a > b {
		if b >= a {
			return 99
		}
	}
	return a + b
}

func integerTightContradiction(x int) int {
	if x > 5 && x < 6 {
		return 1
	}
	return 0
}

func assignedConstContradiction() int {
	x := 5
	if x > 10 {
		return 1
	}
	return x
}

func elseIfShadowed(x int) int {
	if x > 0 {
		return 1
	} else if x > 5 {
		return 2
	}
	return 0
}
`
	findings, err := CheckSources("demo", map[string]string{"demo.go": src}, DefaultOptions())
	if err != nil {
		t.Fatalf("CheckSources failed: %v", err)
	}
	if len(findings) != 5 {
		t.Fatalf("expected 5 unreachable_branch findings, got %d: %+v", len(findings), findings)
	}
	for _, f := range findings {
		if f.RuleID != RuleDeadCode {
			t.Errorf("expected RuleID %s, got %s", RuleDeadCode, f.RuleID)
		}
		if f.Kind != "unreachable_branch" {
			t.Errorf("expected kind unreachable_branch, got %s (%s)", f.Kind, f.Message)
		}
	}
}

func TestTautologicalAndContradictoryGuards(t *testing.T) {
	src := `package demo

func unsignedAlwaysNonNeg(u uint) int {
	if u >= 0 {
		return 1
	}
	return 0
}

func unsignedNeverNeg(u uint64) int {
	if u < 0 {
		return -1
	}
	return int(u)
}

func lenAlwaysNonNeg(s []int) int {
	if len(s) >= 0 {
		return 1
	} else {
		return -1
	}
}

func contradictoryCompound(x int) int {
	if x > 10 && x < 5 {
		return 1
	}
	return 0
}

func tautologicalDisjunction(x int) int {
	if x > 5 || x <= 10 {
		return 1
	}
	return 0
}
`
	findings, err := CheckSources("demo", map[string]string{"guards.go": src}, DefaultOptions())
	if err != nil {
		t.Fatalf("CheckSources failed: %v", err)
	}
	if len(findings) != 5 {
		t.Fatalf("expected 5 findings, got %d: %+v", len(findings), findings)
	}
}

func TestDeadStoreDetection(t *testing.T) {
	src := `package demo

var globalX int

func badDeadStore(a int) int {
	x := 10
	x = a + 1
	return x
}

func badVarInitDeadStore(a int) int {
	var y = 42
	y = a * 2
	return y
}

func okReadBeforeOverwrite(a int) int {
	x := 10
	x = x + a
	return x
}

func okAddressTaken(a int) int {
	x := 10
	p := &x
	x = a
	return *p
}

func okClosureCaptured(a int) int {
	x := 10
	fn := func() int { return x }
	x = a
	return fn()
}

func okNamedReturn(a int) (res int) {
	res = 10
	res = a
	return
}

func okGlobal(a int) int {
	globalX = 1
	globalX = a
	return globalX
}

func okSideEffectCall(f func() int, a int) int {
	x := f()
	x = a
	return x
}
`
	findings, err := CheckSources("demo", map[string]string{"stores.go": src}, DefaultOptions())
	if err != nil {
		t.Fatalf("CheckSources failed: %v", err)
	}
	if len(findings) != 2 {
		t.Fatalf("expected exactly 2 dead_store findings (badDeadStore, badVarInitDeadStore), got %d: %+v", len(findings), findings)
	}
	for _, f := range findings {
		if f.Kind != "dead_store" {
			t.Errorf("expected dead_store, got %s", f.Kind)
		}
	}
}

func TestUnreachableAfterTerminators(t *testing.T) {
	src := `package demo

import (
	"log"
	"os"
)

func afterReturn(x int) int {
	return x + 1
	y := x + 2
	return y
}

func afterPanic() {
	panic("boom")
	_ = 1
}

func afterExit() {
	os.Exit(1)
	_ = 2
}

func afterFatal() {
	log.Fatalf("fatal")
	_ = 3
}

func afterBothBranchesReturn(x int) int {
	if x > 0 {
		return 1
	} else {
		return -1
	}
	return 0
}

func labelResetsReachability(x int) int {
	if x > 0 {
		goto done
	}
	return 1
done:
	return 2
}
`
	findings, err := CheckSources("demo", map[string]string{"term.go": src}, DefaultOptions())
	if err != nil {
		t.Fatalf("CheckSources failed: %v", err)
	}
	if len(findings) != 5 {
		t.Fatalf("expected 5 unreachable_code findings, got %d: %+v", len(findings), findings)
	}
	for _, f := range findings {
		if f.Kind != "unreachable_code" {
			t.Errorf("expected unreachable_code, got %s: %s", f.Kind, f.Message)
		}
	}
}

func TestZeroFalsePositivesOnConstFlagsAndDebugStubs(t *testing.T) {
	src := `package demo

import "runtime"

const debugMode = false
const featureV2 = true

func buildFlagsAndStubs(x int) int {
	if debugMode {
		return -1
	}
	if featureV2 {
		x++
	}
	if false {
		return -2
	}
	if true {
		x++
	}
	if runtime.GOOS == "linux" {
		x++
	}
	return x
}

func loopMutationNoFP(n int) int {
	x := 0
	for i := 0; i < n; i++ {
		if x > 5 {
			return x
		}
		x++
	}
	return x
}
`
	// Default options: zero false positives on const build flags, if false {}, runtime.GOOS, and loops.
	findings, err := CheckSources("demo", map[string]string{"flags.go": src}, DefaultOptions())
	if err != nil {
		t.Fatalf("CheckSources failed: %v", err)
	}
	if len(findings) != 0 {
		t.Fatalf("expected 0 findings under default options, got %d: %+v", len(findings), findings)
	}

	// When explicitly opting into FlagConstGuards and FlagLiteralBoolGuards, they ARE flagged.
	strictOpts := Options{
		FlagConstGuards:       true,
		FlagLiteralBoolGuards: true,
	}
	strictFindings, err := CheckSources("demo", map[string]string{"flags.go": src}, strictOpts)
	if err != nil {
		t.Fatalf("CheckSources strict failed: %v", err)
	}
	if len(strictFindings) < 4 {
		t.Fatalf("expected >=4 findings when FlagConstGuards & FlagLiteralBoolGuards enabled, got %d: %+v", len(strictFindings), strictFindings)
	}
}

func TestRuleDisableAndCheckDir(t *testing.T) {
	dir := t.TempDir()
	src := `package demo

func dead(x int) int {
	if x > 10 && x < 5 {
		return 1
	}
	return 0
}
`
	if err := os.WriteFile(filepath.Join(dir, "a.go"), []byte(src), 0o600); err != nil {
		t.Fatal(err)
	}

	got, err := CheckDir(dir, DefaultOptions())
	if err != nil {
		t.Fatalf("CheckDir failed: %v", err)
	}
	if len(got) != 1 || !strings.Contains(got[0].Message, "unsatisfiable") {
		t.Fatalf("unexpected CheckDir findings: %+v", got)
	}

	disabled := Options{Disabled: map[string]bool{RuleDeadCode: true}}
	gotDisabled, err := CheckDir(dir, disabled)
	if err != nil {
		t.Fatalf("CheckDir disabled failed: %v", err)
	}
	if len(gotDisabled) != 0 {
		t.Fatalf("expected 0 findings when disabled, got %d", len(gotDisabled))
	}
}
