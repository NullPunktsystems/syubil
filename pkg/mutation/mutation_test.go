package mutation

import (
	"context"
	"os"
	"path/filepath"
	"testing"
)

func TestDiscoverMutants(t *testing.T) {
	src := `package demo

func Check(a, b int) int {
	if a < 0 || b == 0 {
		return 0
	}
	if a > b && a >= 10 {
		return a - b
	}
	return a + b
}
`
	muts, err := DiscoverMutants("demo.go", "demo.go", []byte(src))
	if err != nil {
		t.Fatalf("DiscoverMutants: %v", err)
	}
	kinds := make(map[Kind]int)
	for _, m := range muts {
		kinds[m.Kind]++
	}
	for _, want := range []Kind{KindRelational, KindEquality, KindArithmetic, KindLogical, KindEarlyReturn} {
		if kinds[want] == 0 {
			t.Errorf("expected at least 1 %s mutant, got 0 (all=%+v)", want, muts)
		}
	}
}

func TestRunDirStaticAndTestKills(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "go.mod"), []byte("module mutdemo\n\ngo 1.24\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	code := `package mutdemo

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

func Add(a, b int) int {
	return a + b
}
`
	testCode := `package mutdemo

import "testing"

func TestAdd(t *testing.T) {
	if got := Add(2, 3); got != 5 {
		t.Fatalf("Add(2,3)=%d", got)
	}
}
`
	if err := os.WriteFile(filepath.Join(dir, "math.go"), []byte(code), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "math_test.go"), []byte(testCode), 0o644); err != nil {
		t.Fatal(err)
	}

	rep, err := RunDir(context.Background(), dir, Options{Workers: 2})
	if err != nil {
		t.Fatalf("RunDir: %v", err)
	}
	if rep.Total < 5 {
		t.Fatalf("expected >= 5 mutants, got %d", rep.Total)
	}
	if rep.KilledStatic == 0 {
		t.Errorf("expected static contract prover to kill Clamp mutants, got KilledStatic=0 (rep=%+v)", rep)
	}
	if rep.KilledTest == 0 {
		t.Errorf("expected go test to kill Add mutant, got KilledTest=0 (rep=%+v)", rep)
	}
	if rep.KillScorePct <= 0 || rep.KillScorePct > 100 {
		t.Errorf("unexpected kill score: %.2f%%", rep.KillScorePct)
	}
}
