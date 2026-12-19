package fuzzgen

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestDiscoverTargets(t *testing.T) {
	tmp := t.TempDir()

	// Valid fuzz file in root package.
	rootTest := `package sample

import "testing"

func FuzzAlpha(f *testing.F) {
	f.Add(1)
	f.Fuzz(func(t *testing.T, x int) { _ = x })
}

func FuzzBeta(f *testing.F) {
	f.Fuzz(func(t *testing.T, s string) { _ = s })
}

// Not a fuzz target: lowercase after Fuzz.
func Fuzzhelper(f *testing.F) {}

// Not a fuzz target: wrong param type.
func FuzzWrong(t *testing.T) {}

// Not a fuzz target: method receiver.
type S struct{}
func (S) FuzzMethod(f *testing.F) {}
`
	if err := os.WriteFile(filepath.Join(tmp, "sample_test.go"), []byte(rootTest), 0o644); err != nil {
		t.Fatal(err)
	}

	// Subpackage with aliased testing import.
	subDir := filepath.Join(tmp, "sub")
	if err := os.MkdirAll(subDir, 0o755); err != nil {
		t.Fatal(err)
	}
	subTest := `package sub

import gotest "testing"

func FuzzSubTarget(f *gotest.F) {
	f.Fuzz(func(t *gotest.T, b []byte) { _ = b })
}
`
	if err := os.WriteFile(filepath.Join(subDir, "sub_test.go"), []byte(subTest), 0o644); err != nil {
		t.Fatal(err)
	}

	// Vendor and testdata must be skipped.
	for _, skip := range []string{"vendor/foo", "testdata/bar", ".hidden"} {
		d := filepath.Join(tmp, skip)
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(d, "skip_test.go"), []byte(`package skip
import "testing"
func FuzzIgnored(f *testing.F) {}
`), 0o644); err != nil {
			t.Fatal(err)
		}
	}

	targets, err := DiscoverTargets(tmp)
	if err != nil {
		t.Fatalf("DiscoverTargets: %v", err)
	}
	if len(targets) != 3 {
		t.Fatalf("expected 3 discovered fuzz targets, got %d: %+v", len(targets), targets)
	}
	want := []struct {
		rel  string
		name string
	}{
		{".", "FuzzAlpha"},
		{".", "FuzzBeta"},
		{"sub", "FuzzSubTarget"},
	}
	for i, w := range want {
		if targets[i].RelDir != w.rel || targets[i].FuncName != w.name {
			t.Errorf("target[%d] = (%q, %q), want (%q, %q)", i, targets[i].RelDir, targets[i].FuncName, w.rel, w.name)
		}
		if targets[i].Line <= 0 {
			t.Errorf("target[%d] line = %d, want > 0", i, targets[i].Line)
		}
	}
}

func TestRunBurstParallelPassAndFail(t *testing.T) {
	tmp := t.TempDir()
	goMod := "module example.com/fuzzbursttest\n\ngo 1.24\n"
	if err := os.WriteFile(filepath.Join(tmp, "go.mod"), []byte(goMod), 0o644); err != nil {
		t.Fatal(err)
	}

	pkgA := filepath.Join(tmp, "pkga")
	pkgB := filepath.Join(tmp, "pkgb")
	if err := os.MkdirAll(pkgA, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(pkgB, 0o755); err != nil {
		t.Fatal(err)
	}

	passSrc := `package pkga

import "testing"

func FuzzAdd(f *testing.F) {
	f.Add(1, 2)
	f.Fuzz(func(t *testing.T, a, b int) {
		if a+b != b+a {
			t.Fatalf("addition not commutative")
		}
	})
}
`
	if err := os.WriteFile(filepath.Join(pkgA, "add_test.go"), []byte(passSrc), 0o644); err != nil {
		t.Fatal(err)
	}

	passSrc2 := `package pkgb

import "testing"

func FuzzLen(f *testing.F) {
	f.Add("hello")
	f.Fuzz(func(t *testing.T, s string) {
		if len(s) < 0 {
			t.Fatalf("negative len")
		}
	})
}
`
	if err := os.WriteFile(filepath.Join(pkgB, "len_test.go"), []byte(passSrc2), 0o644); err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()

	rep, err := RunBurst(ctx, tmp, BurstOptions{
		FuzzTime: 200 * time.Millisecond,
		Workers:  2,
		Parallel: 1,
	})
	if err != nil {
		t.Fatalf("RunBurst: %v", err)
	}
	if !rep.OK() || rep.Passed != 2 || rep.Failed != 0 {
		t.Fatalf("expected 2 passed, 0 failed; got passed=%d failed=%d results=%+v", rep.Passed, rep.Failed, rep.Results)
	}
	for _, r := range rep.Results {
		if r.Duration <= 0 {
			t.Errorf("expected positive duration for %s", r.Target.FuncName)
		}
	}

	// Add a deliberately failing fuzz target and confirm RunBurst reports failure.
	failSrc := `package pkgb

import "testing"

func FuzzAlwaysFail(f *testing.F) {
	f.Add(42)
	f.Fuzz(func(t *testing.T, x int) {
		if x == 42 {
			t.Fatalf("intentional failure on seed 42")
		}
	})
}
`
	if err := os.WriteFile(filepath.Join(pkgB, "fail_test.go"), []byte(failSrc), 0o644); err != nil {
		t.Fatal(err)
	}

	rep2, err := RunBurst(ctx, tmp, BurstOptions{
		FuzzTime: 200 * time.Millisecond,
		Workers:  2,
		Parallel: 1,
	})
	if err != nil {
		t.Fatalf("RunBurst (with fail): %v", err)
	}
	if rep2.OK() || rep2.Passed != 2 || rep2.Failed != 1 {
		t.Fatalf("expected 2 passed, 1 failed; got passed=%d failed=%d", rep2.Passed, rep2.Failed)
	}
	foundFail := false
	for _, r := range rep2.Results {
		if r.Target.FuncName == "FuzzAlwaysFail" && !r.Passed && strings.Contains(r.Output, "intentional failure") {
			foundFail = true
		}
	}
	if !foundFail {
		t.Fatalf("expected FuzzAlwaysFail failure details in report: %+v", rep2.Results)
	}
}

func TestRunBurstEmptyAndCancelled(t *testing.T) {
	tmp := t.TempDir()
	rep, err := RunBurst(context.Background(), tmp, BurstOptions{FuzzTime: 100 * time.Millisecond})
	if err != nil {
		t.Fatalf("RunBurst empty dir: %v", err)
	}
	if !rep.OK() || len(rep.Results) != 0 {
		t.Fatalf("expected empty OK report, got %+v", rep)
	}

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	rep2, err := RunBurst(ctx, tmp, BurstOptions{
		FuzzTime: 100 * time.Millisecond,
		Targets: []DiscoveredTarget{
			{PkgDir: tmp, RelDir: ".", File: filepath.Join(tmp, "a_test.go"), Line: 1, FuncName: "FuzzCancelled"},
		},
	})
	if err != nil {
		t.Fatalf("RunBurst cancelled: %v", err)
	}
	if rep2.OK() || rep2.Failed != 1 {
		t.Fatalf("expected cancelled target to fail, got %+v", rep2)
	}
}
