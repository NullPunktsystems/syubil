// SPDX-License-Identifier: Apache-2.0

package autotest

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestAutoTestCatchesPanicBrokenRoundTripAndDoubleClose(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "go.mod"), []byte("module example.com/autotestdemo\n\ngo 1.24\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	pkgDir := filepath.Join(dir, "buggy")
	if err := os.MkdirAll(pkgDir, 0o755); err != nil {
		t.Fatal(err)
	}

	src := `package buggy

func UnsafeDiv(a, b int) int {
	return a / b
}

func EncodeTag(s string) string { return "tag:" + s }
func DecodeTag(s string) string { return s } // bug: forgot to strip "tag:"

type Stream struct {
	ch chan struct{}
}

func NewStream() *Stream {
	return &Stream{ch: make(chan struct{})}
}

func (s *Stream) Close() {
	close(s.ch) // bug: double-close panics!
}
`
	if err := os.WriteFile(filepath.Join(pkgDir, "buggy.go"), []byte(src), 0o644); err != nil {
		t.Fatal(err)
	}

	// 1. Dry-run should plan cases without executing.
	dryRep, err := Run(Options{
		WorkDir:  dir,
		Patterns: []string{"./..."},
		DryRun:   true,
		Race:     false,
		MaxCases: 12,
		NoCache:  true,
	})
	if err != nil {
		t.Fatalf("dry-run failed: %v", err)
	}
	if dryRep.TotalCases == 0 || len(dryRep.Failures) != 0 {
		t.Fatalf("unexpected dry-run report: %+v", dryRep)
	}

	// 2. Real execution via batched -overlay (leaving repo completely untouched!).
	rep, err := Run(Options{
		WorkDir:  dir,
		Patterns: []string{"./..."},
		DryRun:   false,
		Race:     true,
		Timeout:  15 * time.Second,
		MaxCases: 12,
		NoCache:  true,
	})
	if err != nil {
		t.Fatalf("Run failed: %v", err)
	}

	kinds := make(map[FailureKind]int)
	for _, f := range rep.Failures {
		kinds[f.Kind]++
	}
	if kinds[FailurePanic] == 0 {
		t.Errorf("expected panic failure from UnsafeDiv(0,0); got %+v (pkgs=%+v)", rep.Failures, rep.Packages)
	}
	if kinds[FailureRoundTrip] == 0 {
		t.Errorf("expected round_trip failure from EncodeTag->DecodeTag; got %+v", rep.Failures)
	}
	if kinds[FailureLifecycle] == 0 {
		t.Errorf("expected lifecycle failure from Stream.Close double-close; got %+v", rep.Failures)
	}

	// Verify working directory remained 100% clean (no generated files left behind).
	entries, err := os.ReadDir(pkgDir)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 1 || entries[0].Name() != "buggy.go" {
		t.Fatalf("overlay polluted user package directory: %v", entries)
	}
}

func TestAutoTestV2BatchedCacheBranchTargetsAndInlineSpecs(t *testing.T) {
	dir := t.TempDir()
	cacheDir := filepath.Join(dir, ".cache")
	if err := os.WriteFile(filepath.Join(dir, "go.mod"), []byte("module example.com/v2demo\n\ngo 1.24\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	// Package 1: clean package with inline specs (should pass and be cached).
	pkgA := filepath.Join(dir, "pkga")
	if err := os.MkdirAll(pkgA, 0o755); err != nil {
		t.Fatal(err)
	}
	srcA := `package pkga

//syubil:case Double(4) == 8
//syubil:prop forall x in [-10..10]: Double(x) == x+x
func Double(x int) int { return x * 2 }
`
	if err := os.WriteFile(filepath.Join(pkgA, "a.go"), []byte(srcA), 0o644); err != nil {
		t.Fatal(err)
	}

	// Package 2: clean package so both packages execute in ONE batched overlay.
	pkgB := filepath.Join(dir, "pkgb")
	if err := os.MkdirAll(pkgB, 0o755); err != nil {
		t.Fatal(err)
	}
	srcB := `package pkgb

func ClampPos(x int) int {
	if x < 0 {
		return 0
	}
	return x
}
`
	if err := os.WriteFile(filepath.Join(pkgB, "b.go"), []byte(srcB), 0o644); err != nil {
		t.Fatal(err)
	}

	// First run: cold batched run.
	rep1, err := Run(Options{
		WorkDir:  dir,
		Patterns: []string{"./..."},
		Race:     false,
		Timeout:  15 * time.Second,
		MaxCases: 12,
		CacheDir: cacheDir,
	})
	if err != nil {
		t.Fatalf("cold Run failed: %v", err)
	}
	if len(rep1.Failures) != 0 {
		t.Fatalf("expected 0 failures, got %+v", rep1.Failures)
	}
	if len(rep1.Packages) != 2 {
		t.Fatalf("expected 2 packages, got %d", len(rep1.Packages))
	}
	if rep1.FastEvalCases < 20 {
		t.Errorf("expected fasteval to run inline specs (>=20 cases), got %d", rep1.FastEvalCases)
	}
	if rep1.CachedPackages != 0 {
		t.Errorf("expected 0 cached packages on cold run, got %d", rep1.CachedPackages)
	}

	// Second run: warm cache hit for both packages!
	rep2, err := Run(Options{
		WorkDir:  dir,
		Patterns: []string{"./..."},
		Race:     false,
		Timeout:  15 * time.Second,
		MaxCases: 12,
		CacheDir: cacheDir,
	})
	if err != nil {
		t.Fatalf("warm Run failed: %v", err)
	}
	if rep2.CachedPackages != 2 {
		t.Fatalf("expected 2 cached packages on warm run, got %d", rep2.CachedPackages)
	}
	if len(rep2.Failures) != 0 {
		t.Fatalf("expected 0 failures on warm run, got %+v", rep2.Failures)
	}

	// Third run: introduce a branch-targeted panic in pkgb (invalidates only pkgb!).
	srcBBuggy := `package pkgb

import "strings"

func SecretPanic(x int) int {
	if x == 1337 {
		panic("hit niche branch")
	}
	return x
}

func PrefixPanic(s string) string {
	if strings.HasPrefix(s, "magic:") {
		panic("hit prefix branch")
	}
	return s
}

type NilDeref struct {
	p *int
}

func (n *NilDeref) Count() int {
	return *n.p
}
`
	if err := os.WriteFile(filepath.Join(pkgB, "b.go"), []byte(srcBBuggy), 0o644); err != nil {
		t.Fatal(err)
	}

	rep3, err := Run(Options{
		WorkDir:  dir,
		Patterns: []string{"./..."},
		Race:     false,
		Timeout:  15 * time.Second,
		MaxCases: 12,
		CacheDir: cacheDir,
	})
	if err != nil {
		t.Fatalf("invalidated Run failed: %v", err)
	}
	if rep3.CachedPackages != 1 {
		t.Errorf("expected 1 cached package (pkga), got %d", rep3.CachedPackages)
	}
	var sawSecret, sawPrefix, sawZeroVal bool
	for _, f := range rep3.Failures {
		switch f.Function {
		case "SecretPanic":
			sawSecret = true
		case "PrefixPanic":
			sawPrefix = true
		case "NilDeref.Count":
			if f.Kind == FailureZeroValue {
				sawZeroVal = true
			}
		}
	}
	if !sawSecret || !sawPrefix || !sawZeroVal {
		t.Errorf("expected branch-targeted + zero-value failures: secret=%v prefix=%v zeroVal=%v; got %+v",
			sawSecret, sawPrefix, sawZeroVal, rep3.Failures)
	}
}
