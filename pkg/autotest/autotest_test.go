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
	})
	if err != nil {
		t.Fatalf("dry-run failed: %v", err)
	}
	if dryRep.TotalCases == 0 || len(dryRep.Failures) != 0 {
		t.Fatalf("unexpected dry-run report: %+v", dryRep)
	}

	// 2. Real execution via -overlay (leaving repo completely untouched!).
	rep, err := Run(Options{
		WorkDir:  dir,
		Patterns: []string{"./..."},
		DryRun:   false,
		Race:     true,
		Timeout:  15 * time.Second,
		MaxCases: 12,
	})
	if err != nil {
		t.Fatalf("Run failed: %v", err)
	}

	kinds := make(map[FailureKind]int)
	for _, f := range rep.Failures {
		kinds[f.Kind]++
	}
	if kinds[FailurePanic] == 0 {
		t.Errorf("expected panic failure from UnsafeDiv(0,0); got %+v", rep.Failures)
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
