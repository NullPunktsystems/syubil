// Copyright 2026 Nullpunkt Systems.
// Licensed under the Apache License, Version 2.0.

package extgate

import (
	"context"
	"os/exec"
	"strings"
	"testing"
)

func TestValidateGate(t *testing.T) {
	valid := ExternalGate{
		Name:       "lint-shaders",
		Command:    "echo",
		Args:       []string{"ok"},
		PathRegex:  `\.glsl$`,
		Modes:      []string{"verify", "full"},
		TimeoutSec: 30,
	}
	if err := ValidateGate(valid); err != nil {
		t.Fatalf("ValidateGate valid gate failed: %v", err)
	}

	cases := []struct {
		name string
		gate ExternalGate
	}{
		{"empty_name", ExternalGate{Command: "echo"}},
		{"empty_cmd", ExternalGate{Name: "g1"}},
		{"neg_timeout", ExternalGate{Name: "g1", Command: "echo", TimeoutSec: -5}},
		{"bad_regex", ExternalGate{Name: "g1", Command: "echo", PathRegex: "[unclosed"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if err := ValidateGate(tc.gate); err == nil {
				t.Fatalf("expected error for case %s", tc.name)
			}
		})
	}
}

func TestShouldRun(t *testing.T) {
	gate := ExternalGate{
		Name:      "docs-check",
		Command:   "echo",
		PathRegex: `^docs/.*\.md$`,
		Modes:     []string{"verify", "release"},
	}

	// Mode mismatch skips cleanly.
	run, reason, matched, err := ShouldRun(gate, "pre-commit", []string{"docs/guide.md"})
	if err != nil {
		t.Fatalf("ShouldRun error: %v", err)
	}
	if run || reason == "" || len(matched) != 0 {
		t.Fatalf("expected skip on mode mismatch, got run=%v reason=%q matched=%v", run, reason, matched)
	}

	// Non-matching changed files skips cleanly.
	run, reason, matched, err = ShouldRun(gate, "verify", []string{"pkg/core/math.go"})
	if err != nil {
		t.Fatalf("ShouldRun error: %v", err)
	}
	if run || reason == "" || len(matched) != 0 {
		t.Fatalf("expected skip on path mismatch, got run=%v reason=%q matched=%v", run, reason, matched)
	}

	// Matching mode + matching normalized paths runs.
	run, reason, matched, err = ShouldRun(gate, "VERIFY", []string{"./docs/guide.md", "docs/guide.md", "pkg/a.go"})
	if err != nil {
		t.Fatalf("ShouldRun error: %v", err)
	}
	if !run || reason != "" || len(matched) != 1 || matched[0] != "docs/guide.md" {
		t.Fatalf("expected run with matched=[docs/guide.md], got run=%v reason=%q matched=%v", run, reason, matched)
	}
}

func TestRunConcurrentAndSkip(t *testing.T) {
	shPath, err := exec.LookPath("sh")
	if err != nil {
		t.Skip("sh binary not available")
	}

	gates := []ExternalGate{
		{
			Name:      "gate-alpha",
			Command:   shPath,
			Args:      []string{"-c", "echo alpha-out; echo alpha-err >&2"},
			PathRegex: `\.go$`,
			Modes:     []string{"verify"},
		},
		{
			Name:      "gate-skipped-path",
			Command:   shPath,
			Args:      []string{"-c", "exit 99"},
			PathRegex: `\.rs$`,
			Modes:     []string{"verify"},
		},
		{
			Name:      "gate-skipped-mode",
			Command:   shPath,
			Args:      []string{"-c", "exit 99"},
			PathRegex: `\.go$`,
			Modes:     []string{"release"},
		},
		{
			Name:    "gate-beta",
			Command: shPath,
			Args:    []string{"-c", "echo beta-out"},
		},
	}

	results, err := Run(context.Background(), gates, RunOptions{
		WorkDir:      t.TempDir(),
		Mode:         "verify",
		ChangedFiles: []string{"pkg/main.go"},
		MaxWorkers:   2,
	})
	if err != nil {
		t.Fatalf("Run failed: %v", err)
	}
	if len(results) != len(gates) {
		t.Fatalf("expected %d results, got %d", len(gates), len(results))
	}
	if !AllPassed(results) {
		t.Fatalf("expected AllPassed true, got %+v", results)
	}

	if results[0].Name != "gate-alpha" || results[0].Status != StatusPass || results[0].ExitCode != 0 {
		t.Fatalf("unexpected result[0]: %+v", results[0])
	}
	if !strings.Contains(results[0].Stdout, "alpha-out") || !strings.Contains(results[0].Stderr, "alpha-err") {
		t.Fatalf("missing captured stdout/stderr in result[0]: stdout=%q stderr=%q", results[0].Stdout, results[0].Stderr)
	}
	if results[0].Duration < 0 {
		t.Fatalf("expected non-negative duration, got %v", results[0].Duration)
	}

	if results[1].Status != StatusSkipped {
		t.Fatalf("expected result[1] skipped, got %+v", results[1])
	}
	if results[2].Status != StatusSkipped {
		t.Fatalf("expected result[2] skipped, got %+v", results[2])
	}
	if results[3].Name != "gate-beta" || results[3].Status != StatusPass || !strings.Contains(results[3].Stdout, "beta-out") {
		t.Fatalf("unexpected result[3]: %+v", results[3])
	}
}

func TestRunFailureAndTimeout(t *testing.T) {
	shPath, err := exec.LookPath("sh")
	if err != nil {
		t.Skip("sh binary not available")
	}

	gates := []ExternalGate{
		{
			Name:    "failing-gate",
			Command: shPath,
			Args:    []string{"-c", "echo boom >&2; exit 7"},
		},
		{
			Name:       "timeout-gate",
			Command:    shPath,
			Args:       []string{"-c", "sleep 10"},
			TimeoutSec: 1,
		},
	}

	results, err := Run(context.Background(), gates, RunOptions{
		WorkDir:    t.TempDir(),
		MaxWorkers: 2,
	})
	if err != nil {
		t.Fatalf("Run failed: %v", err)
	}
	if AllPassed(results) {
		t.Fatalf("expected AllPassed false, got %+v", results)
	}

	if results[0].Status != StatusFail || results[0].ExitCode != 7 || !strings.Contains(results[0].Stderr, "boom") {
		t.Fatalf("unexpected failing gate result: %+v", results[0])
	}
	if results[1].Status != StatusTimeout {
		t.Fatalf("expected StatusTimeout for timeout-gate, got %+v", results[1])
	}
}

func TestCappedBufferTruncation(t *testing.T) {
	buf := newCappedBuffer(10)
	n, err := buf.Write([]byte("0123456789abcdef"))
	if err != nil || n != 16 {
		t.Fatalf("expected n=16 err=nil, got n=%d err=%v", n, err)
	}
	got := buf.String()
	if !strings.HasPrefix(got, "0123456789") || !strings.Contains(got, "truncated") {
		t.Fatalf("expected truncated buffer, got %q", got)
	}
}
