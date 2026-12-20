// SPDX-License-Identifier: Apache-2.0

package main

import (
	"os"
	"path/filepath"
	"testing"
)

func TestPolicyV2CLISubcommands(t *testing.T) {
	dir := t.TempDir()
	polPath := filepath.Join(dir, "syubil.rules.json")

	if code := run([]string{"policy", "schema"}); code != 0 {
		t.Fatalf("policy schema exit = %d, want 0", code)
	}
	if code := run([]string{"policy", "init", "--v2", "--preset", "preset:go-strict", polPath}); code != 0 {
		t.Fatalf("policy init --v2 exit = %d, want 0", code)
	}
	if code := run([]string{"policy", "validate", "--file", polPath}); code != 0 {
		t.Fatalf("policy validate exit = %d, want 0", code)
	}
	if code := run([]string{"policy", "explain", "--file", polPath, "go-strict:no-os-exit-in-pkg"}); code != 0 {
		t.Fatalf("policy explain exit = %d, want 0", code)
	}

	if err := os.WriteFile(filepath.Join(dir, "go.mod"), []byte("module example.com/p2\n\ngo 1.24\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if code := run([]string{"policy", "check", "--file", polPath, dir}); code != 0 {
		t.Fatalf("policy check clean dir exit = %d, want 0", code)
	}
}

func TestAutoTestCLIDryRun(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "go.mod"), []byte("module example.com/atcli\n\ngo 1.24\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "calc.go"), []byte("package calc\n\nfunc Add(a, b int) int { return a + b }\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if code := run([]string{"auto-test", "--dry-run", "--json", dir}); code != 0 {
		t.Fatalf("auto-test --dry-run exit = %d, want 0", code)
	}
}
