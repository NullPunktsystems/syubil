// SPDX-License-Identifier: Apache-2.0

package main

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/NullPunktsystems/syubil/pkg/policy"
)

func TestV08PolicyCLIAndVerifyIntegration(t *testing.T) {
	dir := t.TempDir()
	rulesPath := filepath.Join(dir, policy.DefaultFilename)

	// 1. syubil policy init creates a valid starter syubil.rules.json.
	if code := run([]string{"policy", "init", rulesPath}); code != 0 {
		t.Fatalf("policy init exited %d, want 0", code)
	}
	// Refuses to overwrite without --force.
	if code := run([]string{"policy", "init", rulesPath}); code == 0 {
		t.Fatalf("policy init without --force should fail on existing file")
	}
	// Overwrites with --force.
	if code := run([]string{"policy", "init", "--force", rulesPath}); code != 0 {
		t.Fatalf("policy init --force exited %d, want 0", code)
	}
	// 2. syubil policy validate passes on starter file.
	if code := run([]string{"policy", "validate", "--file", rulesPath}); code != 0 {
		t.Fatalf("policy validate exited %d, want 0", code)
	}
	if code := run([]string{"policy", "validate", "--json", dir}); code != 0 {
		t.Fatalf("policy validate --json exited %d, want 0", code)
	}

	// 3. Invalid policy fails validation.
	badPath := filepath.Join(dir, "bad.rules.json")
	if err := os.WriteFile(badPath, []byte(`{"version":"99","unknown_field":true}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if code := run([]string{"policy", "validate", "--file", badPath}); code == 0 {
		t.Fatalf("policy validate on invalid JSON should fail")
	}

	// 4. Write a strict import_rules policy + violating Go file and verify `syubil verify --mode pre-commit` catches it.
	strictPolicy := `{
  "version": "1",
  "import_rules": [
    {
      "id": "no-fmt-in-core",
      "scope_globs": ["core/**"],
      "forbid": ["fmt"],
      "message": "core must not import fmt",
      "severity": "error"
    }
  ]
}`
	if err := os.WriteFile(rulesPath, []byte(strictPolicy), 0o600); err != nil {
		t.Fatal(err)
	}
	coreDir := filepath.Join(dir, "core")
	if err := os.MkdirAll(coreDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(coreDir, "bad.go"), []byte("package core\nimport \"fmt\"\nfunc X() { fmt.Println(\"hi\") }\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if code := run([]string{"verify", "--mode", "pre-commit", "--no-stamp", dir}); code == 0 {
		t.Fatalf("syubil verify --mode pre-commit should fail on syubil.rules.json violation")
	}

	// 5. Fix the Go file -> verify pre-commit passes.
	if err := os.WriteFile(filepath.Join(coreDir, "bad.go"), []byte("package core\nfunc X() int { return 42 }\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if code := run([]string{"verify", "--mode", "pre-commit", "--no-stamp", dir}); code != 0 {
		t.Fatalf("syubil verify --mode pre-commit exited %d after fix, want 0", code)
	}
}

func TestV08FastParseBinaryCacheRoundTrip(t *testing.T) {
	dir := t.TempDir()
	cacheDir := filepath.Join(dir, ".syubil-cache")
	if err := os.WriteFile(filepath.Join(dir, "go.mod"), []byte("module example.com/v08demo\n\ngo 1.24\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	src := `package v08demo

func SafeAdd(a, b int) int {
	return a + b
}
`
	if err := os.WriteFile(filepath.Join(dir, "demo.go"), []byte(src), 0o600); err != nil {
		t.Fatal(err)
	}

	cf := checkFlags{cacheDir: cacheDir, workers: 2}
	// Cold run builds index.bin.
	rep1, _, _, err := executeCheck([]string{dir + "/..."}, cf)
	if err != nil {
		t.Fatalf("cold executeCheck: %v", err)
	}
	if rep1.Summary.Packages != 1 || rep1.Summary.Functions != 1 {
		t.Fatalf("unexpected cold summary: %+v", rep1.Summary)
	}
	if _, err := os.Stat(filepath.Join(cacheDir, "index.bin")); err != nil {
		t.Fatalf("expected binary cache index.bin to exist: %v", err)
	}

	// Warm run hits binary stat fast-path.
	rep2, _, _, err := executeCheck([]string{dir + "/..."}, cf)
	if err != nil {
		t.Fatalf("warm executeCheck: %v", err)
	}
	if rep2.Summary.Packages != rep1.Summary.Packages || rep2.Summary.Functions != rep1.Summary.Functions {
		t.Fatalf("warm summary %+v != cold summary %+v", rep2.Summary, rep1.Summary)
	}
}
