package main

import (
	"os"
	"path/filepath"
	"testing"
)

func TestInitCheckBaselineAndCache(t *testing.T) {
	dir := t.TempDir()
	modFile := filepath.Join(dir, "go.mod")
	srcFile := filepath.Join(dir, "calc.go")
	if err := os.WriteFile(modFile, []byte("module example.com/testmod\n\ngo 1.24\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(srcFile, []byte(`package testmod

func BadClamp(x, lo, hi float64) float64 {
	if x < lo {
		return lo
	}
	if x > hi {
		return hi
	}
	return x
}
`), 0o644); err != nil {
		t.Fatal(err)
	}

	// 1. syubil init
	cfgPath := filepath.Join(dir, "syubil.toml")
	if code := run([]string{"init", cfgPath}); code != 0 {
		t.Fatalf("syubil init failed with exit code %d", code)
	}

	cacheDir := filepath.Join(dir, ".cache")
	basePath := filepath.Join(dir, "baseline.json")

	// 2. Cold check detects SYUBIL003 and exits 1 under balanced profile.
	if code := run([]string{"check", "--config", cfgPath, "--cache-dir", cacheDir, "--json", filepath.Join(dir, "...")}); code != 1 {
		t.Fatalf("expected cold check exit code 1, got %d", code)
	}

	// 3. Warm cached check produces same result.
	if code := run([]string{"check", "--config", cfgPath, "--cache-dir", cacheDir, "--sarif", filepath.Join(dir, "...")}); code != 1 {
		t.Fatalf("expected cached check exit code 1, got %d", code)
	}

	// 4. Generate baseline, then re-run check with --baseline => exit 0!
	if code := run([]string{"baseline", "--config", cfgPath, "--cache-dir", cacheDir, "--out", basePath, filepath.Join(dir, "...")}); code != 0 {
		t.Fatalf("syubil baseline failed with exit code %d", code)
	}
	if code := run([]string{"check", "--config", cfgPath, "--cache-dir", cacheDir, "--baseline", basePath, "--github-actions", filepath.Join(dir, "...")}); code != 0 {
		t.Fatalf("expected post-baseline check exit code 0, got %d", code)
	}
}
