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

func TestCheckSecurityConcurrencyAndSyubilTest(t *testing.T) {
	// 1. Security + concurrency rules wired into `syubil check` with --junit and --summary.
	badDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(badDir, "go.mod"), []byte("module example.com/badsec\n\ngo 1.24\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(badDir, "bad.go"), []byte(`package badsec

import (
	"crypto/tls"
	"sync"
)

func InsecureTLS() *tls.Config {
	return &tls.Config{InsecureSkipVerify: true}
}

func DeferInLoop(mu *sync.Mutex, n int) {
	for i := 0; i < n; i++ {
		mu.Lock()
		defer mu.Unlock()
	}
}
`), 0o644); err != nil {
		t.Fatal(err)
	}

	if code := run([]string{"check", "--profile", "security", "--no-cache", "--junit", filepath.Join(badDir, "...")}); code != 1 {
		t.Fatalf("expected security check exit code 1, got %d", code)
	}
	if code := run([]string{"check", "--profile", "security", "--no-cache", "--summary", filepath.Join(badDir, "...")}); code != 1 {
		t.Fatalf("expected summary check exit code 1, got %d", code)
	}
	// Stage 1 fail-fast in `syubil test` should abort before go test and return 1.
	if code := run([]string{"test", "--profile", "security", "--no-cache", "--no-race", "--no-proptest", "--json", filepath.Join(badDir, "...")}); code != 1 {
		t.Fatalf("expected syubil test fail-fast exit code 1, got %d", code)
	}

	// 2. Clean package passes `syubil test` with --junit.
	goodDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(goodDir, "go.mod"), []byte("module example.com/goodmod\n\ngo 1.24\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(goodDir, "add.go"), []byte(`package goodmod

//syubil:ensures result == a + b
func Add(a, b int) int {
	return a + b
}
`), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(goodDir, "add_test.go"), []byte(`package goodmod

import "testing"

func TestAdd(t *testing.T) {
	if Add(2, 3) != 5 {
		t.Fatal("bad sum")
	}
}
`), 0o644); err != nil {
		t.Fatal(err)
	}

	oldWD, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chdir(goodDir); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = os.Chdir(oldWD) }()

	junitPath := filepath.Join(goodDir, "junit.xml")
	if code := run([]string{"test", "--no-cache", "--no-race", "--no-proptest", "--junit-out", junitPath, "./..."}); code != 0 {
		t.Fatalf("expected clean syubil test exit code 0, got %d", code)
	}
	if st, err := os.Stat(junitPath); err != nil || st.Size() == 0 {
		t.Fatalf("expected non-empty junit.xml at %s: err=%v", junitPath, err)
	}
}
