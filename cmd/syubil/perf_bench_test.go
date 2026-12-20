package main

import (
	"os"
	"path/filepath"
	"testing"
)

func BenchmarkExecuteCheckCold(b *testing.B) {
	origWD, err := os.Getwd()
	if err != nil {
		b.Fatal(err)
	}
	repoRoot, err := filepath.Abs(filepath.Join(origWD, "..", ".."))
	if err != nil {
		b.Fatal(err)
	}
	if err := os.Chdir(repoRoot); err != nil {
		b.Fatal(err)
	}
	defer func() { _ = os.Chdir(origWD) }()

	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		rep, _, _, err := executeCheck([]string{"./..."}, checkFlags{noCache: true})
		if err != nil {
			b.Fatal(err)
		}
		if rep.Summary.Packages == 0 {
			b.Fatal("expected non-zero packages")
		}
	}
}

func BenchmarkExecuteCheckWarm(b *testing.B) {
	origWD, err := os.Getwd()
	if err != nil {
		b.Fatal(err)
	}
	repoRoot, err := filepath.Abs(filepath.Join(origWD, "..", ".."))
	if err != nil {
		b.Fatal(err)
	}
	if err := os.Chdir(repoRoot); err != nil {
		b.Fatal(err)
	}
	defer func() { _ = os.Chdir(origWD) }()

	cacheDir := b.TempDir()
	// Prime the cache.
	if _, _, _, err := executeCheck([]string{"./..."}, checkFlags{cacheDir: cacheDir}); err != nil {
		b.Fatal(err)
	}

	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		rep, _, _, err := executeCheck([]string{"./..."}, checkFlags{cacheDir: cacheDir})
		if err != nil {
			b.Fatal(err)
		}
		if rep.Summary.Packages == 0 {
			b.Fatal("expected non-zero packages")
		}
	}
}
