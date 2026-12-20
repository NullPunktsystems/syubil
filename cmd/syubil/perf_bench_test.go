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

func benchmarkRepoCheck(b *testing.B, repoDir string, emptyCfg bool, warm bool) {
	if _, err := os.Stat(repoDir); err != nil {
		b.Skipf("repo %s not present", repoDir)
	}
	cf := checkFlags{noCache: !warm}
	if warm {
		cf.cacheDir = b.TempDir()
	}
	if emptyCfg {
		p := filepath.Join(b.TempDir(), "empty.toml")
		_ = os.WriteFile(p, nil, 0o644)
		cf.configPath = p
	}
	if warm {
		if _, _, _, err := executeCheckInDir(repoDir, []string{"./..."}, cf, nil); err != nil {
			b.Fatal(err)
		}
	}
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		rep, _, _, err := executeCheckInDir(repoDir, []string{"./..."}, cf, nil)
		if err != nil {
			b.Fatal(err)
		}
		if rep.Summary.Packages == 0 {
			b.Fatal("expected non-zero packages")
		}
	}
}

func BenchmarkCheckGongjangCold(b *testing.B) {
	benchmarkRepoCheck(b, "/mnt/bigdrive/Projects/nullpunkt/gongjang-core", false, false)
}

func BenchmarkCheckGongjangWarm(b *testing.B) {
	benchmarkRepoCheck(b, "/mnt/bigdrive/Projects/nullpunkt/gongjang-core", false, true)
}

func BenchmarkCheckApertureCold(b *testing.B) {
	benchmarkRepoCheck(b, "/mnt/bigdrive/Projects/nullpunkt/aperture", true, false)
}

func BenchmarkCheckApertureWarm(b *testing.B) {
	benchmarkRepoCheck(b, "/mnt/bigdrive/Projects/nullpunkt/aperture", true, true)
}

