package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"testing"
)

func TestCLIMutateAndDiff(t *testing.T) {
	t.Run("mutate_static_only", func(t *testing.T) {
		dir := t.TempDir()
		code := `package demo

import "math"

//syubil:requires finite(lo) && finite(hi) && lo <= hi
//syubil:ensures finite(result) && result >= lo && result <= hi
//syubil:no_nan
func Clamp(x, lo, hi float64) float64 {
	if math.IsNaN(x) || math.IsInf(x, 0) {
		return lo
	}
	if x < lo {
		return lo
	}
	if x > hi {
		return hi
	}
	return x
}
`
		if err := os.WriteFile(filepath.Join(dir, "clamp.go"), []byte(code), 0o644); err != nil {
			t.Fatal(err)
		}
		if exitCode := run([]string{"mutate", "--static-only", "--json", dir}); exitCode != 0 {
			t.Fatalf("syubil mutate --static-only exited %d", exitCode)
		}
	})

	t.Run("diff_filters_legacy_noise", func(t *testing.T) {
		dir := t.TempDir()
		runGit := func(args ...string) {
			t.Helper()
			cmd := exec.Command("git", args...)
			cmd.Dir = dir
			cmd.Env = append(os.Environ(),
				"GIT_AUTHOR_NAME=SyubilTest",
				"GIT_AUTHOR_EMAIL=test@nullpunkt.dev",
				"GIT_COMMITTER_NAME=SyubilTest",
				"GIT_COMMITTER_EMAIL=test@nullpunkt.dev",
			)
			if out, err := cmd.CombinedOutput(); err != nil {
				t.Fatalf("git %v failed: %v\n%s", args, err, string(out))
			}
		}

		runGit("init", "-b", "main")
		if err := os.WriteFile(filepath.Join(dir, "go.mod"), []byte("module diffdemo\n\ngo 1.24\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		legacySrc := `package diffdemo

import "net/http"

func LegacyBad() *http.Client {
	return &http.Client{}
}

func CleanHelper(a, b int) int {
	return a + b
}
`
		fp := filepath.Join(dir, "app.go")
		if err := os.WriteFile(fp, []byte(legacySrc), 0o644); err != nil {
			t.Fatal(err)
		}
		runGit("add", ".")
		runGit("commit", "-m", "initial")

		// Edit only CleanHelper (leave LegacyBad untouched).
		updatedSrc := `package diffdemo

import "net/http"

func LegacyBad() *http.Client {
	return &http.Client{}
}

func CleanHelper(a, b int) int {
	return a + b + 1
}
`
		if err := os.WriteFile(fp, []byte(updatedSrc), 0o644); err != nil {
			t.Fatal(err)
		}

		origWD, err := os.Getwd()
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = os.Chdir(origWD) }()
		if err := os.Chdir(dir); err != nil {
			t.Fatal(err)
		}

		// PR diff gate MUST pass because LegacyBad was not touched!
		if code := run([]string{"diff", "--no-cache", "--base", "HEAD"}); code != 0 {
			t.Fatalf("expected syubil diff to PASS when only CleanHelper changed, got exit %d", code)
		}
	})
}
