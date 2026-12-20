package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestCLIFixWatchDoctor(t *testing.T) {
	t.Run("fix_dry_run_and_write", func(t *testing.T) {
		dir := t.TempDir()
		if err := os.WriteFile(filepath.Join(dir, "go.mod"), []byte("module demo\n\ngo 1.24\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		badSrc := `package demo

import (
	"context"
	"io"
	"net/http"
	"time"
)

func Clamp(x, lo, hi float64) float64 {
	if x < lo {
		return lo
	}
	if x > hi {
		return hi
	}
	return x
}

func LeakAndRead(parent context.Context, resp *http.Response) ([]byte, error) {
	ctx, cancel := context.WithTimeout(parent, time.Second)
	_ = ctx
	return io.ReadAll(resp.Body)
}
`
		fp := filepath.Join(dir, "demo.go")
		if err := os.WriteFile(fp, []byte(badSrc), 0o644); err != nil {
			t.Fatal(err)
		}

		// Dry-run must not modify file.
		if code := run([]string{"fix", "--no-cache", "--dry-run", dir}); code != 0 {
			t.Fatalf("syubil fix --dry-run exited %d", code)
		}
		afterDry, _ := os.ReadFile(fp)
		if string(afterDry) != badSrc {
			t.Fatalf("dry-run modified source file")
		}

		// Write mode must apply all 3 fixes cleanly.
		if code := run([]string{"fix", "--no-cache", "--write", dir}); code != 0 {
			t.Fatalf("syubil fix --write exited %d", code)
		}
		afterWrite, err := os.ReadFile(fp)
		if err != nil {
			t.Fatal(err)
		}
		s := string(afterWrite)
		if !strings.Contains(s, "math.IsNaN(x)") {
			t.Fatalf("expected math.IsNaN(x) after fix --write:\n%s", s)
		}
		if !strings.Contains(s, "defer cancel()") {
			t.Fatalf("expected defer cancel() after fix --write:\n%s", s)
		}
		if !strings.Contains(s, "io.LimitReader(resp.Body, 10<<20)") {
			t.Fatalf("expected io.LimitReader after fix --write:\n%s", s)
		}
	})

	t.Run("watch_once_and_snapshot_diff", func(t *testing.T) {
		dir := t.TempDir()
		if err := os.WriteFile(filepath.Join(dir, "go.mod"), []byte("module watchdemo\n\ngo 1.24\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		fp := filepath.Join(dir, "ok.go")
		if err := os.WriteFile(fp, []byte("package watchdemo\n\nfunc Add(a, b int) int { return a + b }\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		if code := run([]string{"watch", "--once", "--cache-dir", filepath.Join(dir, ".cache"), dir}); code != 0 {
			t.Fatalf("syubil watch --once exited %d", code)
		}

		s1 := snapshotGoFiles([]string{dir})
		if len(s1) != 1 {
			t.Fatalf("expected 1 file in snapshot, got %d", len(s1))
		}
		if err := os.WriteFile(fp, []byte("package watchdemo\n\nfunc Add(a, b int) int { return a + b + 1 }\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		s2 := snapshotGoFiles([]string{dir})
		changed := diffSnapshots(s1, s2)
		if len(changed) != 1 || changed[0] != "ok.go" {
			t.Fatalf("expected changed=[ok.go], got %v", changed)
		}
	})

	t.Run("doctor_inspect_and_install", func(t *testing.T) {
		dir := t.TempDir()
		if err := os.MkdirAll(filepath.Join(dir, ".git", "hooks"), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, "go.mod"), []byte("module secapp\n\ngo 1.24\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, "srv.go"), []byte("package secapp\nimport \"net/http\"\nvar _ = http.StatusOK\n"), 0o644); err != nil {
			t.Fatal(err)
		}

		if code := run([]string{"doctor", dir}); code != 0 {
			t.Fatalf("syubil doctor dry-run exited %d", code)
		}
		if code := run([]string{"doctor", "--install", dir}); code != 0 {
			t.Fatalf("syubil doctor --install exited %d", code)
		}

		tomlBytes, err := os.ReadFile(filepath.Join(dir, "syubil.toml"))
		if err != nil {
			t.Fatalf("expected syubil.toml: %v", err)
		}
		if !strings.Contains(string(tomlBytes), `profile = "security"`) && !strings.Contains(string(tomlBytes), `profile = "microservice"`) {
			t.Fatalf("expected security or microservice profile recommendation, got:\n%s", string(tomlBytes))
		}

		hookPath := filepath.Join(dir, ".git", "hooks", "pre-commit")
		info, err := os.Stat(hookPath)
		if err != nil {
			t.Fatalf("expected pre-commit hook: %v", err)
		}
		if info.Mode().Perm()&0o111 == 0 {
			t.Fatalf("expected executable pre-commit hook, got mode %v", info.Mode())
		}
	})
}
