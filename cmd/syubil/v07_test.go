package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func TestV07VerifyHookBinaryAuditAndFuzz(t *testing.T) {
	dir := t.TempDir()
	runGit := func(args ...string) string {
		t.Helper()
		cmd := exec.Command("git", args...)
		cmd.Dir = dir
		cmd.Env = append(os.Environ(),
			"GIT_AUTHOR_NAME=SyubilTest",
			"GIT_AUTHOR_EMAIL=test@example.com",
			"GIT_COMMITTER_NAME=SyubilTest",
			"GIT_COMMITTER_EMAIL=test@example.com",
		)
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("git %v failed: %v\n%s", args, err, string(out))
		}
		return strings.TrimSpace(string(out))
	}

	runGit("init", "-b", "feat/v07-demo")
	if err := os.WriteFile(filepath.Join(dir, "go.mod"), []byte("module example.com/v07demo\n\ngo 1.24\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	mainSrc := `package main

import "fmt"

func Add(a, b int) int { return a + b }

func main() { fmt.Println(Add(1, 2)) }
`
	if err := os.WriteFile(filepath.Join(dir, "main.go"), []byte(mainSrc), 0o644); err != nil {
		t.Fatal(err)
	}
	testSrc := `package main

import "testing"

func TestAdd(t *testing.T) {
	if Add(2, 3) != 5 {
		t.Fatalf("bad sum")
	}
}

func FuzzAdd(f *testing.F) {
	f.Add(1, 2)
	f.Fuzz(func(t *testing.T, a, b int) {
		if Add(a, b) != Add(b, a) {
			t.Fatalf("not commutative")
		}
	})
}
`
	if err := os.WriteFile(filepath.Join(dir, "main_test.go"), []byte(testSrc), 0o644); err != nil {
		t.Fatal(err)
	}
	tomlCfg := `profile = "balanced"

[test]
race = false

[git]
protected_branches = ["main", "master"]
allowed_branch_pattern = "^feat/[a-z0-9-]+$"
require_stamp = true

[lineguard]
max_lines = 50
extensions = [".go"]

[[binary]]
name = "demo"
pkg = "."
trimpath = true
cgo_enabled = false
check_home_path = true

[[gate.external]]
name = "echo-gate"
command = "true"
modes = ["verify", "full"]
timeout_sec = 10
`
	if err := os.WriteFile(filepath.Join(dir, "syubil.toml"), []byte(tomlCfg), 0o644); err != nil {
		t.Fatal(err)
	}

	runGit("add", ".")
	runGit("commit", "-m", "initial commit")
	headSHA := runGit("rev-parse", "HEAD")

	// 1. Pre-push MUST fail before syubil verify writes a stamp.
	pushLine := "refs/heads/feat/v07-demo " + headSHA + " refs/heads/feat/v07-demo 0000000000000000000000000000000000000000\n"
	if code := runHookPrePush([]string{"--dir", dir}, strings.NewReader(pushLine)); code == 0 {
		t.Fatal("expected pre-push to fail when stamp is missing")
	}

	// 2. syubil verify --mode full runs all gates (including binary-audit, ext-gates, fuzz-burst) and writes stamp.
	if code := run([]string{"verify", "--mode", "full", "--fuzztime", "150ms", dir}); code != 0 {
		t.Fatalf("syubil verify --mode full failed with exit %d", code)
	}

	// Verify stamp exists under .git/syubil-stamps/<HEAD>.json.
	stampPath := filepath.Join(dir, ".git", "syubil-stamps", headSHA+".json")
	if _, err := os.Stat(stampPath); err != nil {
		t.Fatalf("expected verification stamp at %s: %v", stampPath, err)
	}

	// 3. Pre-push MUST pass immediately now that stamp is valid.
	if code := runHookPrePush([]string{"--dir", dir}, strings.NewReader(pushLine)); code != 0 {
		t.Fatalf("expected pre-push to PASS with valid stamp, got exit %d", code)
	}

	// 4. Pre-push MUST block direct push to protected branch main even with a valid stamp.
	mainPush := "refs/heads/main " + headSHA + " refs/heads/main 0000000000000000000000000000000000000000\n"
	if code := runHookPrePush([]string{"--dir", dir}, strings.NewReader(mainPush)); code == 0 {
		t.Fatal("expected pre-push to block direct push to protected branch main")
	}

	// 5. Standalone binary-audit and fuzz --run.
	if code := run([]string{"binary-audit", dir}); code != 0 {
		t.Fatalf("syubil binary-audit failed with exit %d", code)
	}
	if code := run([]string{"fuzz", "--run", "--fuzztime", "150ms", dir}); code != 0 {
		t.Fatalf("syubil fuzz --run failed with exit %d", code)
	}

	// 6. Pre-commit MUST block staged secret (SYUBIL033).
	secretFile := filepath.Join(dir, "config.env")
	fakeTok := "ghp_" + "1234567890abcdef1234567890abcdef1234"
	if err := os.WriteFile(secretFile, []byte("TOKEN="+fakeTok+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	runGit("add", "config.env")
	if code := run([]string{"hook", "pre-commit", "--dir", dir}); code == 0 {
		t.Fatal("expected pre-commit to block staged GitHub token (SYUBIL033)")
	}
}
