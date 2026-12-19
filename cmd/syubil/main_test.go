package main

import (
	"os"
	"path/filepath"
	"testing"
)

func TestCLIVerifyExamplesAndSubcommands(t *testing.T) {
	if code := run([]string{"-version"}); code != 0 {
		t.Fatalf("-version exited %d, want 0", code)
	}
	if code := run([]string{"../../examples/aerospace"}); code != 0 {
		t.Fatalf("examples/aerospace exited %d, want 0", code)
	}
	if code := run([]string{"-json", "../../examples/aerospace"}); code != 0 {
		t.Fatalf("-json examples/aerospace exited %d, want 0", code)
	}
	if code := run([]string{"-sarif", "../../examples/aerospace"}); code != 0 {
		t.Fatalf("-sarif examples/aerospace exited %d, want 0", code)
	}
	if code := run([]string{"lockcheck", "../../examples/aerospace"}); code != 0 {
		t.Fatalf("lockcheck examples/aerospace exited %d, want 0", code)
	}
	if code := run([]string{"infer", "../../examples/aerospace"}); code != 0 {
		t.Fatalf("infer examples/aerospace exited %d, want 0", code)
	}

	// Verify CLI returns exit code 1 on a failing contract.
	tmp := t.TempDir()
	badFile := filepath.Join(tmp, "bad.go")
	badSrc := `package bad
//syubil:no_div_zero
func Bad(a, d int) int { return a / d }
`
	if err := os.WriteFile(badFile, []byte(badSrc), 0o600); err != nil {
		t.Fatalf("write bad.go: %v", err)
	}
	if code := run([]string{badFile}); code != 1 {
		t.Fatalf("bad.go exited %d, want 1", code)
	}
}
