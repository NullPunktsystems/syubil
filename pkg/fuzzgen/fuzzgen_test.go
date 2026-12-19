package fuzzgen

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func TestGenerateAndExecuteFuzzTargets(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "go.mod"), []byte("module fuzzdemo\n\ngo 1.24\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	code := `package fuzzdemo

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

func SafeEcho(s string) int {
	return len(s)
}
`
	if err := os.WriteFile(filepath.Join(dir, "math.go"), []byte(code), 0o644); err != nil {
		t.Fatal(err)
	}

	out, err := GenerateDir(dir, Options{})
	if err != nil {
		t.Fatalf("GenerateDir: %v", err)
	}
	if out == nil || len(out.Targets) != 2 {
		t.Fatalf("expected 2 fuzz targets, got %+v", out)
	}
	src := string(out.Source)
	if !strings.Contains(src, "func FuzzSyubilClamp(f *testing.F)") {
		t.Fatalf("missing FuzzSyubilClamp:\n%s", src)
	}
	if !strings.Contains(src, "math.NaN()") || !strings.Contains(src, "math.Copysign(0, -1)") {
		t.Fatalf("missing IEEE-754 boundary seeds:\n%s", src)
	}
	if !strings.Contains(src, "violated //syubil:no_nan") {
		t.Fatalf("missing no_nan assertion:\n%s", src)
	}

	// Write generated fuzz test and run `go test -count=1 .` to verify it compiles
	// and all pre-seeded boundary corpus cases pass!
	if err := os.WriteFile(out.OutFile, out.Source, 0o644); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command("go", "test", "-count=1", ".")
	cmd.Dir = dir
	if testOut, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("generated fuzz test failed:\n%s\nerr: %v", string(testOut), err)
	}
}
