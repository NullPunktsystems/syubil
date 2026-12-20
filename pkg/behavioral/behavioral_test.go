// SPDX-License-Identifier: Apache-2.0

package behavioral

import (
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"
)

func TestDiscoverProperties(t *testing.T) {
	dir := t.TempDir()
	src := `package sample

import "strings"

func EncodeHex(in []byte) string { return string(in) }
func DecodeHex(in string) ([]byte, error) { return []byte(in), nil }

func NormalizePath(p string) string { return strings.TrimSpace(p) }

type Token struct{ V string }
func (t Token) MarshalText() ([]byte, error) { return []byte(t.V), nil }
func (t *Token) UnmarshalText(b []byte) error { t.V = string(b); return nil }
func (t Token) String() string { return t.V }
func ParseToken(s string) (Token, error) { return Token{V: s}, nil }
func (t Token) Clone() Token { return Token{V: t.V} }
func (t Token) Equal(other Token) bool { return t.V == other.V }
`
	if err := os.WriteFile(filepath.Join(dir, "sample.go"), []byte(src), 0o644); err != nil {
		t.Fatal(err)
	}

	props, err := DiscoverProperties(dir)
	if err != nil {
		t.Fatalf("DiscoverProperties: %v", err)
	}

	got := make(map[string]PropertyKind)
	for _, p := range props {
		got[p.Primary+"->"+p.Inverse] = p.Kind
	}

	want := map[string]PropertyKind{
		"EncodeHex->DecodeHex":            PropertyRoundTrip,
		"Token.MarshalText->Token.UnmarshalText": PropertyRoundTrip,
		"Token.String->ParseToken":        PropertyRoundTrip,
		"NormalizePath->":                 PropertyIdempotent,
		"Token.Clone->Token.Equal":        PropertyCloneEqual,
	}
	for k, kind := range want {
		if got[k] != kind {
			t.Errorf("missing property %q (%s); got %+v", k, kind, got)
		}
	}
}

func TestCheckDiffEquivEquivalentAndDivergent(t *testing.T) {
	dir := t.TempDir()
	runGit := func(args ...string) {
		t.Helper()
		cmd := exec.Command("git", args...)
		cmd.Dir = dir
		cmd.Env = append(os.Environ(),
			"GIT_AUTHOR_NAME=test",
			"GIT_AUTHOR_EMAIL=test@example.com",
			"GIT_COMMITTER_NAME=test",
			"GIT_COMMITTER_EMAIL=test@example.com",
		)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v\n%s", args, err, string(out))
		}
	}

	runGit("init", "-b", "main")
	if err := os.WriteFile(filepath.Join(dir, "go.mod"), []byte("module example.com/eqtest\n\ngo 1.24\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	pkgDir := filepath.Join(dir, "mathutil")
	if err := os.MkdirAll(pkgDir, 0o755); err != nil {
		t.Fatal(err)
	}
	baseSrc := `package mathutil

func ClampPositive(x int) int {
	if x < 0 {
		return 0
	}
	return x
}

func Double(x int) int {
	return x + x
}
`
	if err := os.WriteFile(filepath.Join(pkgDir, "mathutil.go"), []byte(baseSrc), 0o644); err != nil {
		t.Fatal(err)
	}
	runGit("add", ".")
	runGit("commit", "-m", "base")

	// Refactor Double equivalently (x * 2), and introduce an off-by-one bug in ClampPositive (x <= 10 -> 0).
	headSrc := `package mathutil

func ClampPositive(x int) int {
	if x <= 0 {
		return 1
	}
	return x
}

func Double(x int) int {
	return x * 2
}
`
	if err := os.WriteFile(filepath.Join(pkgDir, "mathutil.go"), []byte(headSrc), 0o644); err != nil {
		t.Fatal(err)
	}

	rep, err := CheckDiffEquiv(DiffEquivOptions{
		RepoDir: dir,
		BaseRef: "main",
		Timeout: 15 * time.Second,
	})
	if err != nil {
		t.Fatalf("CheckDiffEquiv: %v", err)
	}
	if rep.Equivalent != 1 || rep.Divergent != 1 {
		t.Fatalf("expected 1 equivalent and 1 divergent, got %+v", rep)
	}

	byFn := make(map[string]FuncEquivResult)
	for _, r := range rep.Results {
		byFn[r.Function] = r
	}
	if byFn["Double"].Status != EquivEquivalent {
		t.Errorf("Double status = %s, want EQUIVALENT", byFn["Double"].Status)
	}
	if byFn["ClampPositive"].Status != EquivDivergent {
		t.Errorf("ClampPositive status = %s, want DIVERGENT", byFn["ClampPositive"].Status)
	}
}
