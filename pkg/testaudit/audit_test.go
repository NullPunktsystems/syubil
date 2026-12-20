// SPDX-License-Identifier: Apache-2.0

package testaudit

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/NullPunktsystems/syubil/pkg/fasteval"
)

func TestAuditClassificationsAndMigration(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()

	prodSrc := `package sample

import (
	"errors"
	"strings"
)

//syubil:requires b != 0
//syubil:no_div_zero
func SafeDiv(a, b int) int {
	return a / b
}

func Add(a, b int) int {
	return a + b
}

func ParseNonEmpty(s string) (string, error) {
	if s == "" {
		return "", errors.New("empty")
	}
	return s, nil
}

func EncodeHex(s string) string { return "hex:" + s }
func DecodeHex(s string) string { return strings.TrimPrefix(s, "hex:") }
`
	testSrc := `package sample

import (
	"os"
	"path/filepath"
	"testing"
)

func TestSafeDivNoPanic(t *testing.T) {
	defer func() { _ = recover() }()
	_ = SafeDiv(10, 2)
}

func TestEncodeHexRoundTrip(t *testing.T) {
	in := "hello"
	if got := DecodeHex(EncodeHex(in)); got != in {
		t.Fatalf("got %q want %q", got, in)
	}
}

func TestAddTable(t *testing.T) {
	tests := []struct {
		name string
		a, b int
		want int
	}{
		{name: "pos", a: 1, b: 2, want: 3},
		{name: "zero", a: 0, b: 0, want: 0},
		{name: "neg", a: -1, b: 5, want: 4},
	}
	for _, tc := range tests {
		if got := Add(tc.a, tc.b); got != tc.want {
			t.Errorf("got %d want %d", got, tc.want)
		}
	}
}

func TestParseNonEmptyError(t *testing.T) {
	_, err := ParseNonEmpty("")
	if err == nil {
		t.Fatal("expected error")
	}
}

func TestFileIOIntegration(t *testing.T) {
	d := t.TempDir()
	p := filepath.Join(d, "a.txt")
	if err := os.WriteFile(p, []byte("hi"), 0o644); err != nil {
		t.Fatal(err)
	}
}
`
	if err := os.WriteFile(filepath.Join(dir, "sample.go"), []byte(prodSrc), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "sample_test.go"), []byte(testSrc), 0o644); err != nil {
		t.Fatal(err)
	}

	rep, err := Run(Options{
		WorkDir:        dir,
		Patterns:       []string{"."},
		EmitDirectives: true,
		Write:          true,
		Verify:         true,
	})
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if rep.VerifiedMigrations != 2 || rep.FailedMigrations != 0 {
		t.Fatalf("expected 2 verified migrations, 0 failed; got verified=%d failed=%d migrations=%+v",
			rep.VerifiedMigrations, rep.FailedMigrations, rep.Migrations)
	}

	if rep.TotalTests != 5 {
		t.Fatalf("TotalTests=%d want 5", rep.TotalTests)
	}
	if rep.ProvedStatic != 1 {
		t.Errorf("ProvedStatic=%d want 1", rep.ProvedStatic)
	}
	if rep.CoveredAutoTest != 1 {
		t.Errorf("CoveredAutoTest=%d want 1", rep.CoveredAutoTest)
	}
	if rep.ConvertibleInline != 2 {
		t.Errorf("ConvertibleInline=%d want 2", rep.ConvertibleInline)
	}
	if rep.KeepManual != 1 {
		t.Errorf("KeepManual=%d want 1", rep.KeepManual)
	}
	if len(rep.Migrations) != 2 {
		t.Fatalf("expected 2 migration edits (Add + ParseNonEmpty), got %+v", rep.Migrations)
	}

	// Verify the migrated directives execute and PASS under fasteval!
	feRep, err := fasteval.RunDir(dir, fasteval.DefaultOptions())
	if err != nil {
		t.Fatalf("fasteval.RunDir after migration: %v", err)
	}
	if feRep.Passed != 2 || feRep.Failed != 0 || feRep.Fallbacks != 0 {
		t.Fatalf("expected 2 fasteval passes after migration, got %+v", feRep)
	}

	// Re-running migration with Write=true must be idempotent (no duplicate directives).
	rep2, err := Run(Options{
		WorkDir:        dir,
		Patterns:       []string{"."},
		EmitDirectives: true,
		Write:          true,
	})
	if err != nil {
		t.Fatalf("second Run: %v", err)
	}
	for _, m := range rep2.Migrations {
		if m.Applied {
			t.Errorf("expected second migration run to be idempotent, but Applied=true for %+v", m)
		}
	}
}
