// SPDX-License-Identifier: Apache-2.0

package errcheck

import (
	"os"
	"path/filepath"
	"testing"
)

func TestAllRuleIDs(t *testing.T) {
	t.Parallel()
	ids := AllRuleIDs()
	if len(ids) != 1 || ids[0] != RuleErrCheck || RuleErrCheck != "SYUBIL031" {
		t.Fatalf("unexpected rule IDs: %v", ids)
	}
}

func TestIgnoredErrorPositive(t *testing.T) {
	t.Parallel()
	src := `package demo

import (
	"encoding/json"
	"os"
)

func save() error { return nil }
func load() (int, error) { return 1, nil }

func bad(b []byte) {
	save()
	_ = save()
	v, _ := load()
	_ = v
	os.WriteFile("a.txt", b, 0o600)
	_ = json.Unmarshal(b, &v)
}
`
	findings, err := CheckSources("demo", map[string]string{"bad.go": src}, Options{})
	if err != nil {
		t.Fatalf("CheckSources: %v", err)
	}
	if len(findings) != 5 {
		t.Fatalf("want 5 ignored-error findings, got %d: %+v", len(findings), findings)
	}
	for _, f := range findings {
		if f.RuleID != RuleErrCheck || f.Kind != kindIgnoredError {
			t.Errorf("unexpected finding: %+v", f)
		}
	}
}

func TestIgnoredErrorNegativeZeroFP(t *testing.T) {
	t.Parallel()
	src := `package demo

import (
	"bytes"
	"fmt"
	"os"
	"strings"
)

func save() error { return nil }
func pureHelper() int { return 42 }

func good() error {
	fmt.Println("hello")
	fmt.Printf("val=%d\n", pureHelper())

	var buf bytes.Buffer
	buf.WriteString("ok")
	var sb strings.Builder
	sb.WriteString("ok")

	if err := save(); err != nil {
		return err
	}

	f, err := os.Open("a.txt")
	if err != nil {
		return err
	}
	defer f.Close()
	return nil
}
`
	findings, err := CheckSources("demo", map[string]string{"good.go": src}, Options{AllowReadOnlyClose: true})
	if err != nil {
		t.Fatalf("CheckSources: %v", err)
	}
	if len(findings) != 0 {
		t.Fatalf("want 0 findings for safe error handling, got %d: %+v", len(findings), findings)
	}
}

func TestFmtPrintStrictModeAndAllowlist(t *testing.T) {
	t.Parallel()
	src := `package demo

import "fmt"

func logIt() {
	fmt.Println("hi")
}
`
	// Default allows fmt.Println.
	f1, err := CheckSources("demo", map[string]string{"a.go": src}, Options{})
	if err != nil {
		t.Fatal(err)
	}
	if len(f1) != 0 {
		t.Fatalf("want 0 findings with default fmt.Print allowlist, got %+v", f1)
	}

	// Strict mode flags fmt.Println.
	f2, err := CheckSources("demo", map[string]string{"a.go": src}, Options{CheckFmtPrint: true})
	if err != nil {
		t.Fatal(err)
	}
	if len(f2) != 1 || f2[0].Kind != kindIgnoredError {
		t.Fatalf("want 1 finding with CheckFmtPrint=true, got %+v", f2)
	}

	// Explicit allowlist overrides strict mode.
	f3, err := CheckSources("demo", map[string]string{"a.go": src}, Options{
		CheckFmtPrint: true,
		Allowlist:     []string{"fmt.Println"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(f3) != 0 {
		t.Fatalf("want 0 findings when allowlisted, got %+v", f3)
	}
}

func TestEmptyIfErrBranchAndSilentOkBranch(t *testing.T) {
	t.Parallel()
	src := `package demo

import "strconv"

func work() (int, error) { return 0, nil }
func use(int) {}

func badEmpty() {
	if _, err := work(); err != nil {
	}
}

func badSilentOk() {
	if v, err := work(); err == nil {
		use(v)
	}
}

func okWithElse() error {
	if v, err := work(); err == nil {
		use(v)
	} else {
		return err
	}
	return nil
}

func okFallbackReturn(s string) int {
	if v, err := strconv.Atoi(s); err == nil {
		return v
	}
	return 0
}
`
	findings, err := CheckSources("demo", map[string]string{"branches.go": src}, Options{})
	if err != nil {
		t.Fatalf("CheckSources: %v", err)
	}
	if len(findings) != 2 {
		t.Fatalf("want 2 findings (empty branch + silent ok), got %d: %+v", len(findings), findings)
	}
	kinds := map[string]bool{}
	for _, f := range findings {
		kinds[f.Kind] = true
	}
	if !kinds[kindEmptyBranch] || !kinds[kindSilentOkBranch] {
		t.Fatalf("missing expected kinds in %+v", findings)
	}
}

func TestCheckDirAndDisabled(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	src := `package demo
func f() error { return nil }
func g() { f() }
`
	if err := os.WriteFile(filepath.Join(dir, "a.go"), []byte(src), 0o600); err != nil {
		t.Fatal(err)
	}
	findings, err := CheckDir(dir, Options{})
	if err != nil {
		t.Fatalf("CheckDir: %v", err)
	}
	if len(findings) != 1 {
		t.Fatalf("want 1 finding, got %+v", findings)
	}
	disabled, err := CheckDir(dir, Options{Disabled: map[string]bool{RuleErrCheck: true}})
	if err != nil {
		t.Fatal(err)
	}
	if len(disabled) != 0 {
		t.Fatalf("want 0 findings when disabled, got %+v", disabled)
	}
}
