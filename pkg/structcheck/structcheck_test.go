// SPDX-License-Identifier: Apache-2.0

package structcheck

import (
	"os"
	"path/filepath"
	"testing"
)

func TestAllRuleIDs(t *testing.T) {
	t.Parallel()
	ids := AllRuleIDs()
	if len(ids) != 1 || ids[0] != RuleStructCheck || RuleStructCheck != "SYUBIL034" {
		t.Fatalf("unexpected rule IDs: %v", ids)
	}
}

func TestShadowedErrPositiveAndNegative(t *testing.T) {
	t.Parallel()
	src := `package demo

func step1() error { return nil }
func step2() (int, error) { return 1, nil }

func badShadow(cond bool) error {
	err := step1()
	if err != nil {
		return err
	}
	if cond {
		x, err := step2()
		_ = x
		if err != nil {
			_ = err
		}
	}
	return err
}

func badNamedReturn(cond bool) (err error) {
	if cond {
		x, err := step2()
		_ = x
		if err != nil {
			return
		}
	}
	return nil
}

func okSiblingIfs() error {
	if err := step1(); err != nil {
		return err
	}
	if _, err := step2(); err != nil {
		return err
	}
	return nil
}

func okAssignOuter(cond bool) error {
	err := step1()
	if err != nil {
		return err
	}
	if cond {
		var x int
		x, err = step2()
		_ = x
	}
	return err
}
`
	findings, err := CheckSources("demo", map[string]string{"shadow.go": src}, Options{})
	if err != nil {
		t.Fatalf("CheckSources: %v", err)
	}
	if len(findings) != 2 {
		t.Fatalf("want 2 shadowed-err findings, got %d: %+v", len(findings), findings)
	}
	for _, f := range findings {
		if f.RuleID != RuleStructCheck || f.Kind != kindShadowedErr {
			t.Errorf("unexpected finding: %+v", f)
		}
	}
}

func TestUnkeyedExternalLiteralsPositiveAndNegative(t *testing.T) {
	t.Parallel()
	src := `package demo

import "net/http"

type local struct{ A, B int }

func bad() *http.Server {
	return &http.Server{":8080", nil}
}

func good() (*http.Server, local) {
	return &http.Server{Addr: ":8080"}, local{1, 2}
}

func goodEmpty() http.Server {
	return http.Server{}
}
`
	findings, err := CheckSources("demo", map[string]string{"lit.go": src}, Options{})
	if err != nil {
		t.Fatalf("CheckSources: %v", err)
	}
	if len(findings) != 1 || findings[0].Kind != kindUnkeyedLiteral {
		t.Fatalf("want 1 unkeyed-literal finding, got %d: %+v", len(findings), findings)
	}
}

func TestRangeMutationPositiveAndNegative(t *testing.T) {
	t.Parallel()
	src := `package demo

func badSliceAppend(items []int) []int {
	for _, v := range items {
		items = append(items, v+1)
	}
	return items
}

func badSliceReslice(items []int) []int {
	for i := range items {
		items = items[:i]
	}
	return items
}

func badMapInsertOther(m map[string]int, other string) {
	for k, v := range m {
		m[other] = v + 1
		_ = k
	}
}

func badMapDeleteOther(m map[string]int, other string) {
	for k := range m {
		delete(m, other)
		_ = k
	}
}

func okSafeMutations(items []int, m map[string]int) []int {
	var out []int
	for _, v := range items {
		out = append(out, v*2)
	}
	for k, v := range m {
		if v == 0 {
			delete(m, k)
		} else {
			m[k] = v + 1
		}
	}
	return out
}
`
	findings, err := CheckSources("demo", map[string]string{"range.go": src}, Options{})
	if err != nil {
		t.Fatalf("CheckSources: %v", err)
	}
	if len(findings) != 4 {
		t.Fatalf("want 4 range-mutation findings, got %d: %+v", len(findings), findings)
	}
	for _, f := range findings {
		if f.Kind != kindRangeMutation {
			t.Errorf("want kind %s, got %+v", kindRangeMutation, f)
		}
	}
}

func TestCheckDirAndDisabled(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	src := `package demo
import "net/http"
func bad() http.Cookie { return http.Cookie{"a", "b"} }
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
	disabled, err := CheckDir(dir, Options{Disabled: map[string]bool{RuleStructCheck: true}})
	if err != nil {
		t.Fatal(err)
	}
	if len(disabled) != 0 {
		t.Fatalf("want 0 findings when disabled, got %+v", disabled)
	}
}
